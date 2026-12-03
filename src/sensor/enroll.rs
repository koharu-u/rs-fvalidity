use super::{
    scan_commands::{GLOW_END_SCAN, GLOW_START_SCAN},
    verify::{ScanChannel, ScanError, capture, check, check_cancelled, cleanup},
};
use crate::{
    protocol::{
        database::{
            Sid, WireError, create_record, decode_storage_id, decode_user, delete_record,
            find_user, find_windsor_storage,
        },
        flash::{checked, status},
    },
    transport::{CancellationToken, OperationId},
};

const ENROLL_OPEN: &[u8] = &[0x69, 1, 0, 0, 0];
const ENROLL_CLOSE: &[u8] = &[0x69, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollStage {
    Retry,
    SampleAccepted,
}

struct PartialTemplate {
    template: Vec<u8>,
    id: Option<Vec<u8>>,
}

fn decode_update(reply: &[u8]) -> Result<PartialTemplate, ScanError> {
    let (length, mut records) = reply.split_at_checked(2).ok_or(ScanError::InvalidReply)?;
    if usize::from(u16::from_le_bytes(length.try_into().unwrap())) != records.len() {
        return Err(ScanError::InvalidReply);
    }
    let mut template = None;
    let mut id = None;
    while !records.is_empty() {
        let prefix = records.get(..0x38).ok_or(ScanError::InvalidReply)?;
        let tag = u16::from_le_bytes(prefix[..2].try_into().unwrap());
        let size = u16::from_le_bytes(prefix[2..4].try_into().unwrap());
        let (record, rest) = records
            .split_at_checked(0x38 + usize::from(size))
            .ok_or(ScanError::InvalidReply)?;
        match tag {
            0 if template.is_none() => template = Some(record.to_vec()),
            3 if id.is_none() => id = Some(record[0x38..].to_vec()),
            0 | 3 => return Err(ScanError::InvalidReply),
            _ => {}
        }
        records = rest;
    }
    Ok(PartialTemplate {
        template: template.ok_or(ScanError::InvalidReply)?,
        id,
    })
}

fn finger_data(subtype: u16, template: &[u8], id: &[u8]) -> Result<Vec<u8>, WireError> {
    let length = |length| u16::try_from(length).map_err(|_| WireError::RecordTooLarge);
    let mut data = Vec::new();
    for value in [
        subtype,
        3,
        length(template.len() + id.len() + 8)?,
        0x20,
        1,
        length(template.len())?,
    ] {
        data.extend(value.to_le_bytes());
    }
    data.extend(template);
    data.extend(2_u16.to_le_bytes());
    data.extend(length(id.len())?.to_le_bytes());
    data.extend(id);
    data.extend([0; 0x20]);
    Ok(data)
}

async fn write(
    channel: &mut impl ScanChannel,
    enable: &[u8],
    command: &[u8],
) -> Result<Vec<u8>, ScanError> {
    check(channel, enable).await?;
    let reply = channel.exchange(command).await;
    let commit = channel
        .exchange(&[0x1a])
        .await
        .map_err(|_| ScanError::CleanupFailed)?;
    if !matches!(status(&commit), Ok(0 | 0x0491)) {
        return Err(ScanError::CleanupFailed);
    }
    let reply = reply?;
    Ok(checked(&reply)?.to_vec())
}

async fn storage(channel: &mut impl ScanChannel) -> Result<u16, ScanError> {
    let reply = channel.exchange(find_windsor_storage()).await?;
    decode_storage_id(&reply)?.ok_or(ScanError::InvalidReply)
}

async fn account(
    channel: &mut impl ScanChannel,
    storage: u16,
    sid: &Sid,
) -> Result<Option<u16>, ScanError> {
    let user = decode_user(&channel.exchange(&find_user(storage, sid)).await?)?;
    match user {
        Some(user) if &user.sid == sid => Ok(Some(user.record_id)),
        Some(_) => Err(ScanError::InvalidReply),
        None => Ok(None),
    }
}

pub(crate) async fn delete(channel: &mut impl ScanChannel, sid: &Sid) -> Result<(), ScanError> {
    let storage = storage(channel).await?;
    if let Some(id) = account(channel, storage, sid).await? {
        check(channel, &delete_record(id)).await?;
    }
    Ok(())
}

async fn persist(
    channel: &mut impl ScanChannel,
    enable: &[u8],
    sid: &Sid,
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<(), ScanError> {
    let storage = storage(channel).await?;
    let account = account(channel, storage, sid).await?;
    check_cancelled(cancel)?;
    let new_record = |reply: Vec<u8>| {
        <[u8; 2]>::try_from(reply)
            .map(u16::from_le_bytes)
            .map_err(|_| ScanError::InvalidReply)
    };
    let parent = match account {
        Some(id) => id,
        None => {
            let command = create_record(storage, 5, storage, &sid.identity())?;
            check(channel, &[0x45]).await?;
            check_cancelled(cancel)?;
            new_record(write(channel, enable, &command).await?)?
        }
    };

    let command = create_record(parent, 0x0b, storage, data)?;
    check(channel, &[0x45]).await?;
    if account.is_some() {
        check_cancelled(cancel)?;
    }
    new_record(write(channel, enable, &command).await?)?;
    Ok(())
}

async fn sample(
    channel: &mut impl ScanChannel,
    capture_command: &[u8],
    enable: &[u8],
    key: &mut u32,
    previous: &[u8],
    operation: OperationId,
    cancel: &CancellationToken,
) -> Result<PartialTemplate, ScanError> {
    check_cancelled(cancel)?;
    check(channel, GLOW_START_SCAN).await?;
    let captured = capture(channel, capture_command, operation, cancel, &mut |_| {}).await;
    cleanup(channel, &[4]).await?;
    captured?;
    check_cancelled(cancel)?;
    let mut start = [0; 9];
    start[0] = 0x68;
    start[1..5].copy_from_slice(&key.to_le_bytes());
    let reply = channel.exchange(&start).await?;
    let next = checked(&reply)?
        .try_into()
        .map_err(|_| ScanError::InvalidReply)?;
    *key = u32::from_le_bytes(next);
    channel.interrupt(operation, cancel).await?;
    check_cancelled(cancel)?;
    let mut update = vec![0x6b];
    update.extend(previous);
    write(channel, enable, &update).await?;
    channel.interrupt(operation, cancel).await?;
    check_cancelled(cancel)?;
    decode_update(&write(channel, enable, &update).await?)
}

pub(crate) struct Enrollment<'a> {
    pub capture: &'a [u8],
    pub write_enable: &'a [u8],
    pub sid: &'a Sid,
    pub subtype: u16,
    pub operation: OperationId,
    pub cancel: &'a CancellationToken,
}

pub(crate) async fn enroll(
    channel: &mut impl ScanChannel,
    request: Enrollment<'_>,
    mut progress: impl FnMut(EnrollStage) + Send,
) -> Result<(), ScanError> {
    let Enrollment {
        capture,
        write_enable,
        sid,
        subtype,
        operation,
        cancel,
    } = request;
    check_cancelled(cancel)?;
    check(channel, ENROLL_OPEN).await?;
    let result = async {
        let mut key = 0;
        let mut previous = Vec::new();
        let (template, id) = loop {
            let result = sample(
                channel,
                capture,
                write_enable,
                &mut key,
                &previous,
                operation,
                cancel,
            )
            .await;
            cleanup(channel, ENROLL_CLOSE).await?;
            match result {
                Ok(partial) => {
                    progress(EnrollStage::SampleAccepted);
                    if let Some(id) = partial.id.filter(|id| !id.is_empty()) {
                        break (partial.template, id);
                    }
                    previous = partial.template;
                }
                Err(ScanError::CaptureFailed(_) | ScanError::Wire(WireError::Status(_))) => {
                    progress(EnrollStage::Retry);
                    tokio::select! {
                        () = cancel.cancelled() => return Err(ScanError::Cancelled),
                        () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                    }
                }
                Err(error) => return Err(error),
            }
        };
        cleanup(channel, ENROLL_CLOSE).await?;
        let data = finger_data(subtype, &template, &id)?;
        persist(channel, write_enable, sid, &data, cancel).await?;
        channel
            .interrupt(operation, cancel)
            .await
            .map_err(|error| match error {
                ScanError::Cancelled => ScanError::CleanupFailed,
                other => other,
            })?;
        Ok(())
    }
    .await;
    if !matches!(result, Err(ScanError::CleanupFailed)) {
        cleanup(channel, GLOW_END_SCAN).await?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::session::SessionError;
    use std::collections::VecDeque;

    enum Step {
        Command(Vec<u8>, Vec<u8>),
        Interrupt(Result<Vec<u8>, ScanError>),
    }

    struct Script(VecDeque<Step>);

    impl ScanChannel for Script {
        async fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>, SessionError> {
            let Some(Step::Command(expected, reply)) = self.0.pop_front() else {
                panic!("unexpected command");
            };
            assert_eq!(bytes, expected);
            Ok(reply)
        }

        async fn interrupt(
            &mut self,
            operation: OperationId,
            _: &CancellationToken,
        ) -> Result<Vec<u8>, ScanError> {
            assert_eq!(operation, OperationId(9));
            let Some(Step::Interrupt(reply)) = self.0.pop_front() else {
                panic!("unexpected interrupt");
            };
            reply
        }
    }

    fn reply(command: &[u8], payload: &[u8]) -> Step {
        Step::Command(command.to_vec(), [vec![0, 0], payload.to_vec()].concat())
    }

    fn interrupt(bytes: &[u8]) -> Step {
        Step::Interrupt(Ok(bytes.to_vec()))
    }

    fn sample_steps() -> Vec<Step> {
        let mut scan = [0; 16];
        scan[0] = 12;
        let start = [0x68, 0, 0, 0, 0, 0, 0, 0, 0];
        vec![
            reply(ENROLL_OPEN, &[]),
            reply(GLOW_START_SCAN, &[]),
            reply(&[2], &[]),
            interrupt(&[0]),
            interrupt(&[2]),
            interrupt(&[3, 0, 4]),
            reply(&[0x51, 0, 0x20, 0, 0], &scan),
            reply(&[4], &[]),
            reply(&start, &[1, 0, 0, 0]),
            interrupt(&[1]),
            reply(&[0xaa], &[]),
            reply(&[0x6b], &[]),
            Step::Command(vec![0x1a], vec![0x91, 4]),
            interrupt(&[1]),
        ]
    }

    fn fields() -> (Vec<u8>, Vec<u8>) {
        let mut template = vec![0; 0x39];
        template[2] = 1;
        template[0x38] = 13;
        let mut tid = vec![0; 0x39];
        tid[0] = 3;
        tid[2] = 1;
        tid[0x38] = 21;
        let mut update = vec![0x72, 0];
        update.extend(&template);
        update.extend(tid);
        (template, update)
    }

    fn request<'a>(sid: &'a Sid, cancel: &'a CancellationToken) -> Enrollment<'a> {
        Enrollment {
            capture: &[2],
            write_enable: &[0xaa],
            sid,
            subtype: 2,
            operation: OperationId(9),
            cancel,
        }
    }

    #[tokio::test]
    async fn persists_the_completed_template_with_legacy_order_and_metadata() {
        let sid = Sid::for_uid(1234);
        let (template, update) = fields();
        let mut data = vec![2, 0, 3, 0, 66, 0, 32, 0, 1, 0, 57, 0];
        data.extend(template);
        data.extend([2, 0, 1, 0, 21]);
        data.extend([0; 32]);
        let new_user = create_record(4, 5, 4, &sid.identity()).unwrap();
        let mut new_finger = vec![0x47, 7, 0, 11, 0, 4, 0, 106, 0];
        new_finger.extend(data);
        let mut steps = sample_steps();
        steps.extend([
            reply(&[0xaa], &[]),
            reply(&[0x6b], &update),
            reply(&[0x1a], &[]),
            reply(ENROLL_CLOSE, &[]),
            reply(ENROLL_CLOSE, &[]),
            reply(find_windsor_storage(), &[4, 0, 0, 0, 0, 0, 0, 0]),
            Step::Command(find_user(4, &sid), vec![0xb3, 4]),
            reply(&[0x45], &[]),
            reply(&[0xaa], &[]),
            reply(&new_user, &[7, 0]),
            reply(&[0x1a], &[]),
            reply(&[0x45], &[]),
            reply(&[0xaa], &[]),
            reply(&new_finger, &[8, 0]),
            reply(&[0x1a], &[]),
            interrupt(&[1]),
            reply(GLOW_END_SCAN, &[]),
        ]);
        let mut script = Script(steps.into());
        let mut observed = Vec::new();
        enroll(
            &mut script,
            request(&sid, &CancellationToken::new()),
            |stage| observed.push(stage),
        )
        .await
        .unwrap();
        assert_eq!(observed, [EnrollStage::SampleAccepted]);
        assert!(script.0.is_empty());
    }

    #[tokio::test]
    async fn deletion_targets_only_the_resolved_account() {
        let sid = Sid::for_uid(1234);
        let identity = sid.identity();
        let mut user = vec![42, 0, 0, 0, 0, 0];
        user.extend((identity.len() as u16).to_le_bytes());
        user.extend(identity);
        for found in [false, true] {
            let mut steps = vec![reply(find_windsor_storage(), &[4, 0, 0, 0, 0, 0, 0, 0])];
            let query = find_user(4, &sid);
            if found {
                steps.extend([reply(&query, &user), reply(&[0x48, 42, 0], &[])]);
            } else {
                steps.push(Step::Command(query, vec![0xb3, 4]));
            }
            let mut script = Script(steps.into());
            delete(&mut script, &sid).await.unwrap();
            assert!(script.0.is_empty());
        }
    }

    #[tokio::test]
    async fn cancelling_before_persistence_releases_capture_and_enrollment() {
        for wait in [3, 4, 5, 9, 13] {
            let mut steps = sample_steps();
            steps.truncate(wait);
            steps.push(Step::Interrupt(Err(ScanError::Cancelled)));
            if wait <= 5 {
                steps.push(reply(&[4], &[]));
            }
            steps.extend([reply(ENROLL_CLOSE, &[]), reply(GLOW_END_SCAN, &[])]);
            let mut script = Script(steps.into());
            let sid = Sid::for_uid(1234);
            let result = enroll(
                &mut script,
                request(&sid, &CancellationToken::new()),
                |_| {},
            )
            .await;
            assert!(matches!(result, Err(ScanError::Cancelled)));
            assert!(script.0.is_empty());
        }
    }
}
