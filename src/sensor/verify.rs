use super::scan_commands::{GLOW_END_SCAN, GLOW_START_SCAN};
use crate::{
    protocol::{
        database::WireError,
        flash::checked,
        session::{Session, SessionError},
    },
    transport::{CancellationToken, OperationId, Transport, TransportError},
};
use std::{error::Error, fmt, time::Duration};

const MATCH_ANY: &[u8] = &[0x5e, 2, 0xff, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];

#[derive(Debug)]
pub enum ScanError {
    Session(SessionError),
    Wire(WireError),
    InvalidReply,
    CaptureFailed(u32),
    Cancelled,
    CleanupFailed,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => error.fmt(f),
            Self::Wire(error) => error.fmt(f),
            Self::InvalidReply => f.write_str("invalid capture or match reply"),
            Self::CaptureFailed(code) => write!(f, "scan failed with sensor status 0x{code:04x}"),
            Self::Cancelled => f.write_str("scan cancelled"),
            Self::CleanupFailed => f.write_str("capture or match cleanup failed"),
        }
    }
}

impl Error for ScanError {}

impl From<SessionError> for ScanError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<WireError> for ScanError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStage {
    Ready,
    FingerDetected,
    Retry,
}

pub(crate) trait ScanChannel: Send {
    fn exchange(
        &mut self,
        bytes: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, SessionError>> + Send;
    fn interrupt(
        &mut self,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Vec<u8>, ScanError>> + Send;
}

pub(crate) struct EncryptedChannel<'a, T> {
    pub session: &'a Session,
    pub transport: &'a mut T,
}

impl<T: Transport> ScanChannel for EncryptedChannel<'_, T> {
    async fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>, SessionError> {
        self.session.command(self.transport, bytes).await
    }

    async fn interrupt(
        &mut self,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, ScanError> {
        match self.transport.interrupt(operation, cancel).await {
            Ok(interrupt) if interrupt.operation == operation => Ok(interrupt.bytes),
            Ok(_) => Err(ScanError::InvalidReply),
            Err(TransportError::Cancelled) => Err(ScanError::Cancelled),
            Err(error) => Err(SessionError::Transport(error).into()),
        }
    }
}

pub(crate) async fn check(channel: &mut impl ScanChannel, command: &[u8]) -> Result<(), ScanError> {
    checked(&channel.exchange(command).await?)?;
    Ok(())
}

pub(crate) fn check_cancelled(cancel: &CancellationToken) -> Result<(), ScanError> {
    if cancel.is_cancelled() {
        Err(ScanError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) async fn capture(
    channel: &mut impl ScanChannel,
    command: &[u8],
    operation: OperationId,
    cancel: &CancellationToken,
    progress: &mut (impl FnMut(VerifyStage) + Send),
) -> Result<(), ScanError> {
    check(channel, command).await?;
    let ready = channel.interrupt(operation, cancel).await?;
    if ready.first() != Some(&0) {
        return Err(ScanError::InvalidReply);
    }
    #[cfg(target_os = "linux")]
    crate::contract::event("capture.ready");
    progress(VerifyStage::Ready);
    loop {
        let bytes = channel.interrupt(operation, cancel).await?;
        match bytes.first() {
            Some(2) => break,
            Some(_) => {}
            None => return Err(ScanError::InvalidReply),
        }
    }
    #[cfg(target_os = "linux")]
    crate::contract::event("capture.finger_detected");
    progress(VerifyStage::FingerDetected);
    loop {
        let bytes = channel.interrupt(operation, cancel).await?;
        match bytes.as_slice() {
            [3, _, flags, ..] if flags & 4 != 0 => break,
            [3, _, _, ..] => {}
            _ => return Err(ScanError::InvalidReply),
        }
    }
    check_cancelled(cancel)?;
    let reply = channel.exchange(&[0x51, 0, 0x20, 0, 0]).await?;
    let body = checked(&reply)?;
    if body.len() != 16 || body[..4] != [12, 0, 0, 0] {
        return Err(ScanError::InvalidReply);
    }
    let status = u32::from_le_bytes(body[12..].try_into().unwrap());
    if status == 0 {
        Ok(())
    } else {
        Err(ScanError::CaptureFailed(status))
    }
}

fn match_record(reply: &[u8]) -> Result<u32, ScanError> {
    let body = checked(reply)?;
    let (length, mut fields) = body.split_at_checked(2).ok_or(ScanError::InvalidReply)?;
    if usize::from(u16::from_le_bytes(length.try_into().unwrap())) != fields.len() {
        return Err(ScanError::InvalidReply);
    }
    let mut record = None;
    let mut subtype = false;
    let mut hash = false;
    while !fields.is_empty() {
        let (header, rest) = fields.split_at_checked(4).ok_or(ScanError::InvalidReply)?;
        let tag = u16::from_le_bytes(header[..2].try_into().unwrap());
        let length = u16::from_le_bytes(header[2..4].try_into().unwrap());
        let (data, rest) = rest
            .split_at_checked(length.into())
            .ok_or(ScanError::InvalidReply)?;
        fields = rest;
        match tag {
            1 if data.len() == 4 && record.is_none() => {
                record = Some(u32::from_le_bytes(data.try_into().unwrap()))
            }
            3 if data.len() == 2 && !subtype => subtype = true,
            4 if !hash => hash = true,
            1 | 3 | 4 => return Err(ScanError::InvalidReply),
            _ => {}
        }
    }
    record
        .filter(|_| subtype && hash)
        .ok_or(ScanError::InvalidReply)
}

async fn identify(
    channel: &mut impl ScanChannel,
    operation: OperationId,
    cancel: &CancellationToken,
) -> Result<Option<u32>, ScanError> {
    check(channel, MATCH_ANY).await?;
    if channel.interrupt(operation, cancel).await?.first() != Some(&3) {
        return Ok(None);
    }
    check_cancelled(cancel)?;
    let reply = channel.exchange(&[0x60, 0, 0, 0, 0]).await?;
    Ok(Some(match_record(&reply)?))
}

pub(crate) async fn cleanup(
    channel: &mut impl ScanChannel,
    command: &[u8],
) -> Result<(), ScanError> {
    check(channel, command)
        .await
        .map_err(|_| ScanError::CleanupFailed)
}

pub(crate) async fn verify(
    channel: &mut impl ScanChannel,
    capture_command: &[u8],
    account_record: u16,
    operation: OperationId,
    cancel: &CancellationToken,
    mut progress: impl FnMut(VerifyStage) + Send,
) -> Result<bool, ScanError> {
    let result = scan_and_match(
        channel,
        capture_command,
        account_record,
        operation,
        cancel,
        &mut progress,
    )
    .await;
    if matches!(result, Err(ScanError::Cancelled)) {
        cleanup(channel, GLOW_END_SCAN).await?;
    }
    result
}

async fn scan_and_match(
    channel: &mut impl ScanChannel,
    capture_command: &[u8],
    account_record: u16,
    operation: OperationId,
    cancel: &CancellationToken,
    progress: &mut (impl FnMut(VerifyStage) + Send),
) -> Result<bool, ScanError> {
    loop {
        check_cancelled(cancel)?;
        check(channel, GLOW_START_SCAN).await?;
        let captured = capture(channel, capture_command, operation, cancel, progress).await;
        channel.exchange(&[4]).await?;
        #[cfg(target_os = "linux")]
        crate::contract::event("capture.cleaned_up");
        match captured {
            Ok(()) => break,
            Err(ScanError::CaptureFailed(_) | ScanError::Wire(WireError::Status(_))) => {
                progress(VerifyStage::Retry);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ScanError::Cancelled),
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
            Err(error) => return Err(error),
        }
    }
    check_cancelled(cancel)?;
    let matched = identify(channel, operation, cancel).await;
    channel.exchange(&[0x62, 0, 0, 0, 0]).await?;
    #[cfg(target_os = "linux")]
    crate::contract::event("match.cleaned_up");
    check_cancelled(cancel)?;
    Ok(matched? == Some(u32::from(account_record)))
}

pub async fn verify_account<T: Transport>(
    session: &Session,
    transport: &mut T,
    capture_command: &[u8],
    account_record: u16,
    operation: OperationId,
    cancel: &CancellationToken,
    progress: impl FnMut(VerifyStage) + Send,
) -> Result<bool, ScanError> {
    verify(
        &mut EncryptedChannel { session, transport },
        capture_command,
        account_record,
        operation,
        cancel,
        progress,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    enum Step {
        Command(&'static [u8], Vec<u8>),
        CommandError(&'static [u8], SessionError),
        Interrupt(Result<Vec<u8>, ScanError>),
    }

    struct Channel(VecDeque<Step>);

    impl ScanChannel for Channel {
        async fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>, SessionError> {
            let (expected, response) = match self.0.pop_front() {
                Some(Step::Command(expected, response)) => (expected, Ok(response)),
                Some(Step::CommandError(expected, error)) => (expected, Err(error)),
                _ => panic!("unexpected command"),
            };
            assert_eq!(bytes, expected);
            response
        }

        async fn interrupt(
            &mut self,
            operation: OperationId,
            _: &CancellationToken,
        ) -> Result<Vec<u8>, ScanError> {
            assert_eq!(operation, OperationId(1));
            let Some(Step::Interrupt(response)) = self.0.pop_front() else {
                panic!("unexpected interrupt wait");
            };
            response
        }
    }

    fn command(bytes: &'static [u8]) -> Step {
        Step::Command(bytes, vec![0, 0])
    }

    fn interrupt(bytes: &[u8]) -> Step {
        Step::Interrupt(Ok(bytes.to_vec()))
    }

    fn capture() -> Vec<Step> {
        let mut status = vec![0, 0, 12, 0, 0, 0];
        status.resize(18, 0);
        vec![
            command(GLOW_START_SCAN),
            command(&[2]),
            interrupt(&[0]),
            interrupt(&[2]),
            interrupt(&[3, 0, 4]),
            Step::Command(&[0x51, 0, 0x20, 0, 0], status),
            command(&[4]),
        ]
    }

    #[tokio::test]
    async fn verifies_only_the_claimed_record_despite_cleanup_statuses() {
        for (record, expected) in [(42_u32, true), (43, false), (0x1002a, false)] {
            let mut steps = capture();
            *steps.last_mut().unwrap() = Step::Command(&[4], vec![1, 0]);
            let mut result = vec![0, 0, 19, 0, 1, 0, 4, 0];
            result.extend(record.to_le_bytes());
            result.extend([3, 0, 2, 0, 2, 0, 4, 0, 1, 0, 0]);
            steps.extend([
                command(MATCH_ANY),
                interrupt(&[3]),
                Step::Command(&[0x60, 0, 0, 0, 0], result),
                Step::Command(&[0x62, 0, 0, 0, 0], vec![1, 0]),
            ]);
            let mut channel = Channel(steps.into());
            let mut stages = Vec::new();
            let result = verify(
                &mut channel,
                &[2],
                42,
                OperationId(1),
                &CancellationToken::new(),
                |stage| stages.push(stage),
            )
            .await;
            assert_eq!(result.unwrap(), expected);
            assert_eq!(stages, [VerifyStage::Ready, VerifyStage::FingerDetected]);
            assert!(channel.0.is_empty());
        }
    }

    #[tokio::test]
    async fn cancellation_at_each_interrupt_runs_the_required_cleanup() {
        for boundary in 0..4 {
            let mut steps = capture();
            let cleanup = if boundary < 3 {
                steps.truncate(2 + boundary);
                command(&[4])
            } else {
                steps.push(command(MATCH_ANY));
                command(&[0x62, 0, 0, 0, 0])
            };
            steps.extend([
                Step::Interrupt(Err(ScanError::Cancelled)),
                cleanup,
                command(GLOW_END_SCAN),
            ]);
            let mut channel = Channel(steps.into());
            let result = verify(
                &mut channel,
                &[2],
                42,
                OperationId(1),
                &CancellationToken::new(),
                |_| {},
            )
            .await;
            assert!(matches!(result, Err(ScanError::Cancelled)));
            assert!(channel.0.is_empty());
        }
    }

    #[tokio::test]
    async fn cleanup_exchange_error_is_reported_even_after_a_completed_capture() {
        let mut steps = capture();
        steps.pop();
        steps.push(Step::CommandError(&[4], SessionError::Authentication));
        let mut channel = Channel(steps.into());
        let result = verify(
            &mut channel,
            &[2],
            42,
            OperationId(1),
            &CancellationToken::new(),
            |_| {},
        )
        .await;
        assert!(matches!(
            result,
            Err(ScanError::Session(SessionError::Authentication))
        ));
        assert!(channel.0.is_empty());
    }
}
