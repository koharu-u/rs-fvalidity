use crate::{
    protocol::{
        database::{
            Sid, User, WireError, decode_storage_id, decode_user, find_user, find_windsor_storage,
        },
        flash::{Firmware, checked, firmware, partition_count, read_command, read_reply, status},
        session::{Pairing, Session, SessionError},
    },
    sensor::{
        enroll::{self, EnrollStage, Enrollment},
        program::{ProgramError, ScanMode, scan_command},
        tables::{Rom, device_blobs, sensor_model},
        verify::{EncryptedChannel, ScanError, VerifyStage, verify_account},
    },
    transport::{
        CancellationToken, DevicePath, OperationId, ReaderLocation, Transport, TransportError,
        UsbTransport,
    },
};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt, path::Path};

#[derive(Debug)]
pub enum ReaderError {
    Transport(TransportError),
    Session(SessionError),
    Wire(WireError),
    Startup(&'static str, Box<ReaderError>),
    Program(ProgramError),
    Scan(ScanError),
    ProvisioningRequired(&'static str),
    InvalidReply(&'static str),
}

impl fmt::Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(f),
            Self::Session(error) => error.fmt(f),
            Self::Wire(error) => error.fmt(f),
            Self::Startup(operation, error) => write!(f, "{operation}: {error}"),
            Self::Program(error) => error.fmt(f),
            Self::Scan(error) => error.fmt(f),
            Self::ProvisioningRequired(reason) => {
                write!(f, "{reason}; provision the reader with the Python service")
            }
            Self::InvalidReply(reason) => write!(f, "invalid reader reply: {reason}"),
        }
    }
}

impl Error for ReaderError {}

impl From<TransportError> for ReaderError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<SessionError> for ReaderError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<WireError> for ReaderError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<ProgramError> for ReaderError {
    fn from(error: ProgramError) -> Self {
        Self::Program(error)
    }
}

impl From<ScanError> for ReaderError {
    fn from(error: ScanError) -> Self {
        Self::Scan(error)
    }
}

pub struct Reader {
    transport: UsbTransport,
    session: Session,
    identify_command: Vec<u8>,
    enroll_command: Vec<u8>,
    write_enable: &'static [u8],
    pub firmware: Firmware,
}

impl Reader {
    pub async fn open(path: Option<DevicePath>, calibration: &Path) -> Result<Self, ReaderError> {
        Self::open_with_recovery(UsbTransport::open(path).await?, calibration).await
    }

    pub(crate) async fn reopen(
        location: &ReaderLocation,
        calibration: &Path,
    ) -> Result<Self, ReaderError> {
        Self::open_with_recovery(UsbTransport::reopen(location).await?, calibration).await
    }

    pub(crate) fn location(&self) -> &ReaderLocation {
        self.transport.location()
    }

    async fn read_flash_partitions(transport: &mut UsbTransport) -> Result<u16, ReaderError> {
        let flash = startup("read flash layout", transport.command(&[0x3e]).await)?;
        startup("read flash layout", partition_count(&flash))
    }

    async fn reopen_after_reset(location: &ReaderLocation) -> Result<UsbTransport, ReaderError> {
        for attempt in 0..20 {
            match UsbTransport::reopen(location).await {
                Ok(transport) => return Ok(transport),
                Err(TransportError::ReaderNotFound) if attempt + 1 < 20 => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(TransportError::ReaderNotFound.into())
    }

    async fn open_with_recovery(
        mut transport: UsbTransport,
        calibration: &Path,
    ) -> Result<Self, ReaderError> {
        let location = transport.location().clone();
        match Self::read_flash_partitions(&mut transport).await {
            Ok(partitions) => Self::initialize(transport, partitions, calibration).await,
            Err(error) if should_reset_before_retry(&error) => {
                let _ = transport.reset().await;
                let mut transport = Self::reopen_after_reset(&location).await?;
                let partitions = Self::read_flash_partitions(&mut transport).await?;
                Self::initialize(transport, partitions, calibration).await
            }
            Err(error) => Err(error),
        }
    }

    async fn initialize(
        mut transport: UsbTransport,
        partitions: u16,
        calibration: &Path,
    ) -> Result<Self, ReaderError> {
        let (vendor, product) = transport.id();
        let blobs = device_blobs(vendor, product).ok_or(TransportError::ReaderNotFound)?;
        if partitions == 0 {
            return Err(ReaderError::ProvisioningRequired(
                "reader flash has no partitions",
            ));
        }

        let reply = startup("read boot ROM info", transport.command(&[1]).await)?;
        startup("read boot ROM info", checked(&reply))?;
        let reply = startup("check boot state", transport.command(&[0x19]).await)?;
        startup("check boot state", checked(&reply))?;
        let boot_firmware = startup(
            "read boot firmware info",
            transport.command(&[0x43, 2]).await,
        )?;
        let reply = startup(
            "initialize sensor firmware",
            transport.command(blobs.init_hardcoded).await,
        )?;
        startup("initialize sensor firmware", checked(&reply))?;
        if startup("read boot firmware info", status(&boot_firmware))? != 0 {
            return Err(ReaderError::ProvisioningRequired(
                "reader boot firmware is unavailable",
            ));
        }

        let reply = startup(
            "read pairing data",
            transport.command(&read_command(1, 0, 0x1000)).await,
        )?;
        let (product, serial) = host_identity();
        let pairing_data = startup("read pairing data", read_reply(&reply))?;
        let pairing = Pairing::from_flash(pairing_data, &product, &serial)?;
        let session = startup(
            "open encrypted session",
            Session::open(&mut transport, &pairing).await,
        )?;
        let reply = startup(
            "read firmware extension info",
            session.command(&mut transport, &[0x43, 2]).await,
        )?;
        let firmware = startup("read firmware extension info", firmware(&reply))?.ok_or(
            ReaderError::ProvisioningRequired("reader firmware extension is missing"),
        )?;
        let sensor = load_sensor(&session, &mut transport).await?;
        let calibration = std::fs::read(calibration).map_err(|_| {
            ReaderError::ProvisioningRequired("host calibration file is unavailable")
        })?;
        validate_calibration(&session, &mut transport).await?;
        let identify_command = scan_command(
            sensor.rom,
            sensor.product,
            sensor.id,
            &sensor.factory,
            sensor.factory_image.as_deref(),
            &calibration,
            ScanMode::Verify,
        )?;
        let enroll_command = scan_command(
            sensor.rom,
            sensor.product,
            sensor.id,
            &sensor.factory,
            sensor.factory_image.as_deref(),
            &calibration,
            ScanMode::Enroll,
        )?;
        let storage = startup(
            "find enrollment storage",
            session.command(&mut transport, find_windsor_storage()).await,
        )?;
        if startup("find enrollment storage", decode_storage_id(&storage))?.is_none() {
            return Err(ReaderError::ProvisioningRequired(
                "reader enrollment database is missing",
            ));
        }
        Ok(Self {
            transport,
            session,
            identify_command,
            enroll_command,
            write_enable: blobs.db_write_enable,
            firmware,
        })
    }

    pub async fn lookup(&mut self, sid: &Sid) -> Result<Option<User>, ReaderError> {
        let storage = self
            .session
            .command(&mut self.transport, find_windsor_storage())
            .await?;
        let storage_id = decode_storage_id(&storage)?.ok_or(ReaderError::ProvisioningRequired(
            "reader enrollment database is missing",
        ))?;
        let reply = self
            .session
            .command(&mut self.transport, &find_user(storage_id, sid))
            .await?;
        let user = decode_user(&reply)?;
        if user.as_ref().is_some_and(|user| &user.sid != sid) {
            return Err(ReaderError::InvalidReply(
                "user record SID did not match the request",
            ));
        }
        Ok(user)
    }

    pub async fn verify(
        &mut self,
        record: u16,
        operation: OperationId,
        cancel: &CancellationToken,
        progress: impl FnMut(VerifyStage) + Send,
    ) -> Result<bool, ReaderError> {
        Ok(verify_account(
            &self.session,
            &mut self.transport,
            &self.identify_command,
            record,
            operation,
            cancel,
            progress,
        )
        .await?)
    }

    pub async fn enroll(
        &mut self,
        sid: &Sid,
        subtype: u16,
        operation: OperationId,
        cancel: &CancellationToken,
        progress: impl FnMut(EnrollStage) + Send,
    ) -> Result<(), ReaderError> {
        let mut channel = EncryptedChannel {
            session: &self.session,
            transport: &mut self.transport,
        };
        let request = Enrollment {
            capture: &self.enroll_command,
            write_enable: self.write_enable,
            sid,
            subtype,
            operation,
            cancel,
        };
        Ok(enroll::enroll(&mut channel, request, progress).await?)
    }

    pub async fn delete(&mut self, sid: &Sid) -> Result<(), ReaderError> {
        let mut channel = EncryptedChannel {
            session: &self.session,
            transport: &mut self.transport,
        };
        Ok(enroll::delete(&mut channel, sid).await?)
    }

    pub async fn shutdown(mut self) -> Result<(), ReaderError> {
        let reply = self.session.command(&mut self.transport, &[5, 2, 0]).await;
        let reset = self.transport.reset().await;
        match reply {
            Ok(reply) => {
                checked(&reply)?;
            }
            Err(SessionError::Transport(TransportError::Disconnected)) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        reset?;
        Ok(())
    }
}

fn startup<T, E: Into<ReaderError>>(
    operation: &'static str,
    result: Result<T, E>,
) -> Result<T, ReaderError> {
    result.map_err(|error| ReaderError::Startup(operation, Box::new(error.into())))
}

fn should_reset_before_retry(error: &ReaderError) -> bool {
    matches!(
        error,
        ReaderError::Startup("read flash layout", inner)
            if matches!(
                inner.as_ref(),
                ReaderError::Transport(
                    TransportError::Deadline
                        | TransportError::Transfer(_)
                        | TransportError::ReopenRequired
                ) | ReaderError::Wire(
                    WireError::Status(_) | WireError::Truncated | WireError::TrailingData
                )
            )
    )
}

fn host_identity() -> (String, String) {
    match (
        std::fs::read_to_string("/sys/class/dmi/id/product_name"),
        std::fs::read_to_string("/sys/class/dmi/id/product_serial"),
    ) {
        (Ok(product), Ok(serial)) => (product.trim().into(), serial.trim().into()),
        _ => ("VirtualBox".into(), "0".into()),
    }
}

struct SensorData {
    rom: Rom,
    product: u8,
    id: u32,
    factory: Vec<u8>,
    factory_image: Option<Vec<u8>>,
}

async fn load_sensor(
    session: &Session,
    transport: &mut impl Transport,
) -> Result<SensorData, ReaderError> {
    let reply = startup("identify sensor", session.command(transport, &[0x75]).await)?;
    let body = startup("identify sensor", checked(&reply))?;
    if body.len() != 8 || body[..4] != [0; 4] {
        return Err(ReaderError::InvalidReply("sensor identity"));
    }
    let version = u16::from_le_bytes(body[4..6].try_into().unwrap());
    let major = u16::from_le_bytes(body[6..].try_into().unwrap());
    let id = sensor_model(major, version).ok_or(ProgramError::UnsupportedSensor)?;

    let reply = startup("read ROM info", session.command(transport, &[1]).await)?;
    let rom = startup("read ROM info", checked(&reply))?
        .get(..16)
        .ok_or(ReaderError::InvalidReply("ROM information"))?;
    let product = rom[11];
    let rom = Rom {
        build: u32::from_le_bytes(rom[4..8].try_into().unwrap()),
        major: rom[8].into(),
        minor: rom[9].into(),
        u1: rom[15].into(),
    };

    let reply = startup(
        "read factory calibration data",
        session
            .command(transport, &[0x6f, 0, 0x0e, 0, 0, 0, 0, 0, 0])
            .await,
    )?;
    let mut body = startup("read factory calibration data", checked(&reply))?;
    let (header, rest) = body
        .split_at_checked(8)
        .ok_or(ReaderError::InvalidReply("factory data header"))?;
    body = rest;
    let records = u32::from_le_bytes(header[4..8].try_into().unwrap());
    let mut factory = None;
    let mut factory_image = None;
    for _ in 0..records {
        let (header, rest) = body
            .split_at_checked(12)
            .ok_or(ReaderError::InvalidReply("factory data record header"))?;
        let length = u16::from_le_bytes(header[4..6].try_into().unwrap());
        let kind = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let (value, rest) = rest
            .split_at_checked(length.into())
            .ok_or(ReaderError::InvalidReply("factory data record"))?;
        body = rest;
        match kind {
            3 => factory = value.get(4..).map(<[u8]>::to_vec),
            7 => factory_image = value.get(4..).map(<[u8]>::to_vec),
            _ => {}
        }
    }
    if !body.is_empty() {
        return Err(ReaderError::InvalidReply("trailing factory data"));
    }
    Ok(SensorData {
        rom,
        product,
        id,
        factory: factory.ok_or(ReaderError::InvalidReply(
            "missing factory calibration values",
        ))?,
        factory_image,
    })
}

async fn validate_calibration(
    session: &Session,
    transport: &mut impl Transport,
) -> Result<(), ReaderError> {
    let reply = startup(
        "read flash calibration header",
        session.command(transport, &read_command(6, 0, 0x44)).await,
    )?;
    let bytes = startup("read flash calibration header", read_reply(&reply))?;
    let invalid =
        || ReaderError::ProvisioningRequired("reader flash calibration is missing or invalid");
    if bytes.len() != 0x44 || bytes[..2] != [2, 0x50] || bytes[36..].iter().any(|&b| b != 0) {
        return Err(invalid());
    }
    let size = u32::from(u16::from_le_bytes(bytes[2..4].try_into().unwrap()));
    if size == 0 {
        return Err(invalid());
    }
    let mut remaining = size as usize;
    let mut hasher = Sha256::new();
    for offset in (0x44..0x44 + size).step_by(0x1000) {
        let reply = startup(
            "read flash calibration data",
            session
                .command(transport, &read_command(6, offset, 0x1000))
                .await,
        )?;
        let bytes = startup("read flash calibration data", read_reply(&reply))?;
        let needed = remaining.min(0x1000);
        let bytes = bytes.get(..needed).ok_or_else(invalid)?;
        hasher.update(bytes);
        remaining -= needed;
    }
    if hasher.finalize().as_slice() != &bytes[4..36] {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_only_after_initial_flash_probe_desync_or_timeout() {
        assert!(should_reset_before_retry(&ReaderError::Startup(
            "read flash layout",
            Box::new(ReaderError::Wire(WireError::Status(0xcd23))),
        )));
        assert!(should_reset_before_retry(&ReaderError::Startup(
            "read flash layout",
            Box::new(ReaderError::Transport(TransportError::Deadline)),
        )));
        assert!(!should_reset_before_retry(&ReaderError::Startup(
            "read flash layout",
            Box::new(ReaderError::Transport(TransportError::Disconnected)),
        )));
        assert!(!should_reset_before_retry(&ReaderError::Startup(
            "read pairing data",
            Box::new(ReaderError::Wire(WireError::Status(0x0401))),
        )));
        assert!(!should_reset_before_retry(
            &ReaderError::ProvisioningRequired("reader flash has no partitions")
        ));
    }
}
