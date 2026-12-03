mod scripted;

#[cfg(target_os = "linux")]
mod usb;

pub use scripted::{ScriptStep, ScriptedTransport, Transfer};
#[cfg(target_os = "linux")]
pub(crate) use usb::ReaderLocation;
#[cfg(target_os = "linux")]
pub use usb::UsbTransport;

use std::{error::Error, fmt, future::Future, str::FromStr};
pub use tokio_util::sync::CancellationToken;

pub const SUPPORTED_READERS: [(u16, u16); 4] = [
    (0x138a, 0x0090),
    (0x138a, 0x0097),
    (0x138a, 0x009d),
    (0x06cb, 0x009a),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePath {
    pub bus: u8,
    pub address: u8,
}

impl FromStr for DevicePath {
    type Err = TransportError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        let invalid = || TransportError::InvalidDevicePath;
        let (bus, address) = path
            .strip_prefix("usb-")
            .and_then(|value| value.split_once('-'))
            .ok_or_else(invalid)?;
        if [bus, address]
            .iter()
            .any(|value| !value.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(invalid());
        }
        Ok(Self {
            bus: bus.parse().map_err(|_| invalid())?,
            address: address.parse().map_err(|_| invalid())?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationId(pub u64);

#[derive(Debug, PartialEq, Eq)]
pub struct Interrupt {
    pub operation: OperationId,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub enum TransportError {
    InvalidDevicePath,
    ReaderNotFound,
    Cancelled,
    Disconnected,
    Deadline,
    ReopenRequired,
    ShortWrite,
    UnexpectedScriptStep,
    Usb(nusb::Error),
    Transfer(nusb::transfer::TransferError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDevicePath => f.write_str("device path must be usb-<busnum>-<address>"),
            Self::ReaderNotFound => f.write_str("no matching supported USB reader found"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::Disconnected => f.write_str("reader disconnected"),
            Self::Deadline => f.write_str("USB transfer deadline expired"),
            Self::ReopenRequired => f.write_str("USB channel must be reopened"),
            Self::ShortWrite => f.write_str("incomplete USB command write"),
            Self::UnexpectedScriptStep => f.write_str("unexpected scripted USB transfer"),
            Self::Usb(error) => write!(f, "USB setup failed: {error}"),
            Self::Transfer(error) => write!(f, "USB transfer failed: {error}"),
        }
    }
}

impl Error for TransportError {}

pub trait Transport: Send {
    fn command(
        &mut self,
        bytes: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send;

    fn interrupt(
        &mut self,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Interrupt, TransportError>> + Send;

    fn image(
        &mut self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send;
}
