use super::{
    CancellationToken, DevicePath, Interrupt, OperationId, SUPPORTED_READERS, Transport,
    TransportError,
};
use nusb::{
    Device, DeviceInfo, Endpoint,
    transfer::{
        Buffer, Bulk, BulkOrInterrupt, Completion, EndpointDirection, In,
        Interrupt as InterruptEndpoint, Out, TransferError,
    },
};
use std::{future::pending, time::Duration};
use tokio::time::timeout;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const IMAGE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const COMMAND_OUT: u8 = 0x01;
const COMMAND_IN: u8 = 0x81;
const IMAGE_IN: u8 = 0x82;
const INTERRUPT_IN: u8 = 0x83;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReaderLocation {
    bus: u8,
    ports: Vec<u8>,
    id: (u16, u16),
    serial: Option<String>,
}

impl From<&DeviceInfo> for ReaderLocation {
    fn from(info: &DeviceInfo) -> Self {
        Self {
            bus: info.busnum(),
            ports: info.port_chain().to_vec(),
            id: (info.vendor_id(), info.product_id()),
            serial: info.serial_number().map(str::to_owned),
        }
    }
}

pub struct UsbTransport {
    device: Device,
    location: ReaderLocation,
    command_out: Endpoint<Bulk, Out>,
    command_in: Endpoint<Bulk, In>,
    interrupt_in: Endpoint<InterruptEndpoint, In>,
    image_in: Endpoint<Bulk, In>,
}

impl UsbTransport {
    pub async fn open(path: Option<DevicePath>) -> Result<Self, TransportError> {
        let info = nusb::list_devices()
            .await
            .map_err(TransportError::Usb)?
            .find(|info| {
                SUPPORTED_READERS.contains(&(info.vendor_id(), info.product_id()))
                    && path.is_none_or(|path| {
                        info.busnum() == path.bus && info.device_address() == path.address
                    })
            })
            .ok_or(TransportError::ReaderNotFound)?;
        Self::open_info(info).await
    }

    pub(crate) async fn reopen(location: &ReaderLocation) -> Result<Self, TransportError> {
        let info = nusb::list_devices()
            .await
            .map_err(TransportError::Usb)?
            .find(|info| ReaderLocation::from(info) == *location)
            .ok_or(TransportError::ReaderNotFound)?;
        Self::open_info(info).await
    }

    async fn open_info(info: DeviceInfo) -> Result<Self, TransportError> {
        let location = ReaderLocation::from(&info);
        let device = info.open().await.map_err(TransportError::Usb)?;
        let configuration = device
            .configurations()
            .next()
            .map(|configuration| configuration.configuration_value())
            .unwrap_or(1);
        device
            .set_configuration(configuration)
            .await
            .map_err(TransportError::Usb)?;
        let interface = device
            .claim_interface(0)
            .await
            .map_err(TransportError::Usb)?;
        Ok(Self {
            location,
            command_out: interface
                .endpoint(COMMAND_OUT)
                .map_err(TransportError::Usb)?,
            command_in: interface
                .endpoint(COMMAND_IN)
                .map_err(TransportError::Usb)?,
            interrupt_in: interface
                .endpoint(INTERRUPT_IN)
                .map_err(TransportError::Usb)?,
            image_in: interface.endpoint(IMAGE_IN).map_err(TransportError::Usb)?,
            device,
        })
    }

    pub fn id(&self) -> (u16, u16) {
        self.location.id
    }

    pub(crate) fn location(&self) -> &ReaderLocation {
        &self.location
    }

    pub async fn reset(self) -> Result<(), TransportError> {
        let Self {
            device,
            command_out,
            command_in,
            interrupt_in,
            image_in,
            ..
        } = self;
        drop((command_out, command_in, interrupt_in, image_in));
        device.reset().await.map_err(TransportError::Usb)
    }

    fn check_pending(&self) -> Result<(), TransportError> {
        if self.command_out.pending()
            + self.command_in.pending()
            + self.image_in.pending()
            + self.interrupt_in.pending()
            != 0
        {
            return Err(TransportError::ReopenRequired);
        }
        Ok(())
    }
}

async fn cancellation(cancel: Option<&CancellationToken>) {
    match cancel {
        Some(cancel) => cancel.cancelled().await,
        None => pending().await,
    }
}

async fn deadline(limit: Option<Duration>) {
    match limit {
        Some(limit) => tokio::time::sleep(limit).await,
        None => pending().await,
    }
}

async fn transfer<E: BulkOrInterrupt, D: EndpointDirection>(
    endpoint: &mut Endpoint<E, D>,
    buffer: Buffer,
    cancel: Option<&CancellationToken>,
    limit: Option<Duration>,
) -> Result<Completion, TransportError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(TransportError::Cancelled);
    }
    crate::contract::event(match endpoint.endpoint_address() {
        COMMAND_OUT => "usb.command.write",
        COMMAND_IN => "usb.reply.read",
        IMAGE_IN => "usb.image.read",
        INTERRUPT_IN => "usb.interrupt.read",
        _ => unreachable!(),
    });
    endpoint.submit(buffer);
    let interrupted = tokio::select! {
        biased;
        () = cancellation(cancel) => TransportError::Cancelled,
        completion = endpoint.next_complete() => {
            completion.status.map_err(transfer_error)?;
            return Ok(completion);
        }
        () = deadline(limit) => TransportError::Deadline,
    };
    endpoint.cancel_all();
    match timeout(DRAIN_TIMEOUT, endpoint.next_complete()).await {
        Ok(completion) if completion.status == Err(TransferError::Disconnected) => {
            Err(TransportError::Disconnected)
        }
        Ok(_) => Err(interrupted),
        Err(_) => Err(TransportError::ReopenRequired),
    }
}

fn transfer_error(error: TransferError) -> TransportError {
    match error {
        TransferError::Disconnected => TransportError::Disconnected,
        other => TransportError::Transfer(other),
    }
}

async fn read<E: BulkOrInterrupt>(
    endpoint: &mut Endpoint<E, In>,
    length: usize,
    cancel: Option<&CancellationToken>,
    limit: Option<Duration>,
) -> Result<Vec<u8>, TransportError> {
    let packet_size = endpoint.max_packet_size();
    let buffer = Buffer::new(length.div_ceil(packet_size) * packet_size);
    let completion = transfer(endpoint, buffer, cancel, limit).await?;
    Ok(completion.buffer.into_vec())
}

impl Transport for UsbTransport {
    async fn command(&mut self, bytes: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.check_pending()?;
        let mut buffer = Buffer::new(bytes.len());
        buffer.extend_from_slice(bytes);
        let completion =
            transfer(&mut self.command_out, buffer, None, Some(COMMAND_TIMEOUT)).await?;
        if completion.actual_len != bytes.len() {
            return Err(TransportError::ShortWrite);
        }
        read(
            &mut self.command_in,
            100 * 1024,
            None,
            Some(COMMAND_TIMEOUT),
        )
        .await
    }

    async fn interrupt(
        &mut self,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> Result<Interrupt, TransportError> {
        self.check_pending()?;
        let bytes = read(&mut self.interrupt_in, 1024, Some(cancel), None).await?;
        Ok(Interrupt { operation, bytes })
    }

    async fn image(&mut self, cancel: &CancellationToken) -> Result<Vec<u8>, TransportError> {
        self.check_pending()?;
        read(
            &mut self.image_in,
            1024 * 1024,
            Some(cancel),
            Some(IMAGE_TIMEOUT),
        )
        .await
    }
}
