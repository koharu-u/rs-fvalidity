use super::{Reader, ReaderError};
use crate::{
    protocol::database::Sid,
    sensor::{
        enroll::EnrollStage,
        tables::finger_name,
        verify::{ScanError, VerifyStage},
    },
    transport::{CancellationToken, DevicePath, OperationId, ReaderLocation},
};
use std::{
    error::Error,
    fmt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

const REQUEST_CAPACITY: usize = 8;

#[derive(Debug)]
pub enum WorkerError {
    Busy,
    Closed,
    Suspended,
    NoEnrolledPrints,
    Cancelled,
    Reader(ReaderError),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("reader is busy"),
            Self::Closed => f.write_str("device worker is closed"),
            Self::Suspended => f.write_str("reader is suspended"),
            Self::NoEnrolledPrints => f.write_str("No enrolled prints found"),
            Self::Cancelled => f.write_str("operation was cancelled"),
            Self::Reader(error) => error.fmt(f),
        }
    }
}

impl Error for WorkerError {}

impl From<ReaderError> for WorkerError {
    fn from(error: ReaderError) -> Self {
        Self::Reader(error)
    }
}

type Result<T> = std::result::Result<T, WorkerError>;
type Response<T> = oneshot::Sender<Result<T>>;

pub enum VerificationEvent {
    Stage(VerifyStage),
    Finished(std::result::Result<bool, ReaderError>, oneshot::Sender<()>),
}

pub enum EnrollmentEvent {
    Stage(EnrollStage),
    Finished(bool, oneshot::Sender<()>),
}

pub struct Verification {
    pub operation: OperationId,
    start: oneshot::Sender<()>,
    events: mpsc::UnboundedReceiver<VerificationEvent>,
}

impl Verification {
    pub fn begin(self) -> mpsc::UnboundedReceiver<VerificationEvent> {
        let _ = self.start.send(());
        self.events
    }
}

pub(crate) struct OperationReservation<'a> {
    worker: &'a DeviceWorker,
    active: Active,
}

impl OperationReservation<'_> {
    pub(crate) async fn verify(self, sid: Sid) -> Result<Verification> {
        if self.active.cancel.is_cancelled() {
            return Err(WorkerError::Cancelled);
        }
        self.worker
            .request(|response| Request::Verify(sid, self.active, response))
            .await
    }
    pub(crate) async fn enroll(
        self,
        sid: Sid,
        subtype: u16,
    ) -> Result<mpsc::UnboundedReceiver<EnrollmentEvent>> {
        if self.active.cancel.is_cancelled() {
            return Err(WorkerError::Cancelled);
        }
        self.worker
            .request(|response| Request::Enroll(sid, subtype, self.active, response))
            .await
    }
}

struct Active {
    operation: OperationId,
    cancel: CancellationToken,
    current: Arc<Mutex<Option<(OperationId, CancellationToken)>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.current.lock().unwrap().take();
    }
}

enum Request {
    List(Sid, Response<Vec<&'static str>>),
    Verify(Sid, Active, Response<Verification>),
    Enroll(
        Sid,
        u16,
        Active,
        Response<mpsc::UnboundedReceiver<EnrollmentEvent>>,
    ),
    Delete(Sid, OwnedSemaphorePermit, Response<()>),
    Suspend(Response<()>),
    Resume(Response<()>),
    Shutdown(Response<()>),
}

#[derive(Clone)]
pub struct DeviceWorker {
    requests: mpsc::Sender<Request>,
    operation_slot: Arc<Semaphore>,
    current: Arc<Mutex<Option<(OperationId, CancellationToken)>>>,
    next: Arc<AtomicU64>,
}

impl DeviceWorker {
    pub async fn open(path: Option<DevicePath>, calibration: PathBuf) -> Result<Self> {
        let reader = Reader::open(path, &calibration).await?;
        let (requests, receiver) = mpsc::channel(REQUEST_CAPACITY);
        tokio::spawn(run(receiver, calibration, reader));
        Ok(Self {
            requests,
            operation_slot: Arc::new(Semaphore::new(1)),
            current: Arc::new(Mutex::new(None)),
            next: Arc::new(AtomicU64::new(1)),
        })
    }

    async fn request<T>(&self, request: impl FnOnce(Response<T>) -> Request) -> Result<T> {
        let (send, response) = oneshot::channel();
        self.requests
            .send(request(send))
            .await
            .map_err(|_| WorkerError::Closed)?;
        response.await.map_err(|_| WorkerError::Closed)?
    }

    pub async fn list(&self, sid: Sid) -> Result<Vec<&'static str>> {
        let _permit = self
            .operation_slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkerError::Busy)?;
        self.request(|response| Request::List(sid, response)).await
    }

    pub async fn start_verify(&self, sid: Sid) -> Result<Verification> {
        self.reserve_operation()?.verify(sid).await
    }

    pub(crate) fn reserve_operation(&self) -> Result<OperationReservation<'_>> {
        let permit = self
            .operation_slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkerError::Busy)?;
        let operation = OperationId(self.next.fetch_add(1, Ordering::Relaxed));
        let cancel = CancellationToken::new();
        *self.current.lock().unwrap() = Some((operation, cancel.clone()));
        let active = Active {
            operation,
            cancel,
            current: self.current.clone(),
            _permit: permit,
        };
        Ok(OperationReservation {
            worker: self,
            active,
        })
    }

    pub async fn delete(&self, sid: Sid) -> Result<()> {
        let permit = self
            .operation_slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkerError::Busy)?;
        self.request(|response| Request::Delete(sid, permit, response))
            .await
    }

    pub fn cancel(&self) {
        if let Some((_, token)) = &*self.current.lock().unwrap() {
            token.cancel();
        }
    }

    pub async fn suspend(&self) -> Result<()> {
        self.cancel();
        self.request(Request::Suspend).await
    }

    pub async fn resume(&self) -> Result<()> {
        self.cancel();
        self.request(Request::Resume).await
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.operation_slot.close();
        self.cancel();
        self.request(Request::Shutdown).await
    }
}

struct State {
    reader: Option<Reader>,
    location: ReaderLocation,
    calibration: PathBuf,
    suspended: bool,
}

impl State {
    async fn ready(&mut self) -> Result<&mut Reader> {
        if self.suspended {
            return Err(WorkerError::Suspended);
        }
        if self.reader.is_none() {
            self.reader = Some(Reader::reopen(&self.location, &self.calibration).await?);
        }
        Ok(self.reader.as_mut().unwrap())
    }

    async fn lookup(&mut self, sid: &Sid) -> Result<Option<crate::protocol::database::User>> {
        let result = self.ready().await?.lookup(sid).await;
        if result.is_err() {
            self.reader.take();
        }
        Ok(result?)
    }

    async fn resume(&mut self) -> Result<()> {
        self.suspended = false;
        self.reader.take();
        let reader = match Reader::reopen(&self.location, &self.calibration).await {
            Ok(reader) => reader,
            Err(_) => Reader::reopen(&self.location, &self.calibration).await?,
        };
        self.reader = Some(reader);
        Ok(())
    }

    async fn verify(&mut self, sid: Sid, active: Active, response: Response<Verification>) {
        let result = self.lookup(&sid).await.and_then(|user| {
            user.filter(|user| !user.fingers.is_empty())
                .ok_or(WorkerError::NoEnrolledPrints)
        });
        let user = match result {
            Ok(user) => user,
            Err(error) => {
                let _ = response.send(Err(error));
                return;
            }
        };
        let (start, proceed) = oneshot::channel();
        let (events, receive) = mpsc::unbounded_channel();
        if response
            .send(Ok(Verification {
                operation: active.operation,
                start,
                events: receive,
            }))
            .is_err()
        {
            return;
        }
        let started = tokio::select! {
            biased;
            result = proceed => result.is_ok(),
            () = active.cancel.cancelled() => false,
        };
        let result = if started {
            self.reader
                .as_mut()
                .unwrap()
                .verify(user.record_id, active.operation, &active.cancel, |stage| {
                    let _ = events.send(VerificationEvent::Stage(stage));
                })
                .await
        } else {
            Err(ReaderError::Scan(ScanError::Cancelled))
        };
        if matches!(result, Err(ref error) if !matches!(error, ReaderError::Scan(ScanError::Cancelled)))
        {
            self.reader.take();
        }
        let (ack, sent) = oneshot::channel();
        if events
            .send(VerificationEvent::Finished(result, ack))
            .is_ok()
        {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), sent).await;
        }
    }
    async fn enroll(
        &mut self,
        sid: Sid,
        subtype: u16,
        active: Active,
        response: Response<mpsc::UnboundedReceiver<EnrollmentEvent>>,
    ) {
        let reader = match self.ready().await {
            Ok(reader) => reader,
            Err(error) => {
                let _ = response.send(Err(error));
                return;
            }
        };
        let (events, receive) = mpsc::unbounded_channel();
        if response.send(Ok(receive)).is_err() {
            return;
        }
        let result = reader
            .enroll(&sid, subtype, active.operation, &active.cancel, |stage| {
                let _ = events.send(EnrollmentEvent::Stage(stage));
            })
            .await;
        if matches!(result, Err(ref error) if !matches!(error, ReaderError::Scan(ScanError::Cancelled)))
        {
            self.reader.take();
        }
        let (ack, sent) = oneshot::channel();
        if events
            .send(EnrollmentEvent::Finished(result.is_ok(), ack))
            .is_ok()
        {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), sent).await;
        }
    }
}

async fn run(mut requests: mpsc::Receiver<Request>, calibration: PathBuf, reader: Reader) {
    let mut state = State {
        location: reader.location().clone(),
        reader: Some(reader),
        calibration,
        suspended: false,
    };
    while let Some(request) = requests.recv().await {
        match request {
            Request::List(sid, response) => {
                let result = state.lookup(&sid).await.map(|user| {
                    user.map(|user| {
                        user.fingers
                            .iter()
                            .map(|finger| finger_name(finger.subtype))
                            .collect()
                    })
                    .unwrap_or_default()
                });
                let _ = response.send(result);
            }
            Request::Verify(sid, active, response) => state.verify(sid, active, response).await,
            Request::Enroll(sid, subtype, active, response) => {
                state.enroll(sid, subtype, active, response).await
            }
            Request::Delete(sid, _permit, response) => {
                let result = match state.ready().await {
                    Ok(reader) => reader.delete(&sid).await.map_err(WorkerError::Reader),
                    Err(error) => Err(error),
                };
                if matches!(result, Err(WorkerError::Reader(_))) {
                    state.reader.take();
                }
                let _ = response.send(result);
            }
            Request::Suspend(response) => {
                state.suspended = true;
                state.reader.take();
                let _ = response.send(Ok(()));
            }
            Request::Resume(response) => {
                let _ = response.send(state.resume().await);
            }
            Request::Shutdown(response) => {
                let result = match state.reader.take() {
                    Some(reader) => reader.shutdown().await.map_err(WorkerError::Reader),
                    None => Ok(()),
                };
                let _ = response.send(result);
                return;
            }
        }
    }
    if let Some(reader) = state.reader.take() {
        let _ = reader.shutdown().await;
    }
}
