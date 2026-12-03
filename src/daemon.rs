use crate::{
    contract,
    device::{DeviceWorker, EnrollmentEvent, VerificationEvent, WorkerError},
    protocol::database::Sid,
    sensor::{enroll::EnrollStage, tables::FINGER_NAMES, verify::VerifyStage},
    transport::DevicePath,
};
use futures_util::StreamExt;
use serde_yaml::Value;
use std::{
    collections::HashMap,
    error::Error,
    io,
    path::{Path, PathBuf},
};
use zbus::{
    Connection, DBusError, Proxy,
    fdo::DBusProxy,
    names::{BusName, UniqueName},
    object_server::SignalEmitter,
    zvariant::ObjectPath,
};

const DEVICE_PATH: &str = "/io/github/uunicorn/Fprint/Device";
const MANAGER_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const MANAGER_INTERFACE: &str = "net.reactivated.Fprint.Manager";

#[derive(Debug, DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
enum DeviceError {
    NoEnrolledPrints(String),
    AlreadyInUse(String),
    Internal(String),
    NotSupported(String),
    #[zbus(error)]
    ZBus(zbus::Error),
}

impl From<WorkerError> for DeviceError {
    fn from(error: WorkerError) -> Self {
        match error {
            WorkerError::NoEnrolledPrints => Self::NoEnrolledPrints(error.to_string()),
            WorkerError::Busy => Self::AlreadyInUse(error.to_string()),
            _ => Self::Internal(error.to_string()),
        }
    }
}

pub struct Accounts {
    overrides: HashMap<String, String>,
}

impl Accounts {
    pub fn load(directory: &Path) -> Result<Self, Box<dyn Error>> {
        let path = directory.join("dbus-service.yaml");
        let source = match std::fs::read_to_string(&path) {
            Ok(source) => source,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    overrides: HashMap::new(),
                });
            }
            Err(error) => return Err(error.into()),
        };
        let config: Value = serde_yaml::from_str(&source)?;
        let map = config
            .get("user_to_sid")
            .ok_or("missing user_to_sid mapping in dbus-service.yaml")?;
        let overrides = match map {
            Value::Null => HashMap::new(),
            Value::Mapping(entries) => entries
                .iter()
                .map(|(user, sid)| {
                    let user = user.as_str().ok_or("user_to_sid keys must be strings")?;
                    let sid = sid.as_str().ok_or("user_to_sid values must be strings")?;
                    Ok((user.to_owned(), sid.to_owned()))
                })
                .collect::<Result<_, &str>>()?,
            _ => return Err("user_to_sid must be a mapping".into()),
        };
        Ok(Self { overrides })
    }

    async fn sid(&self, account: &str) -> Result<Sid, DeviceError> {
        let lookup_name = account.to_owned();
        let user = tokio::task::spawn_blocking(move || nix::unistd::User::from_name(&lookup_name))
            .await
            .map_err(|error| DeviceError::Internal(error.to_string()))?
            .map_err(|error| DeviceError::Internal(error.to_string()))?
            .ok_or_else(|| DeviceError::Internal("unknown account".into()))?;
        match self.overrides.get(account) {
            Some(sid) => sid
                .parse()
                .map_err(|error: crate::protocol::database::WireError| {
                    DeviceError::Internal(error.to_string())
                }),
            None => Ok(Sid::for_uid(user.uid.as_raw())),
        }
    }
}

struct Device {
    accounts: Accounts,
    worker: DeviceWorker,
    debug: bool,
    allow_enrollment: bool,
}

#[zbus::interface(name = "io.github.uunicorn.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(&self, user: &str) -> Result<Vec<&'static str>, DeviceError> {
        contract::event("dbus.ListEnrolledFingers");
        Ok(self.worker.list(self.accounts.sid(user).await?).await?)
    }

    async fn verify_start(
        &self,
        user: &str,
        _finger: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), DeviceError> {
        contract::event("dbus.VerifyStart");
        let reservation = self.worker.reserve_operation()?;
        let verification = reservation.verify(self.accounts.sid(user).await?).await?;
        contract::event("dbus.VerifyFingerSelected.any");
        Self::verify_finger_selected(&emitter, "any")
            .await
            .map_err(DeviceError::ZBus)?;
        let mut events = verification.begin();
        let debug = self.debug;
        let emitter = emitter.to_owned();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    VerificationEvent::Stage(stage) => {
                        if debug {
                            eprintln!("verify stage: {stage:?}");
                        }
                        if stage == VerifyStage::Retry {
                            contract::event("dbus.VerifyStatus.verify-retry-scan");
                            let _ = Self::verify_status(&emitter, "verify-retry-scan", false).await;
                        }
                    }
                    VerificationEvent::Finished(outcome, ack) => {
                        if debug && let Err(error) = &outcome {
                            eprintln!("verify failed: {error}");
                        }
                        let matched = matches!(outcome, Ok(true));
                        let result = if matched {
                            "verify-match"
                        } else {
                            "verify-no-match"
                        };
                        contract::event(if matched {
                            "dbus.VerifyStatus.verify-match"
                        } else {
                            "dbus.VerifyStatus.verify-no-match"
                        });
                        let _ = Self::verify_status(&emitter, result, true).await;
                        let _ = ack.send(());
                        break;
                    }
                }
            }
        });
        Ok(())
    }

    fn cancel(&self) {
        contract::event("dbus.Cancel");
        self.worker.cancel();
    }

    async fn suspend(&self) -> Result<(), DeviceError> {
        contract::event("dbus.Suspend");
        Ok(self.worker.suspend().await?)
    }

    async fn resume(&self) -> Result<(), DeviceError> {
        contract::event("dbus.Resume");
        self.worker.resume().await?;
        contract::event("dbus.Resume.complete");
        Ok(())
    }

    async fn enroll_start(
        &self,
        user: &str,
        finger_name: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), DeviceError> {
        if !self.allow_enrollment {
            return Err(DeviceError::NotSupported(
                "enrollment requires --allow-enrollment".into(),
            ));
        }
        contract::event("dbus.EnrollStart");
        let reservation = self.worker.reserve_operation()?;
        let Some(&(subtype, _)) = FINGER_NAMES.iter().find(|(_, name)| *name == finger_name) else {
            contract::event("dbus.EnrollStatus.enroll-failed");
            return Self::enroll_status(&emitter, "enroll-failed", true)
                .await
                .map_err(DeviceError::ZBus);
        };
        let mut events = reservation
            .enroll(self.accounts.sid(user).await?, subtype)
            .await?;
        let emitter = emitter.to_owned();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                let (status, terminal, marker, ack) = match event {
                    EnrollmentEvent::Stage(EnrollStage::Retry) => (
                        "enroll-retry-scan",
                        false,
                        "dbus.EnrollStatus.enroll-retry-scan",
                        None,
                    ),
                    EnrollmentEvent::Stage(EnrollStage::SampleAccepted) => (
                        "enroll-stage-passed",
                        false,
                        "dbus.EnrollStatus.enroll-stage-passed",
                        None,
                    ),
                    EnrollmentEvent::Finished(true, ack) => (
                        "enroll-completed",
                        true,
                        "dbus.EnrollStatus.enroll-completed",
                        Some(ack),
                    ),
                    EnrollmentEvent::Finished(false, ack) => (
                        "enroll-failed",
                        true,
                        "dbus.EnrollStatus.enroll-failed",
                        Some(ack),
                    ),
                };
                contract::event(marker);
                let _ = Self::enroll_status(&emitter, status, terminal).await;
                if let Some(ack) = ack {
                    let _ = ack.send(());
                    break;
                }
            }
        });
        Ok(())
    }

    async fn delete_enrolled_fingers(&self, user: &str) -> Result<(), DeviceError> {
        if !self.allow_enrollment {
            return Err(DeviceError::NotSupported(
                "deletion requires --allow-enrollment".into(),
            ));
        }
        contract::event("dbus.DeleteEnrolledFingers");
        Ok(self.worker.delete(self.accounts.sid(user).await?).await?)
    }

    fn run_cmd(&self, _cmd: &str) -> Result<String, DeviceError> {
        Err(DeviceError::NotSupported(
            "raw commands are unavailable in the read-only daemon".into(),
        ))
    }

    #[zbus(signal)]
    async fn verify_finger_selected(emitter: &SignalEmitter<'_>, finger: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;
}

async fn register(connection: &Connection, owner: &UniqueName<'_>) -> zbus::Result<()> {
    let manager = Proxy::new(connection, owner.as_str(), MANAGER_PATH, MANAGER_INTERFACE).await?;
    let device = ObjectPath::try_from(DEVICE_PATH)?;
    let (): () = manager.call("RegisterDevice", &(device,)).await?;
    contract::event("dbus.RegisterDevice.complete");
    Ok(())
}

async fn watch_manager(connection: &Connection) -> Result<(), Box<dyn Error + Send + Sync>> {
    let bus = DBusProxy::new(connection).await?;
    let mut changes = bus
        .receive_name_owner_changed_with_args(&[(0, MANAGER_NAME)])
        .await?;
    let name = BusName::try_from(MANAGER_NAME)?;
    let mut registered = None;
    if bus.get_name_owner(name.clone()).await.is_err() {
        let _ = bus.start_service_by_name(MANAGER_NAME.try_into()?, 0).await;
    }
    if let Ok(owner) = bus.get_name_owner(name).await {
        match register(connection, &owner).await {
            Ok(()) => registered = Some(owner),
            Err(error) => eprintln!("open-fprintd registration failed: {error}"),
        }
    }
    while let Some(change) = changes.next().await {
        let args = change.args()?;
        if let Some(owner) = args.new_owner().as_ref() {
            if registered
                .as_ref()
                .is_some_and(|previous| previous.as_str() == owner.as_str())
            {
                continue;
            }
            match register(connection, owner).await {
                Ok(()) => registered = Some(owner.to_owned().into()),
                Err(error) => eprintln!("open-fprintd registration failed: {error}"),
            }
        } else {
            registered = None;
        }
    }
    Err("D-Bus name owner stream has closed".into())
}

pub async fn run(
    path: Option<DevicePath>,
    config: PathBuf,
    calibration: PathBuf,
    debug: bool,
    allow_enrollment: bool,
) -> Result<(), Box<dyn Error>> {
    contract::enable_from_environment()?;
    contract::event("daemon.start");
    let accounts = Accounts::load(&config)?;
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let connection = Connection::system().await?;
    let worker = DeviceWorker::open(path, calibration).await?;
    contract::event("daemon.reader_opened");
    let result = async {
        connection.object_server().at(DEVICE_PATH, Device { accounts, worker: worker.clone(), debug, allow_enrollment }).await?;
        tokio::select! {
            result = watch_manager(&connection) => result.map_err(|error| -> Box<dyn Error> { error }),
            result = tokio::signal::ctrl_c() => Ok(result?),
            _ = stop.recv() => Ok(()),
        }
    }.await;
    let close = worker.shutdown().await;
    result?;
    close?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
        time::Duration,
    };
    use tokio::sync::mpsc;
    use zbus::connection::Builder;

    struct PrivateBus(Child);

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Manager(mpsc::UnboundedSender<String>);

    #[zbus::interface(name = "net.reactivated.Fprint.Manager")]
    impl Manager {
        fn register_device(&self, device: ObjectPath<'_>) {
            let _ = self.0.send(device.to_string());
        }
    }

    async fn manager(address: &str, registrations: mpsc::UnboundedSender<String>) -> Connection {
        Builder::address(address)
            .unwrap()
            .name(MANAGER_NAME)
            .unwrap()
            .serve_at(MANAGER_PATH, Manager(registrations))
            .unwrap()
            .build()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn registers_again_when_open_fprintd_restarts() {
        let mut bus = PrivateBus(
            Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut address = String::new();
        BufReader::new(bus.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let address = address.trim();
        let (registrations, mut observed) = mpsc::unbounded_channel();
        let first = manager(address, registrations.clone()).await;
        let driver = Builder::address(address).unwrap().build().await.unwrap();
        let watcher = tokio::spawn(async move { watch_manager(&driver).await });
        let registered = tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .unwrap();
        assert_eq!(registered.as_deref(), Some(DEVICE_PATH));
        first.release_name(MANAGER_NAME).await.unwrap();
        let _second = manager(address, registrations).await;
        let registered = tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .unwrap();
        assert_eq!(registered.as_deref(), Some(DEVICE_PATH));
        watcher.abort();
    }
}
