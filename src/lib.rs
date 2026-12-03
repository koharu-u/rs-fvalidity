#[cfg(target_os = "linux")]
mod contract;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod device;
pub mod protocol;
pub mod sensor;
pub mod transport;
