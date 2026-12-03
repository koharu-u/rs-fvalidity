use nix::time::{ClockId, clock_gettime};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{Mutex, OnceLock},
};

static OUTPUT: OnceLock<Mutex<File>> = OnceLock::new();

pub(crate) fn enable_from_environment() -> io::Result<()> {
    if let Some(path) = std::env::var_os("VALIDITY_CONTRACT_PATH").filter(|path| !path.is_empty()) {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        OUTPUT
            .set(Mutex::new(file))
            .map_err(|_| io::Error::other("contract recording already enabled"))?;
    }
    Ok(())
}

pub(crate) fn event(name: &'static str) {
    let Some(output) = OUTPUT.get() else {
        return;
    };
    let mut output = output.lock().unwrap();
    let time = |clock| {
        let value = clock_gettime(clock).expect("clock_gettime");
        value.tv_sec() * 1_000_000_000 + value.tv_nsec()
    };
    let monotonic = time(ClockId::CLOCK_MONOTONIC);
    let cpu = time(ClockId::CLOCK_PROCESS_CPUTIME_ID);
    if let Err(error) = writeln!(
        output,
        "{{\"event\":\"{name}\",\"monotonic_ns\":{monotonic},\"process_cpu_ns\":{cpu}}}"
    ) {
        eprintln!("contract recording failed: {error}");
    }
}
