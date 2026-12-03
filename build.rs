#[path = "build_support/rust_source.rs"]
mod rust_source;

use std::{
    env,
    path::PathBuf,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=.");
    println!("cargo:rerun-if-env-changed=PYTHON");
    let result = rust_source::check_tree(&root, true)
        .and_then(|()| generate_tables(&root, &out))
        .and_then(|()| rust_source::check_tree(&out, false));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn generate_tables(root: &std::path::Path, out: &std::path::Path) -> Result<(), String> {
    let python = env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
    let status = Command::new(python)
        .current_dir(root)
        .arg("-B")
        .arg("scripts/generate-rust-tables.py")
        .arg(out)
        .status()
        .map_err(|error| format!("could not run Python table generator: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("Python table generator failed: {status}"))
    }
}
