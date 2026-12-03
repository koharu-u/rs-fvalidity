use rs_fvalidity::transport::DevicePath;
use std::{error::Error, path::PathBuf, process::ExitCode};

struct Options {
    device: Option<DevicePath>,
    config: PathBuf,
    calibration: PathBuf,
    debug: bool,
    allow_enrollment: bool,
}

impl Options {
    fn parse() -> Result<Option<Self>, Box<dyn Error>> {
        let mut options = Self {
            device: None,
            config: "/etc/python-validity".into(),
            calibration: "/var/run/python-validity/calib-data.bin".into(),
            debug: false,
            allow_enrollment: false,
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    println!(
                        "rs-fvalidity [--devpath usb-<busnum>-<address>] [--configpath DIR] [--calibration PATH] [--debug] [--allow-enrollment]"
                    );
                    return Ok(None);
                }
                "--devpath" => {
                    options.device = Some(
                        args.next()
                            .ok_or("--devpath requires a device path")?
                            .parse()?,
                    )
                }
                "--configpath" => {
                    options.config = args
                        .next()
                        .ok_or("--configpath requires a directory")?
                        .into()
                }
                "--calibration" => {
                    options.calibration = args.next().ok_or("--calibration requires a path")?.into()
                }
                "--allow-enrollment" => options.allow_enrollment = true,
                "--debug" => options.debug = true,
                _ => return Err(format!("unknown argument {arg}").into()),
            }
        }
        Ok(Some(options))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let result = async {
        if let Some(options) = Options::parse()? {
            rs_fvalidity::daemon::run(
                options.device,
                options.config,
                options.calibration,
                options.debug,
                options.allow_enrollment,
            )
            .await?;
        }
        Ok::<(), Box<dyn Error>>(())
    }
    .await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rs-fvalidity: {error}");
            ExitCode::FAILURE
        }
    }
}
