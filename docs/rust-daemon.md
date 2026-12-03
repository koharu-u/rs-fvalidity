# Rust daemon qualification

The current Rust daemon implements the read-only milestone for a provisioned reader. It checks flash layout, opens the encrypted channel, validates firmware, checks host and flash calibration, and looks for the existing enrollment storage before registering with open-fprintd. It recognizes both sensor types accepted by the Python driver. A reader still needs hardware qualification before desktop login use.

Build with a current Rust toolchain and Python 3 using `cargo build --release --locked`. Python is used during the build to load the immutable tables from the reference sources. The build checks the complete local Rust source tree and generated files with the Rust lexer. The daemon runs without Python.

Run the daemon with access to the USB device and the system D-Bus service policy. It uses `/etc/python-validity/dbus-service.yaml` and `/var/run/python-validity/calib-data.bin`. Pass `--devpath usb-<busnum>-<address>` for a specific reader. Use `--configpath` or `--calibration` if the local setup keeps those files elsewhere.

For a supervised qualification session, stop `python3-validity.service` before opening the selected reader with the Rust daemon. The optional [systemd unit](../packaging/rs-fvalidity.service) expects the binary at `/usr/local/bin/rs-fvalidity` and declares a conflict with the packaged Python service. The USB interface claim also prevents two processes from owning the same interface. Restore Python by stopping the Rust daemon before starting `python3-validity.service`. Use the current USB address when launching with `--devpath`. Within a running daemon, recovery looks for the same bus port, USB ID, and serial if available. It can reopen that reader after its USB address changes.

The daemon is read-only by default. For a supervised enrollment interoperability trial, start it with `--allow-enrollment` to enable enrollment and deletion on the provisioned reader. Raw commands remain disabled. Keep the enrollment population fixed for paired verification trials. Confirm both directions on hardware by verifying an existing Python enrollment in Rust and a new Rust enrollment in Python. If enrollment is interrupted after the database write starts, list the account’s enrolled fingers before retrying.

## Measurements

Both backends support `VALIDITY_CONTRACT_PATH`. The [Python contract](python-contract.md) lists the common event names and describes which clock and boundary each metric uses. Keep the default quiet logging for a normal paired run. Set `--debug` only for a separately labeled run.

Use `python3 scripts/report-reader-benchmarks.py MANIFEST.json` after recording. The manifest is an array ordered by trial. Each row includes these fields.

| Field | Meaning |
| --- | --- |
| `device`, `firmware` | USB ID and firmware version/build identifier |
| `sensor`, `enrollment_set` | Trial labels for the fixed physical reader and enrollment population |
| `implementation` | `python` or `rust` |
| `scenario` | `cold`, `warm`, `retry`, `cancel`, or `resume` |
| `log` | Path to the event file, relative to the manifest |
| `trial` | Zero-based index of the scenario start in that log, with a default of zero |
| `expected` | `match` or `no-match` for warm verification |
| `next_verify_matched` | Boolean observation from the post-cancel reuse check |

The report uses nearest-rank percentiles and counts missing stage timings separately. Alternate warm trials by backend and include at least 100 per implementation for each device and firmware combination. Keep the log names and labels free of account names, serial numbers, fingerprints and template data.

Run `python3 scripts/benchmark-python-tracing.py` to compare command handling with synthetic USB transfers. The allocation counter counts eager hexadecimal buffers. The peak traced memory metric covers Python allocations made during the sample. Installed defaults are simulated with a null log handler, so those results measure the logging work in the process and exclude syslog I/O.

### Synthetic calibration

Run `python3 -B scripts/calibration-reference.py --trials 30` and `cargo bench --locked --bench calibration` to measure calibration averaging and processing separately. Both use the same synthetic frames, geometries, and previous calibration data. The Rust test compares every output byte with Python for averaging, a first calibration pass, and combining an additional pass. These measurements cover CPU work only. The daemon still reads existing calibration during production startup.
