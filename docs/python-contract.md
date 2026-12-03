# Python reader contract

The compatibility baseline is commit `a6bbc21dce7b8b3c3cd92378a0b2579a2fb45920`. The service exports `io.github.uunicorn.Fprint.Device` at `/io/github/uunicorn/Fprint/Device` on the system bus. When `net.reactivated.Fprint` gains an owner, the service calls `RegisterDevice(o)` on `net.reactivated.Fprint.Manager` at `/net/reactivated/Fprint/Manager` using the new owner's unique name.

| Method | Input | Output | Python behavior |
| --- | --- | --- | --- |
| `ListEnrolledFingers` | `s` | `as` | Resolves the account and lists stored finger subtypes. Returns an empty array when there is no user record. |
| `DeleteEnrolledFingers` | `s` | empty | Deletes the resolved user record if present. |
| `VerifyStart` | `ss` | empty | Resolves the account and reads its user record. Emits selection `any` and starts capture. Missing records return `net.reactivated.Fprint.Error.NoEnrolledPrints`. |
| `EnrollStart` | `ss` | empty | Resolves the account SID and enrolls the selected subtype. |
| `Cancel` | empty | empty | Sets the USB cancellation flag. Interrupt reads observe it on a timeout, and the next interrupt wait currently clears it on entry. |
| `Suspend` | empty | empty | Logs the request. |
| `Resume` | empty | empty | Resets TLS state, initializes the channel again, and retries initialization once if the first attempt raises. |
| `RunCmd` | `s` | `s` | Accepts hexadecimal input and returns a hexadecimal application reply. |

`VerifyFingerSelected(s)` carries `any`. `VerifyStatus(sb)` emits `verify-retry-scan, false` for recoverable capture failures and terminates with `verify-match, true` or `verify-no-match, true`. The verify result compares the returned 32-bit user record ID against the 16-bit database ID read at start. `EnrollStatus(sb)` emits `enroll-stage-passed` or `enroll-retry-scan` with false and terminates with `enroll-completed` or `enroll-failed` with true.

The default configuration path is `/etc/python-validity/dbus-service.yaml`. A configured account override supplies the SID. Other accounts use the UID returned by the system account database in `S-1-5-21-111111111-1111111111-1111111111-UID`. The driver reads `StgWindsor` by name with command `0x4b`, then looks up the SID with command `0x4a`. Status `0x04b3` means no corresponding record.

A successful capture uses command `0x02`, then waits for interrupt types 0 (ready), 2 (finger detected), and 3 (capture completion once flag 4 is set). It checks the program status and sends `0x04` in the capture cleanup. Matching uses command `0x5e`, interrupt type 3, then result command `0x60` and cleanup command `0x62`. Each application exchange includes a USB write on endpoint `0x01` and a reply read on `0x81`. Interrupts arrive on `0x83`. Calibration image reads use `0x82`. A recoverable capture failure waits one second before trying again.

## Recording a run

Set `VALIDITY_CONTRACT_PATH` in the Python daemon environment to a new writable file before launching it. The file is created exclusively with mode 0600. Use a separate recording for each daemon run. The recorder writes newline-delimited JSON with a fixed event name, a monotonic nanosecond timestamp, and cumulative daemon CPU nanoseconds. Records contain only stage and outcome metadata. D-Bus signal events mark entry to the Python signal method. A bus observer can independently measure signal arrival using the same host clock.

| Metric | Events |
| --- | --- |
| Startup | `daemon.start` to `dbus.RegisterDevice.complete` |
| Request to ready | `dbus.VerifyStart` to the first `capture.ready` |
| Finger detected to terminal signal | Last `capture.finger_detected` before terminal `dbus.VerifyStatus.*` |
| Retry | `dbus.VerifyStatus.verify-retry-scan` to the next `capture.ready` |
| Cancel to cleanup | `dbus.Cancel` to the relevant `capture.cleaned_up` or `match.cleaned_up`, with the terminal signal and next successful reuse recorded separately |
| Resume | `dbus.Resume` to `dbus.Resume.complete` |
| USB transfers | Count `usb.command.write`, `usb.reply.read`, `usb.interrupt.read`, and `usb.image.read` as submitted endpoint calls. Count `usb.interrupt.timeout` separately as idle wakeups. |

Run one operation at a time during recording so the Python stream can be grouped by request and terminal outcome. Preserve the same instrumentation settings across paired trials. Compare installed logging defaults separately from trials with equivalent logging. Regenerate the offline database fixtures with `python3 scripts/generate-database-fixtures.py`. The fixture generator calls the Python database methods with a stub transport and synthetic SID and record IDs.

## Hardware qualification

| USB ID | Firmware | Qualification |
| --- | --- | --- |
| `138a:0090` | Unknown | Pending |
| `138a:0097` | Unknown | Pending |
| `138a:009d` | Unknown | Pending |
| `06cb:009a` | Unknown | Enumerated locally. Qualification pending a provisioned Python setup with host calibration. |

Qualify read-only operation on an already provisioned reader first. Record device and firmware, and keep the enrollment population fixed throughout paired runs. Use at least 100 warm verify trials per implementation with alternating backends on the same device. Report p50 and p95 for finger detection to terminal signal and separately for request to ready. Report retry rate, failed matches, process CPU time, and USB transfer counts. Record cold start, retry, cancellation, and resume as separate scenarios. Provisioning qualification requires a dedicated reader.
