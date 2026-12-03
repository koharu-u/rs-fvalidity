use rs_fvalidity::transport::{
    CancellationToken, DevicePath, OperationId, ScriptStep, ScriptedTransport, Transfer, Transport,
    TransportError,
};
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout};

#[test]
fn validates_usb_device_paths() {
    assert_eq!(
        "usb-001-004".parse::<DevicePath>().unwrap(),
        DevicePath { bus: 1, address: 4 }
    );
    for invalid in ["usb-1", "usb-1--2", "usb-1-+2", "usb-300-2", "usb-1-2-3"] {
        assert!(invalid.parse::<DevicePath>().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_wakes_the_wait_and_keeps_the_next_operation_separate() {
    let first = OperationId(1);
    let second = OperationId(2);
    let mut transport = ScriptedTransport::new([
        ScriptStep {
            transfer: Transfer::Interrupt(first),
            delay: Duration::from_secs(5),
            result: Ok(vec![3]),
        },
        ScriptStep {
            transfer: Transfer::Command(vec![4]),
            delay: Duration::ZERO,
            result: Ok(vec![0, 0]),
        },
        ScriptStep {
            transfer: Transfer::Interrupt(second),
            delay: Duration::ZERO,
            result: Ok(vec![2]),
        },
    ]);
    let cancel = CancellationToken::new();
    let start = Instant::now();
    let (wait, ()) = tokio::join!(transport.interrupt(first, &cancel), async {
        sleep(Duration::from_millis(5)).await;
        cancel.cancel();
    },);
    assert!(matches!(wait, Err(TransportError::Cancelled)));
    assert_eq!(start.elapsed(), Duration::from_millis(5));
    assert_eq!(transport.command(&[4]).await.unwrap(), [0, 0]);
    let completion = transport
        .interrupt(second, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(completion.operation, second);
    assert_eq!(completion.bytes, [2]);
    assert_eq!(transport.remaining(), 0);
}

#[tokio::test(start_paused = true)]
async fn cancellation_before_wait_does_not_submit_an_interrupt() {
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut transport = ScriptedTransport::new([]);
    let result = timeout(
        Duration::from_millis(10),
        transport.interrupt(OperationId(7), &cancel),
    );
    assert!(matches!(
        result.await.unwrap(),
        Err(TransportError::Cancelled)
    ));
}
