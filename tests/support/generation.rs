//! Exercise the real generation after cancellation and mutex poisoning.
use super::*;
use futures::{
    FutureExt,
    io::{AsyncReadExt, AsyncWriteExt},
};
fn poison<T>(mutex: &Mutex<T>) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = mutex.lock().unwrap();
        panic!("controlled interrupted critical section");
    }));
    assert!(result.is_err());
}
#[test]
fn revoked_generation_cannot_poll_or_install_late_io() {
    let generation = Generation::new(1);
    let permit = generation.permit().unwrap();
    let operations: Vec<_> = (0..3).map(|_| generation.operation().unwrap()).collect();
    assert!(matches!(generation.operation(), Err(e) if e.kind()==crate::ErrorKind::Limit));
    generation.close();
    assert!(generation.is_closed());
    let io = Box::new(futures::io::Cursor::new(vec![]));
    assert!(matches!(generation.track(io, permit), Err(e) if e.kind()==crate::ErrorKind::Closed));
    let mut operation = std::pin::pin!(futures::future::poll_fn(|_| -> Poll<Result<(), Error>> {
        panic!("revoked work must not be polled")
    }));
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    assert!(
        matches!(generation.poll(operation.as_mut(), &mut context), Poll::Ready(Err(e)) if e.kind()==crate::ErrorKind::Closed)
    );
    drop(operations);
    assert_eq!(generation.inner.lock().unwrap().slots, 0);
    assert!(generation.inner.lock().unwrap().operations.is_empty());
}
#[test]
fn poisoned_generation_releases_live_io_and_operation_guards() {
    let generation = Generation::new(2);
    let (operation, _) = generation.operation().unwrap();
    let permit = generation.permit().unwrap();
    let mut io = generation
        .track(Box::new(futures::io::Cursor::new(vec![7])), permit)
        .unwrap();
    poison(&generation.inner);
    poison(&generation.execution);
    let mut read = [0];
    assert_eq!(io.read(&mut read).now_or_never().unwrap().unwrap(), 1);
    assert_eq!(read, [7]);
    let mut ready = std::pin::pin!(async { Ok::<_, Error>(()) });
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    assert!(matches!(
        generation.poll(ready.as_mut(), &mut context),
        Poll::Ready(Ok(()))
    ));
    drop(operation);
    generation.close();
    assert!(io.read(&mut read).now_or_never().unwrap().is_err());
    assert!(io.write_all(&[8]).now_or_never().unwrap().is_err());
    assert!(io.flush().now_or_never().unwrap().is_err());
    assert!(io.close().now_or_never().unwrap().is_err());
    drop(io);
    let inner = generation.inner.lock().unwrap_or_else(|p| p.into_inner());
    assert!(inner.closed);
    assert!(inner.streams.is_empty());
    assert!(inner.operations.is_empty());
    assert_eq!(inner.slots, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn close_redacts_a_real_buffered_os_write_failure() {
    let generation = Generation::new(1);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/full")
        .unwrap();
    let external = futures::io::BufWriter::with_capacity(16, futures::io::AllowStdIo::new(file));
    let mut io = generation
        .track(Box::new(external), generation.permit().unwrap())
        .unwrap();
    let cell = generation.inner.lock().unwrap().streams[0]
        .upgrade()
        .unwrap();
    poison(&cell.io);
    io.write_all(b"buffered").now_or_never().unwrap().unwrap();
    let error = io.close().now_or_never().unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), CLOSED.to_string());
    drop(io);
    generation.close();
    assert_eq!(generation.inner.lock().unwrap().slots, 0);
}
