//! Actual operation fencing against clock changes and coincident revocation.
use super::*;
use std::collections::VecDeque;
struct ClockSamples {
    samples: Mutex<VecDeque<u64>>,
    revoke: Option<Arc<Generation>>,
}
impl Clock for ClockSamples {
    fn now(&self) -> u64 {
        self.samples.lock().unwrap().pop_front().unwrap()
    }
    fn sleep_until(&self, _: u64) -> BoxFuture<'_, ()> {
        if let Some(generation) = &self.revoke {
            generation.close();
            Box::pin(futures::future::ready(()))
        } else {
            Box::pin(futures::future::pending())
        }
    }
}
#[test]
fn completing_io_cannot_escape_a_changed_clock_or_closed_generation() {
    for end in [9, 15] {
        let generation = Generation::new(1);
        let clock = ClockSamples {
            samples: Mutex::new([10, end].into()),
            revoke: None,
        };
        let result = futures::executor::block_on(bounded(&clock, &generation, 5, async { Ok(()) }));
        assert_eq!(result.unwrap_err().kind(), crate::ErrorKind::Timeout);
    }
    let generation = Generation::new(1);
    let clock = ClockSamples {
        samples: Mutex::new([10].into()),
        revoke: Some(generation.clone()),
    };
    let operation = futures::future::poll_fn(|_| -> std::task::Poll<Result<(), Error>> {
        panic!("revoked operation must not run")
    });
    let result = futures::executor::block_on(bounded(&clock, &generation, 5, operation));
    assert_eq!(result.unwrap_err().kind(), crate::ErrorKind::Closed);
}
