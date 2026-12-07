//! A nonblocking reservation shared by UI actions and background workers.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Default)]
struct GateState {
    busy: AtomicBool,
    closing: AtomicBool,
}

#[derive(Default)]
pub struct OperationGate(Arc<GateState>);

impl OperationGate {
    pub fn is_busy(&self) -> bool {
        self.0.busy.load(Ordering::Acquire)
    }

    pub fn try_enter(&self) -> Option<OperationGuard> {
        if self.0.closing.load(Ordering::Acquire) {
            return None;
        }
        self.0
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        // Re-check after acquiring: shutdown may have closed admission between
        // the check above and the compare_exchange.
        if self.0.closing.load(Ordering::Acquire) {
            self.0.busy.store(false, Ordering::Release);
            return None;
        }
        Some(OperationGuard(Arc::clone(&self.0)))
    }

    pub fn close_admission(&self) {
        self.0.closing.store(true, Ordering::Release);
    }

    /// Exit cleanup runs on its own thread and waits up to `limit` for any
    /// in-flight installation or driver repair to finish while refusing new
    /// work. Returns `None` if an underlying native call stalled past `limit`,
    /// keeping admission closed so shutdown cannot hang forever.
    pub fn enter_for_shutdown_within(&self, limit: Duration) -> Option<OperationGuard> {
        self.close_admission();
        let deadline = Instant::now() + limit;
        loop {
            if self
                .0
                .busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(OperationGuard(Arc::clone(&self.0)));
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Wait up to the default 15-second shutdown drain budget.
    pub fn enter_for_shutdown(&self) -> Option<OperationGuard> {
        self.enter_for_shutdown_within(Duration::from_secs(15))
    }
}

pub struct OperationGuard(Arc<GateState>);

impl Drop for OperationGuard {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

/// Installer work must wait for successful network cleanup and run off the
/// async worker that disconnects VPN.
pub async fn after_disconnect(
    disconnect: impl std::future::Future<Output = Result<(), String>>,
    installer: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    disconnect.await?;
    tokio::task::spawn_blocking(installer)
        .await
        .map_err(|_| "Could not prepare the installer. Try again.".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_cannot_skip_an_in_flight_driver_or_installer_operation() {
        use std::sync::mpsc;
        use std::time::Duration;
        let gate = Arc::new(OperationGate::default());
        let operation = gate.try_enter().unwrap();
        let (ready, waiting) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let worker_gate = gate.clone();
        let worker = std::thread::spawn(move || {
            ready.send(()).unwrap();
            let _exit = worker_gate.enter_for_shutdown().unwrap();
            done.send(()).unwrap();
        });
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        let before = finished.recv_timeout(Duration::from_millis(50));
        drop(operation);
        let after = finished.recv_timeout(Duration::from_secs(2));
        worker.join().unwrap();
        assert!(before.is_err());
        assert!(after.is_ok());
        assert!(!gate.is_busy());
    }

    #[test]
    fn shutdown_times_out_when_work_stalls_and_keeps_admission_closed() {
        let gate = OperationGate::default();
        let stalled = gate.try_enter().unwrap();
        assert!(
            gate.enter_for_shutdown_within(Duration::from_millis(50))
                .is_none()
        );
        assert!(gate.try_enter().is_none());
        drop(stalled);
        assert!(gate.try_enter().is_none());
        assert!(
            gate.enter_for_shutdown_within(Duration::from_secs(1))
                .is_some()
        );
    }

    #[tokio::test]
    async fn disconnect_finishes_before_the_installer_starts() {
        let finished = Arc::new(AtomicBool::new(false));
        let check = finished.clone();
        after_disconnect(
            async {
                tokio::task::yield_now().await;
                finished.store(true, Ordering::SeqCst);
                Ok(())
            },
            move || {
                assert!(check.load(Ordering::SeqCst));
                Ok(())
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_disconnect_prevents_installer_work() {
        let result = after_disconnect(async { Err("disconnect failed".into()) }, || {
            panic!("must not start installer work")
        })
        .await;
        assert_eq!(result.unwrap_err(), "disconnect failed");
    }

    #[tokio::test]
    async fn an_installer_worker_failure_returns_an_actionable_error() {
        let result = after_disconnect(async { Ok(()) }, || {
            panic!("owned simulated installer failure")
        })
        .await;
        assert_eq!(
            result.unwrap_err(),
            "Could not prepare the installer. Try again."
        );
    }

    #[test]
    fn an_installer_reservation_excludes_connect_and_reconnect_until_it_finishes() {
        let gate = Arc::new(OperationGate::default());
        let install = gate.try_enter().unwrap();
        let contenders: Vec<_> = (0..32)
            .map(|_| {
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || gate.try_enter().is_none())
            })
            .collect();
        for contender in contenders {
            assert!(contender.join().unwrap());
        }
        assert!(gate.is_busy());
        drop(install);
        assert!(!gate.is_busy());
        assert!(gate.try_enter().is_some());
    }

    #[test]
    fn a_panicking_operation_releases_its_reservation() {
        let gate = OperationGate::default();
        let result = std::panic::catch_unwind(|| {
            let _operation = gate.try_enter().unwrap();
            panic!("owned simulated worker failure");
        });
        assert!(result.is_err());
        assert!(!gate.is_busy());
        assert!(gate.try_enter().is_some());
    }

    #[tokio::test]
    async fn cancelling_an_owned_task_releases_its_operation_reservation() {
        let gate = OperationGate::default();
        let operation = gate.try_enter().unwrap();
        let task = tokio::spawn(async move {
            let _operation = operation;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(gate.try_enter().is_some());
    }
}
