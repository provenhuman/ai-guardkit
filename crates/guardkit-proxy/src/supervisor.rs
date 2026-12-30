//! Lightweight panic-supervision helper for background Tokio tasks.
//!
//! Ensures background exporters and state synchronizers log unexpected panics loudly and
//! restart with bounded exponential backoff instead of silently terminating.

use std::future::Future;
use std::time::Duration;

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic"
    }
}

/// Spawn a background task supervised against unexpected panics with bounded exponential backoff.
///
/// A normal return (`Ok(())`) stops supervision cleanly; a shutdown signal (`*shutdown_rx.borrow()`)
/// cancels any pending restart wait and exits without restarting.
pub fn spawn_supervised<F, Fut>(
    name: &'static str,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    mut make_task: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(tokio::sync::watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut first_rx = Some(shutdown_rx.clone());
    tokio::spawn(async move {
        let mut backoff = initial_backoff;
        let max_b = max_backoff.max(initial_backoff);
        loop {
            let worker_rx = match first_rx.take() {
                Some(rx) => rx,
                None => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    shutdown_rx.clone()
                }
            };
            let handle = tokio::spawn(make_task(worker_rx));
            match handle.await {
                Ok(()) => break,
                Err(join_err) if join_err.is_panic() => {
                    let payload = join_err.into_panic();
                    let msg = panic_message(&*payload);
                    eprintln!(
                        "error: background task '{name}' panicked ({msg}); restarting in {}ms",
                        backoff.as_millis()
                    );
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                    backoff = backoff.saturating_mul(2).min(max_b);
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[tokio::test]
    async fn supervised_task_restarts_after_panic_and_exits_on_shutdown() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(Notify::new());
        let (tx, rx) = tokio::sync::watch::channel(false);

        let a = attempts.clone();
        let r = ready.clone();
        let handle = spawn_supervised(
            "test_worker",
            Duration::from_millis(10),
            Duration::from_millis(40),
            rx,
            move |mut shutdown_rx| {
                let a = a.clone();
                let r = r.clone();
                async move {
                    let n = a.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        panic!("boom");
                    }
                    r.notify_one();
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            },
        );

        tokio::time::timeout(Duration::from_secs(2), ready.notified())
            .await
            .expect("worker must restart after panic");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("supervisor must exit on shutdown")
            .expect("supervisor join must succeed");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
