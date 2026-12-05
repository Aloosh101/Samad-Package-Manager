// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::{SpmError, SpmResult};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Condvar, LazyLock, Mutex,
};
use std::time::{Duration, Instant};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static CURRENT: LazyLock<Mutex<Option<Arc<UpdateJob>>>> = LazyLock::new(|| Mutex::new(None));
thread_local! {
    static CANCELLATION: std::cell::RefCell<Option<Arc<AtomicBool>>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn check_cancelled() -> SpmResult<()> {
    if CANCELLATION.with(|flag| {
        flag.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }) {
        Err(SpmError::other(
            "Repository update cancelled; only complete verified cache generations are retained",
        ))
    } else {
        Ok(())
    }
}

struct JobState {
    next: u64,
    events: VecDeque<(u64, String)>,
    result: Option<Result<(), String>>,
    elapsed: Option<Duration>,
}

pub struct UpdateJob {
    id: u64,
    owner: u32,
    started: Instant,
    cancel: Arc<AtomicBool>,
    state: Mutex<JobState>,
    changed: Condvar,
}
impl UpdateJob {
    fn new(owner: u32) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            owner,
            started: Instant::now(),
            cancel: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(JobState {
                next: 0,
                events: VecDeque::new(),
                result: None,
                elapsed: None,
            }),
            changed: Condvar::new(),
        }
    }
    fn running(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .result
            .is_none()
    }
    fn record(&self, message: String) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.next += 1;
        let sequence = state.next;
        if message.starts_with("📥")
            && state
                .events
                .back()
                .is_some_and(|(_, last)| last.starts_with("📥"))
        {
            state.events.pop_back();
        }
        state.events.push_back((sequence, message));
        while state.events.len() > 128 {
            state.events.pop_front();
        }
        self.changed.notify_all();
    }
    fn finish(&self, result: SpmResult<()>) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.elapsed = Some(self.started.elapsed());
        state.result = Some(result.map_err(|e| e.to_string()));
        self.changed.notify_all();
    }
    fn authorize(&self, uid: u32) -> SpmResult<()> {
        if uid == 0 || uid == self.owner {
            Ok(())
        } else {
            Err(SpmError::permission_denied(
                "Only the operation owner or root can control this update",
            ))
        }
    }
    fn wait_stopped(&self, timeout: Duration) -> SpmResult<()> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |s| s.result.is_none())
            .unwrap_or_else(|p| p.into_inner());
        if state.result.is_none() {
            return Err(SpmError::other("Cancellation requested; the previous update is still stopping. Use spm update --watch or retry --force later. The lock was not bypassed"));
        }
        Ok(())
    }
}

pub fn start(requester: u32, owner: u32, force: bool) -> SpmResult<Arc<UpdateJob>> {
    let previous = CURRENT.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some(job) = previous.filter(|job| job.running()) {
        job.authorize(requester)?;
        if !force {
            return Err(SpmError::other(format!("Update #{} is already running. Use spm update --watch to reattach, --cancel to stop it, or --force to cancel and restart", job.id)));
        }
        job.cancel.store(true, Ordering::Release);
        crate::output::send_msg(format!(
            "info: Cancelling update #{}; waiting for it to release its lock",
            job.id
        ));
        job.wait_stopped(Duration::from_secs(30))?;
    }
    let mut slot = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
    if slot.as_ref().is_some_and(|job| job.running()) {
        return Err(SpmError::other(
            "Another update started concurrently; use spm update --watch",
        ));
    }
    let job = Arc::new(UpdateJob::new(owner));
    *slot = Some(job.clone());
    launch(job.clone());
    Ok(job)
}

fn launch(job: Arc<UpdateJob>) {
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let logged = job.clone();
        let collector = std::thread::spawn(move || {
            for event in rx {
                logged.record(event);
            }
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            struct Restore(Option<Arc<AtomicBool>>);
            impl Drop for Restore { fn drop(&mut self) { CANCELLATION.with(|flag| *flag.borrow_mut() = self.0.take()); } }
            let previous = CANCELLATION.with(|flag| flag.replace(Some(job.cancel.clone())));
            let _restore = Restore(previous);
            crate::output::with_worker_progress(Some(tx), || {
                crate::output::send_msg(format!("info: Update #{} started. Ctrl+C detaches the viewer; use sudo spm update --watch to return or --cancel to stop", job.id));
                check_cancelled()?;
                super::update_repos()
            })
        })).unwrap_or_else(|_| Err(SpmError::other("Repository worker panicked; inspect daemon logs")));
        let _ = collector.join();
        job.finish(result);
    });
}

pub fn current(uid: u32) -> SpmResult<Arc<UpdateJob>> {
    let job = CURRENT
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .ok_or_else(|| SpmError::other("No update is available to watch in this daemon session"))?;
    job.authorize(uid)?;
    Ok(job)
}

pub fn status(uid: u32) -> SpmResult<String> {
    let job = current(uid)?;
    let state = job.state.lock().unwrap_or_else(|p| p.into_inner());
    let phase = match &state.result {
        Some(Ok(())) => "completed".to_string(),
        Some(Err(error)) => format!("stopped: {error}"),
        None if job.cancel.load(Ordering::Acquire) => "cancellation requested; stopping".into(),
        None => "running".into(),
    };
    Ok(format!(
        "Update #{} | owner UID {} | elapsed {}s | {phase}",
        job.id,
        job.owner,
        state
            .elapsed
            .unwrap_or_else(|| job.started.elapsed())
            .as_secs()
    ))
}

pub fn cancel(uid: u32) -> SpmResult<String> {
    let job = current(uid)?;
    if !job.running() {
        return Ok(format!("Update #{} has already finished", job.id));
    }
    job.cancel.store(true, Ordering::Release);
    job.changed.notify_all();
    Ok(format!("Cancellation requested for update #{}. Use sudo spm update --watch to observe completion; interrupted network reads may take up to their timeout", job.id))
}

pub fn watch(job: Arc<UpdateJob>, uid: u32) -> SpmResult<String> {
    job.authorize(uid)?;
    let mut cursor = job
        .state
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .next
        .saturating_sub(12);
    crate::output::send_msg(format!(
        "info: Watching update #{} (recent events, then live progress)",
        job.id
    ));
    loop {
        let (events, result) = {
            let mut state = job.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.next <= cursor && state.result.is_none() {
                state = job
                    .changed
                    .wait_timeout(state, Duration::from_millis(500))
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
            (
                state
                    .events
                    .iter()
                    .filter(|(id, _)| *id > cursor)
                    .cloned()
                    .collect::<Vec<_>>(),
                state.result.clone(),
            )
        };
        for (sequence, event) in events {
            cursor = sequence;
            if !crate::output::try_send_msg(event) {
                return Ok(format!(
                    "Detached from update #{}; it continues in the daemon",
                    job.id
                ));
            }
        }
        if let Some(result) = result {
            return result
                .map(|()| format!("Update #{} completed", job.id))
                .map_err(SpmError::other);
        }
        if !crate::output::try_send_msg("heartbeat:") {
            return Ok(format!(
                "Detached from update #{}; it continues in the daemon",
                job.id
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_does_not_release_control_until_worker_finishes() {
        let job = UpdateJob::new(1000);
        assert!(job.authorize(1000).is_ok());
        assert!(job.authorize(0).is_ok());
        assert!(job.authorize(1001).is_err());
        job.cancel.store(true, Ordering::Release);
        assert!(job.running());
        assert!(job.wait_stopped(Duration::from_millis(1)).is_err());
        job.finish(Err(SpmError::other("cancelled")));
        assert!(job.wait_stopped(Duration::from_millis(1)).is_ok());
    }
    #[test]
    fn replay_is_bounded_and_download_frames_are_coalesced() {
        let job = UpdateJob::new(0);
        for n in 0..300 {
            job.record(format!("info: {n}"));
        }
        for n in 0..300 {
            job.record(format!("📥 {n}"));
        }
        let state = job.state.lock().unwrap();
        assert_eq!(state.events.len(), 128);
        assert_eq!(state.events.back().unwrap().1, "📥 299");
        assert_eq!(
            state
                .events
                .iter()
                .filter(|(_, event)| event.starts_with("📥"))
                .count(),
            1
        );
    }
    #[test]
    fn cancellation_is_scoped_to_update_worker() {
        assert!(check_cancelled().is_ok());
        CANCELLATION.with(|slot| *slot.borrow_mut() = Some(Arc::new(AtomicBool::new(true))));
        assert!(check_cancelled().is_err());
        CANCELLATION.with(|slot| *slot.borrow_mut() = None);
        assert!(check_cancelled().is_ok());
    }
}
