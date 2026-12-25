//! Service 7 (`status`): read-only host telemetry over USB.

mod collect;
mod parse;
mod platform;
#[cfg(windows)]
mod windows;

use crate::protocol::{
    StatusCapabilities, StatusCode, StatusConfig, StatusRequest, StatusSnapshot,
    STATUS_MAX_INTERVAL_SEC, STATUS_MIN_INTERVAL_SEC,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, PoisonError,
    },
    thread,
    time::Duration,
};

const DEFAULT_TIME_LIMIT: Duration = Duration::from_millis(1000);

pub fn capabilities(enabled: bool) -> StatusCapabilities {
    StatusCapabilities { snapshot: enabled }
}

#[derive(Default)]
struct PushControl {
    interval_sec: u32,
    group_mask: u32,
    generation: u64,
    stopped: bool,
}

/// Owns the per-session withdrawal generation, busy guard, and optional push
/// timer for Service 7 (`status`).
pub struct StatusService {
    reading: Arc<AtomicBool>,
    collector: Arc<Mutex<collect::CollectorState>>,
    push: Arc<(Mutex<PushControl>, Condvar)>,
}

impl Default for StatusService {
    fn default() -> Self {
        Self {
            reading: Arc::new(AtomicBool::new(false)),
            collector: Arc::new(Mutex::new(collect::CollectorState::default())),
            push: Arc::new((Mutex::new(PushControl::default()), Condvar::new())),
        }
    }
}

impl StatusService {
    /// Stops any active push timer and advances the withdrawal generation so
    /// in-flight reads send no late reply.
    pub fn withdraw(&self, announce: impl FnOnce()) {
        let mut guard = self.push.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.interval_sec = 0;
        guard.generation += 1;
        self.push.1.notify_all();
        announce();
    }

    pub fn get(
        &self,
        request: StatusRequest,
        enabled: bool,
        reply: impl Fn(StatusSnapshot) + Send + 'static,
    ) {
        if !enabled {
            return reply(refusal(request.request_id, StatusCode::Unavailable));
        }
        if self.reading.swap(true, Ordering::AcqRel) {
            return reply(refusal(request.request_id, StatusCode::Busy));
        }
        let reading = self.reading.clone();
        let collector = self.collector.clone();
        let push = self.push.clone();
        let generation = push
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation;
        thread::Builder::new()
            .name("status-get".into())
            .spawn(move || {
                let _guard = ReadGuard(reading);
                let mut state = collector.lock().unwrap_or_else(PoisonError::into_inner);
                let (records, window_ms, partial) =
                    collect::collect(request.group_mask, &mut state, DEFAULT_TIME_LIMIT);
                drop(state);
                let current_gen = push
                    .0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .generation;
                if current_gen == generation {
                    reply(StatusSnapshot {
                        request_id: request.request_id,
                        status: StatusCode::Ok,
                        partial,
                        sample_window_ms: window_ms,
                        sample_age_ms: 0,
                        records,
                    });
                }
            })
            .expect("spawn status reader");
    }

    pub fn configure(
        &self,
        config: StatusConfig,
        enabled: bool,
        reply: impl Fn(StatusSnapshot) + Send + 'static,
    ) {
        let mut guard = self.push.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.generation += 1;
        if !enabled || config.interval_sec == 0 {
            guard.interval_sec = 0;
            self.push.1.notify_all();
            return;
        }
        let clamped = config
            .interval_sec
            .clamp(STATUS_MIN_INTERVAL_SEC, STATUS_MAX_INTERVAL_SEC);
        guard.interval_sec = clamped;
        guard.group_mask = config.group_mask;
        let gen = guard.generation;
        self.push.1.notify_all();
        drop(guard);

        let push = self.push.clone();
        let collector = self.collector.clone();
        thread::Builder::new()
            .name("status-push".into())
            .spawn(move || push_loop(push, collector, gen, reply))
            .expect("spawn status push timer");
    }
}

impl Drop for StatusService {
    fn drop(&mut self) {
        let mut guard = self.push.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stopped = true;
        guard.interval_sec = 0;
        guard.generation += 1;
        self.push.1.notify_all();
    }
}

struct ReadGuard(Arc<AtomicBool>);

impl Drop for ReadGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn push_loop(
    push: Arc<(Mutex<PushControl>, Condvar)>,
    collector: Arc<Mutex<collect::CollectorState>>,
    generation: u64,
    reply: impl Fn(StatusSnapshot),
) {
    loop {
        let groups = {
            let guard = push.0.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.stopped || guard.generation != generation || guard.interval_sec == 0 {
                return;
            }
            let wait = Duration::from_secs(u64::from(guard.interval_sec));
            let (guard, _) = push
                .1
                .wait_timeout(guard, wait)
                .unwrap_or_else(PoisonError::into_inner);
            if guard.stopped || guard.generation != generation || guard.interval_sec == 0 {
                return;
            }
            guard.group_mask
        };
        let mut state = collector.lock().unwrap_or_else(PoisonError::into_inner);
        let (records, window_ms, partial) =
            collect::collect(groups, &mut state, DEFAULT_TIME_LIMIT);
        drop(state);
        let still_active = {
            let guard = push.0.lock().unwrap_or_else(PoisonError::into_inner);
            !guard.stopped && guard.generation == generation && guard.interval_sec > 0
        };
        if still_active {
            reply(StatusSnapshot {
                request_id: 0,
                status: StatusCode::Ok,
                partial,
                sample_window_ms: window_ms,
                sample_age_ms: 0,
                records,
            });
        }
    }
}

fn refusal(request_id: u32, status: StatusCode) -> StatusSnapshot {
    StatusSnapshot {
        request_id,
        status,
        partial: false,
        sample_window_ms: 0,
        sample_age_ms: 0,
        records: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        codec, ServiceReply, STATUS_GROUP_SYSTEM, STATUS_GROUP_TOP_PROCS, STATUS_MAX_JSON,
    };
    use std::sync::mpsc;

    #[test]
    fn disabled_service_answers_unavailable() {
        let svc = StatusService::default();
        let (tx, rx) = mpsc::channel();
        svc.get(
            StatusRequest {
                request_id: 7,
                group_mask: 0,
            },
            false,
            move |snap| {
                let _ = tx.send(snap);
            },
        );
        let snap = rx.recv().unwrap();
        assert_eq!(snap.request_id, 7);
        assert_eq!(snap.status, StatusCode::Unavailable);
        assert!(snap.records.is_empty());
    }

    #[test]
    fn pull_snapshot_encodes_within_json_cap_and_omits_top_procs_by_default() {
        let svc = StatusService::default();
        let (tx, rx) = mpsc::channel();
        svc.get(
            StatusRequest {
                request_id: 9,
                group_mask: 0,
            },
            true,
            move |snap| {
                let _ = tx.send(snap);
            },
        );
        let snap = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(snap.request_id, 9);
        assert_eq!(snap.status, StatusCode::Ok);
        assert!(snap
            .records
            .iter()
            .any(|r| r.group_id() == 0 && (STATUS_GROUP_SYSTEM != 0)));
        assert!(!snap
            .records
            .iter()
            .any(|r| (1_u32 << r.group_id()) == STATUS_GROUP_TOP_PROCS));
        let msg = codec::service_reply(&ServiceReply::Status(snap)).unwrap();
        assert!(msg.payload.len() - 8 <= STATUS_MAX_JSON);
    }

    #[test]
    fn explicit_top_procs_mask_includes_basename_entries_within_cap() {
        let svc = StatusService::default();
        let (tx, rx) = mpsc::channel();
        svc.get(
            StatusRequest {
                request_id: 10,
                group_mask: 0x7f,
            },
            true,
            move |snap| {
                let _ = tx.send(snap);
            },
        );
        let snap = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(snap.status, StatusCode::Ok);
        let msg = codec::service_reply(&ServiceReply::Status(snap)).unwrap();
        assert!(msg.payload.len() - 8 <= STATUS_MAX_JSON);
        let parsed: serde_json::Value = serde_json::from_slice(&msg.payload[8..]).unwrap();
        let procs = parsed["topProcs"].as_array().expect("topProcs array");
        assert!(!procs.is_empty() && procs.len() <= 3);
        for proc_entry in procs {
            let name = proc_entry["name"].as_str().unwrap();
            assert!(!name.contains('/'));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(parsed["thermal"]["state"].is_number());
            assert!(parsed["power"]["onAc"].is_boolean());
        }
    }
}
