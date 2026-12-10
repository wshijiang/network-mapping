//! Bound compilation CPU concurrency and retain useful catalogues without bulk eviction.
use super::{Policy, hash, selector::Catalogue};
use crate::{config::AutomaticTargetConfig, maxmind::MaxMindState};
use actix_web::web;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
    time::Instant,
};
use tokio::sync::Semaphore;

pub(super) fn cache_key(
    policy: &Policy,
    global: &AutomaticTargetConfig,
    versions: &serde_json::Value,
) -> String {
    hash(&(
        (
            &policy.cidrs,
            &policy.excluded_cidrs,
            &policy.asns,
            &policy.excluded_asns,
            &policy.locations,
            &policy.excluded_locations,
            policy.ipv4_task_prefix,
            policy.ipv6_task_prefix,
        ),
        (
            &global.authorized_cidrs,
            &global.ipv6_authorized_cidrs,
            &global.excluded_cidrs,
            &global.ipv6_excluded_cidrs,
        ),
        versions,
    ))
}

struct Entry {
    catalogue: Arc<Catalogue>,
    used: u64,
    bytes: usize,
}
pub(super) struct CatalogueCache {
    entries: HashMap<String, Entry>,
    clock: u64,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}
impl Default for CatalogueCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            bytes: 0,
            max_entries: 256,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}
impl CatalogueCache {
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
    pub(super) fn get(&mut self, key: &str) -> Option<Arc<Catalogue>> {
        self.clock = self.clock.wrapping_add(1);
        let entry = self.entries.get_mut(key)?;
        entry.used = self.clock;
        Some(entry.catalogue.clone())
    }
    fn weight(key: &str, c: &Catalogue) -> usize {
        key.len()
            + c.blocks.capacity() * std::mem::size_of::<ipnet::IpNet>()
            + c.total_tasks.capacity()
            + c.total_addresses.capacity()
            + c.snapshot.capacity()
            + c.data_versions.to_string().len()
            + 512
    }
    pub(super) fn insert(&mut self, key: String, catalogue: Arc<Catalogue>) {
        let bytes = Self::weight(&key, &catalogue);
        if bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.bytes -= old.bytes;
        }
        while self.entries.len() >= self.max_entries || self.bytes + bytes > self.max_bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes -= old.bytes;
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.bytes += bytes;
        self.entries.insert(
            key,
            Entry {
                catalogue,
                used: self.clock,
                bytes,
            },
        );
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

static COMPILE_GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();

async fn bounded<T: Send + 'static>(
    gate: Arc<Semaphore>,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let permit = gate
        .acquire_owned()
        .await
        .map_err(|_| "目标范围编译服务不可用")?;
    // Detaching this coordinator on request cancellation preserves both the
    // blocking job's permit and its idle interval. Work stays off async threads.
    tokio::spawn(async move {
        let (result, permit, elapsed) = tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let result = job();
            (result, permit, start.elapsed())
        })
        .await
        .map_err(|_| "目标范围编译失败".to_owned())?;
        // Equal work/idle wall time bounds sustained compilation duty to <=50%
        // of one core. This is application pacing, not an OS CPU quota.
        tokio::time::sleep(elapsed).await;
        drop(permit);
        Ok(result)
    })
    .await
    .map_err(|_| "目标范围编译失败".to_owned())?
}

pub(super) async fn compile(
    policy: Policy,
    global: AutomaticTargetConfig,
    maxmind: web::Data<MaxMindState>,
) -> Result<Catalogue, String> {
    bounded(
        COMPILE_GATE
            .get_or_init(|| Arc::new(Semaphore::new(1)))
            .clone(),
        move || super::selector::compile(&policy, &global, &maxmind),
    )
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn catalogue() -> Arc<Catalogue> {
        Arc::new(Catalogue {
            blocks: vec![],
            total_tasks: "0".into(),
            total_addresses: "0".into(),
            snapshot: "test".into(),
            data_versions: json!({}),
            task_count: 0,
        })
    }
    #[test]
    fn lru_evicts_one_cold_entry_and_respects_memory_limit() {
        let mut c = CatalogueCache {
            max_entries: 2,
            ..Default::default()
        };
        c.insert("a".into(), catalogue());
        c.insert("b".into(), catalogue());
        assert!(c.get("a").is_some());
        c.insert("c".into(), catalogue());
        assert!(c.get("b").is_none());
        assert!(c.get("a").is_some());
        assert_eq!(c.len(), 2);
        c.max_bytes = c.bytes;
        c.insert("d".into(), catalogue());
        assert_eq!(c.len(), 2);
        assert!(c.bytes <= c.max_bytes);
        c.max_bytes = 1;
        c.insert("too-large".into(), catalogue());
        assert_eq!(
            c.len(),
            2,
            "an oversized item must not flush useful entries"
        );
        c.clear();
        assert_eq!((c.len(), c.bytes), (0, 0));
    }
    #[test]
    fn scheduling_changes_reuse_catalogue_but_selection_changes_invalidate_it() {
        let p = Policy {
            asns: vec![64512],
            ..Default::default()
        };
        let g = AutomaticTargetConfig::default();
        let v = json!({"asn":1});
        let key = cache_key(&p, &g, &v);
        let mut next = p.clone();
        next.ports = "443".into();
        next.daily_task_limit = 10;
        next.repeat_after_seconds = 60;
        assert_eq!(key, cache_key(&next, &g, &v));
        next.asns = vec![64513];
        assert_ne!(key, cache_key(&next, &g, &v));
        assert_ne!(key, cache_key(&p, &g, &json!({"asn":2})));
        let mut changed = g.clone();
        changed.authorized_cidrs = vec!["192.0.2.0/24".into()];
        assert_ne!(key, cache_key(&p, &changed, &v));
        next = p.clone();
        next.ipv4_task_prefix = 32;
        assert_ne!(key, cache_key(&next, &g, &v));
    }
    #[tokio::test]
    async fn cancellation_keeps_the_compile_permit_through_work_and_idle() {
        let gate = Arc::new(Semaphore::new(1));
        let other = gate.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, waiting) = std::sync::mpsc::channel();
        let (done, completed) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(async move {
            bounded(other, move || {
                started.send(()).unwrap();
                waiting.recv().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(30));
                done.send(()).unwrap();
            })
            .await
        });
        ready.await.unwrap();
        request.abort();
        assert_eq!(gate.available_permits(), 0);
        finish.send(()).unwrap();
        completed.await.unwrap();
        assert_eq!(
            gate.available_permits(),
            0,
            "idle time survives caller cancellation"
        );
        let permit = tokio::time::timeout(std::time::Duration::from_secs(3), gate.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    }
}
