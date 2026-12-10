//! Opt-in local benchmarks. No scanner is contacted and no scan is executed.
use super::{Policy, selector, worker};
use crate::{config::AutomaticTargetConfig, maxmind::MaxMindState};
use std::time::{Duration, Instant};

fn timing(samples: &mut [Duration]) -> serde_json::Value {
    samples.sort_unstable();
    serde_json::json!({
        "samples":samples.len(),
        "p50_ms":samples[samples.len()/2].as_secs_f64()*1000.0,
        "p95_ms":samples[(samples.len()*95-1)/100].as_secs_f64()*1000.0,
        "max_ms":samples[samples.len()-1].as_secs_f64()*1000.0,
    })
}

fn resident_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[test]
#[ignore = "local MMDB performance check; requires GENERATION_MMDB_DIRECTORY"]
fn mmdb_index_preview_and_cursor_performance() {
    let path = std::env::var("GENERATION_MMDB_DIRECTORY").unwrap();
    let maxmind = MaxMindState::from_directory(path);
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        ipv6_authorized_cidrs: vec!["::/0".into()],
        ..Default::default()
    };
    let memory_before = resident_kib();
    let cold = Instant::now();
    let first = maxmind.generation_asn_networks(&[4134], &[]).unwrap();
    assert!(!first.is_empty());
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"asn_index_cold", "elapsed_ms":cold.elapsed().as_secs_f64()*1000.0, "resident_delta_kib":memory_before.zip(resident_kib()).map(|(before,after)|after.saturating_sub(before)), "profile":if cfg!(debug_assertions) {"debug"} else {"release"}})
    );
    assert!(
        maxmind
            .generation_asn_networks(&[4134], &[4134])
            .unwrap()
            .is_empty()
    );
    assert!(
        maxmind
            .generation_asn_networks(&[u32::MAX], &[])
            .unwrap()
            .is_empty()
    );
    for (asn, country) in [
        (4134, None),
        (4809, None),
        (13335, None),
        (15169, None),
        (16509, None),
        (4134, Some("CN")),
        (15169, Some("US")),
    ] {
        let p = Policy {
            asns: vec![asn],
            locations: country
                .map(|country| super::Location {
                    country: country.into(),
                    ..Default::default()
                })
                .into_iter()
                .collect(),
            max_data_age_days: 3650,
            ..Default::default()
        };
        let mut samples = vec![];
        let mut catalogue = None;
        for _ in 0..20 {
            let start = Instant::now();
            let next = selector::compile(&p, &g, &maxmind)
                .unwrap_or_else(|error| panic!("ASN {asn}, country {country:?}: {error}"));
            samples.push(start.elapsed());
            if let Some(previous) = &catalogue {
                let previous: &selector::Catalogue = previous;
                assert_eq!(previous.snapshot, next.snapshot);
            }
            catalogue = Some(next);
        }
        let catalogue = catalogue.unwrap();
        assert!(catalogue.task_count > 0);
        if country.is_some() && maxmind.generation_database_presence()[1] {
            assert_eq!(
                catalogue.data_versions["location"]["database_type"],
                "GeoLite2-Country"
            );
        }
        // Verify both edges of every indexed result against the actual MMDB.
        for net in &catalogue.blocks {
            let ip = net.network();
            let last = match ip {
                std::net::IpAddr::V4(ip) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    u32::from(ip) + (selector::size(*net).unwrap() - 1) as u32,
                )),
                std::net::IpAddr::V6(ip) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    u128::from(ip) + selector::size(*net).unwrap() - 1,
                )),
            };
            for edge in [ip, last] {
                let intel = maxmind.generation_lookup(edge, &p).unwrap();
                assert_eq!(intel.asn, Some(asn));
                if let Some(country) = country {
                    assert_eq!(intel.country.as_deref(), Some(country));
                }
            }
        }
        let start = Instant::now();
        for i in 0..10_000_u128 {
            std::hint::black_box(
                catalogue
                    .target(&p, i * catalogue.task_count / 10_000)
                    .unwrap(),
            );
        }
        println!(
            "generation_benchmark {}",
            serde_json::json!({"phase":"asn_preview_warm", "asn":asn, "country":country, "timing":timing(&mut samples), "blocks":catalogue.blocks.len(), "tasks":catalogue.total_tasks, "addresses":catalogue.total_addresses, "cursor_10000_ms":start.elapsed().as_secs_f64()*1000.0})
        );
    }
}

pub(super) async fn calendar_fixture() -> deadpool_postgres::Object {
    use deadpool_postgres::{Manager, Pool};
    let config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(1)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    // Temporary tables shadow production names; all writes remain session-local.
    c.batch_execute("CREATE TEMP TABLE runtime_configuration(namespace TEXT PRIMARY KEY, document JSONB NOT NULL);
        CREATE TEMP TABLE task_generation_run(scanner_id TEXT NOT NULL,generated INTEGER NOT NULL,addresses BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL);
        CREATE INDEX ON task_generation_run(created_at) INCLUDE(generated,addresses);")
        .await.unwrap();
    c
}

#[tokio::test]
#[ignore = "session-local database performance check; requires STORAGE_TEST_DATABASE_URL"]
async fn daily_budget_aggregation_performance() {
    let mut c = calendar_fixture().await;
    let tx = c.transaction().await.unwrap();
    tx.execute(
        "INSERT INTO runtime_configuration VALUES('general','{\"timezone\":\"Asia/Shanghai\"}')",
        &[],
    )
    .await
    .unwrap();
    for rows in [100_000_i32, 1_000_000] {
        tx.batch_execute("TRUNCATE task_generation_run")
            .await
            .unwrap();
        tx.execute("INSERT INTO task_generation_run SELECT 'scanner-'||(n%100), 10,2560,NOW()-(n%90)*INTERVAL '1 day'-(n%3600)*INTERVAL '1 second' FROM generate_series(1,$1) n", &[&rows]).await.unwrap();
        tx.batch_execute("ANALYZE task_generation_run")
            .await
            .unwrap();
        let mut samples = vec![];
        for _ in 0..100 {
            let start = Instant::now();
            let usage = worker::daily_usage(&tx, "scanner-0", None).await.unwrap();
            samples.push(start.elapsed());
            assert!(usage[3] > 0);
            assert_eq!(usage[3], usage[2] * 256);
        }
        println!(
            "generation_benchmark {}",
            serde_json::json!({"phase":"daily_budget_query", "history_rows":rows,"timing":timing(&mut samples)})
        );
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "isolated schema queue benchmark; requires STORAGE_TEST_DATABASE_URL"]
async fn scanner_refill_performance() {
    use actix_web::web;
    use deadpool_postgres::{Manager, Pool};
    use std::{collections::HashMap, sync::Arc};
    use uuid::Uuid;
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("generation_perf_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema}"));
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(4)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    c.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    for sql in [
        include_str!("../../source/database/init.sql"),
        include_str!("../../source/database/migrate_scanner_diagnostics.sql"),
        include_str!("../../source/database/migrate_smart_scanning.sql"),
        include_str!("../../source/database/migrate_open_api.sql"),
    ] {
        c.batch_execute(sql).await.unwrap();
    }
    let owner:i32 = c.query_one("INSERT INTO users(username,password,role) VALUES('generation-perf','unused',1) RETURNING id",&[]).await.unwrap().get(0);
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["192.0.2.0/24".into()],
        ..Default::default()
    };
    c.execute(
        "INSERT INTO runtime_configuration(namespace,document) VALUES('automatic_target',$1)",
        &[&serde_json::to_value(&g).unwrap()],
    )
    .await
    .unwrap();
    let mut scanners = vec![];
    for n in 1..=100 {
        let scanner = Uuid::now_v7().to_string();
        let policy_id = Uuid::now_v7();
        let document = Policy {
            cidrs: vec![format!("192.0.2.{n}/32")],
            ipv4_task_prefix: 32,
            pending_low_watermark: 1,
            pending_high_watermark: 2,
            ..Default::default()
        };
        c.execute("INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,last_seen_at,runtime_state,accepting_tasks,supports_ipv4,ipv4_ready,supports_ipv6,ipv6_ready,scan_capabilities,dispatch_scope) VALUES($1,$1,$2,true,NOW(),'idle',true,true,true,true,true,$3,'shared')", &[&scanner,&owner,&serde_json::json!({"profiles":["port_only","service_inventory"]})]).await.unwrap();
        c.execute(
            "INSERT INTO task_generation_policy(id,owner_id,name) VALUES($1,$2,'perf')",
            &[&policy_id, &owner],
        )
        .await
        .unwrap();
        c.execute("INSERT INTO task_generation_policy_revision(policy_id,revision,document,changed_by) VALUES($1,1,$2,$3)", &[&policy_id,&serde_json::to_value(&document).unwrap(),&owner]).await.unwrap();
        c.execute("INSERT INTO scanner_generation_binding(scanner_id,mode,policy_id,policy_revision) VALUES($1,'custom',$2,1)", &[&scanner,&policy_id]).await.unwrap();
        scanners.push(scanner);
    }
    let maxmind = web::Data::new(MaxMindState::from_directory(
        tempfile::tempdir().unwrap().path(),
    ));
    for count in [10, 50, 100] {
        c.batch_execute("DELETE FROM scan_task_execution; DELETE FROM scan_task; DELETE FROM task_generation_run; DELETE FROM task_generation_state").await.unwrap();
        let active = &scanners[..count];
        c.execute("UPDATE scanner_generation_binding SET paused=NOT(scanner_id=ANY($1::TEXT[])),next_run_at=NOW()", &[&active]).await.unwrap();
        let mut cache = HashMap::<String, Arc<selector::Catalogue>>::new();
        let start = Instant::now();
        worker::tick(&pool, &maxmind, &g, &mut cache).await.unwrap();
        let cold = start.elapsed();
        let total: i64 = c
            .query_one("SELECT COUNT(*) FROM scan_task", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(total, count as i64);
        c.execute(
            "UPDATE scanner_generation_binding SET next_run_at=NOW()",
            &[],
        )
        .await
        .unwrap();
        let start = Instant::now();
        worker::tick(&pool, &maxmind, &g, &mut cache).await.unwrap();
        let warm = start.elapsed();
        let total: i64 = c
            .query_one("SELECT COUNT(*) FROM scan_task", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(total, count as i64, "full queues must not duplicate tasks");
        println!(
            "generation_benchmark {}",
            serde_json::json!({"phase":"scanner_refill","scanners":count,"generated":total,"cold_tick_ms":cold.as_secs_f64()*1000.0,"full_queue_tick_ms":warm.as_secs_f64()*1000.0,"catalogue_cache_entries":cache.len()})
        );
    }
    c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
