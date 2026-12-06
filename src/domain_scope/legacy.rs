//! One-time import of the legacy `automatic_target.domain_discovery` rules
//! into scopes (plan §13). Release N keeps the legacy SQL and tables so
//! in-flight legacy tasks finish; the legacy config becomes read-only.
use super::config::{Mode, ModuleSchedule, Modules, ScopeConfig};
use super::{AssetUpsert, MODULE_CT_CRTSH, MODULE_LOCAL_INVENTORY, SOURCE_SEED};
use crate::domain_discovery::AutomaticDomainConfig;
use crate::elasticsearch::ElasticsearchService;
use actix_web::HttpResponse;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use uuid::Uuid;

pub const MIGRATION_KEY: &str = "legacy_automatic_domain";
type Error = Box<dyn std::error::Error + Send + Sync>;

fn mode(mode: crate::domain_discovery::automatic_config::Mode) -> (bool, Mode) {
    use crate::domain_discovery::automatic_config::Mode as Legacy;
    match mode {
        Legacy::Paused => (false, Mode::Discover),
        Legacy::Discover => (true, Mode::Discover),
        Legacy::Dns => (true, Mode::Resolve),
        Legacy::Scan => (true, Mode::Scan),
    }
}

/// Scope documents equivalent to the legacy configuration: `(legacy_key, name, enabled, config)`.
pub(crate) fn convert(legacy: &AutomaticDomainConfig) -> Vec<(String, String, bool, ScopeConfig)> {
    use crate::domain_discovery::automatic_config::Source;
    let budget = |config: &mut ScopeConfig| {
        config.budget.dns_refresh_seconds = legacy.dns_refresh_seconds;
        config.budget.port_refresh_seconds = legacy.port_refresh_seconds;
        config.budget.retry_seconds = legacy.retry_seconds;
        config.budget.dns_batch_size = legacy.dns_batch_size;
        config.budget.port_batch_size = legacy.port_batch_size;
    };
    let schedule = |enabled| ModuleSchedule {
        enabled,
        interval_seconds: legacy.discovery_interval_seconds,
    };
    let mut scopes = Vec::new();
    if legacy.source == Source::Roots {
        for rule in &legacy.rules {
            let (enabled, mode) = mode(rule.policy.mode);
            let mut config = ScopeConfig {
                mode,
                domains: [rule.root.clone()].into(),
                excluded_domains: rule.policy.excluded_domains.clone(),
                authorized_cidrs: rule.policy.authorized_cidrs.clone(),
                resolver_id: rule.policy.resolver_id.clone(),
                ports: rule.policy.ports.clone(),
                modules: Modules {
                    ct_crtsh: schedule(rule.certificate_transparency),
                    local_inventory: schedule(false),
                    dns_graph: schedule(false),
                    tls_san: schedule(false),
                    ..Default::default()
                },
                ..Default::default()
            };
            budget(&mut config);
            scopes.push((
                format!("roots:{}", rule.root),
                rule.root.clone(),
                legacy.enabled && enabled,
                config,
            ));
        }
    } else if !legacy.inventory.authorized_cidrs.is_empty() {
        let (enabled, mode) = mode(legacy.inventory.mode);
        let mut config = ScopeConfig {
            mode,
            networks: legacy.inventory.authorized_cidrs.clone(),
            network_domains: true,
            excluded_domains: legacy.inventory.excluded_domains.clone(),
            authorized_cidrs: legacy.inventory.authorized_cidrs.clone(),
            resolver_id: legacy.inventory.resolver_id.clone(),
            ports: legacy.inventory.ports.clone(),
            modules: Modules {
                ct_crtsh: schedule(false),
                local_inventory: schedule(true),
                dns_graph: schedule(false),
                tls_san: schedule(false),
                ..Default::default()
            },
            ..Default::default()
        };
        budget(&mut config);
        scopes.push((
            "inventory".to_owned(),
            "自动枚举（迁移）".to_owned(),
            legacy.enabled && enabled,
            config,
        ));
    }
    scopes
}

async fn migrated(pool: &Pool) -> Result<bool, Error> {
    Ok(pool
        .get()
        .await?
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM domain_scope_migration WHERE key=$1)",
            &[&MIGRATION_KEY],
        )
        .await?
        .get(0))
}

/// Idempotent; retried by the scheduler until it completes.
pub(crate) async fn import(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    if migrated(pool).await? {
        return Ok(());
    }
    let client = pool.get().await?;
    let legacy: AutomaticDomainConfig = client
        .query_opt(
            "SELECT document->'domain_discovery' FROM runtime_configuration WHERE namespace='automatic_target'",
            &[],
        )
        .await?
        .and_then(|row| row.get::<_, Option<Value>>(0))
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let scopes = convert(&legacy);
    let owner: Option<i32> = client
        .query_opt(
            "SELECT id FROM users WHERE role = 0 AND disabled_at IS NULL AND deleted_at IS NULL ORDER BY id LIMIT 1",
            &[],
        )
        .await?
        .map(|row| row.get(0));
    let Some(owner) = owner.or(if scopes.is_empty() { Some(0) } else { None }) else {
        return Err("legacy import needs the system user".into());
    };
    let mut imported = Vec::new();
    for (key, name, enabled, config) in scopes {
        let Ok(config) = config.normalize() else {
            tracing::warn!(
                event = "LegacyDomainRuleSkipped",
                key,
                "旧版自动域名规则无法迁移，已跳过"
            );
            continue;
        };
        let row = client
            .query_opt(
                "INSERT INTO domain_scope (id, name, owner_id, enabled, config, legacy_key) VALUES ($1,$2,$3,$4,$5,$6)
                 ON CONFLICT (legacy_key) DO NOTHING RETURNING id",
                &[&Uuid::now_v7(), &name, &owner, &enabled, &json!(config), &key],
            )
            .await?;
        let id: Uuid = match row {
            Some(row) => row.get(0),
            None => client
                .query_one("SELECT id FROM domain_scope WHERE legacy_key=$1", &[&key])
                .await?
                .get(0),
        };
        let root = key.strip_prefix("roots:").unwrap_or("");
        let candidates: Vec<String> = client
            .query(
                "SELECT domain FROM automatic_domain_candidate WHERE root=$1",
                &[&root],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        let assets: Vec<AssetUpsert> = candidates
            .into_iter()
            .filter_map(|domain| {
                let suffix = config.matching_suffix(&domain).map(str::to_owned);
                if suffix.is_none() && !config.network_domains {
                    return None;
                }
                let source = if domain == root {
                    SOURCE_SEED
                } else if root.is_empty() {
                    MODULE_LOCAL_INVENTORY
                } else {
                    MODULE_CT_CRTSH
                };
                Some(AssetUpsert {
                    excluded: config.excluded(&domain),
                    suffix: suffix.unwrap_or_default(),
                    source: source.to_owned(),
                    depth: 0,
                    domain,
                })
            })
            .collect();
        es.upsert_domain_assets(id, owner, &assets).await?;
        imported.push(json!({"key": key, "scope_id": id, "assets": assets.len()}));
    }
    client
        .execute(
            "INSERT INTO domain_scope_migration (key, details) VALUES ($1,$2) ON CONFLICT (key) DO NOTHING",
            &[&MIGRATION_KEY, &json!({"scopes": imported})],
        )
        .await?;
    tracing::info!(
        event = "LegacyDomainDiscoveryImported",
        scopes = imported.len(),
        "旧版自动域名发现已迁移到域名发现范围"
    );
    Ok(())
}

/// Release N: after import the legacy domain-discovery section is read-only.
pub(crate) async fn guard_frozen(
    pool: &Pool,
    current: &AutomaticDomainConfig,
    document: &Value,
) -> Result<(), HttpResponse> {
    let migrated = migrated(pool).await.unwrap_or(false);
    if !migrated {
        return Ok(());
    }
    let incoming: AutomaticDomainConfig = document
        .get("domain_discovery")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .unwrap_or(None)
        .unwrap_or_default();
    if json!(incoming) == json!(current) {
        return Ok(());
    }
    Err(HttpResponse::Conflict().json(json!({
        "success": false, "code": "legacy_config_migrated",
        "message": "旧版自动域名发现配置已迁移到「域名发现」范围，此处只读；请在域名发现页面管理",
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain_discovery::automatic_config::{
        AutomaticDomainRule, DomainPolicy, Mode as Legacy, Source,
    };

    #[test]
    fn roots_become_one_scope_each_with_mapped_modes() {
        let legacy = AutomaticDomainConfig {
            enabled: true,
            rules: vec![
                AutomaticDomainRule {
                    root: "example.com".into(),
                    certificate_transparency: true,
                    policy: DomainPolicy {
                        mode: Legacy::Scan,
                        authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                        ..Default::default()
                    },
                },
                AutomaticDomainRule {
                    root: "example.org".into(),
                    certificate_transparency: false,
                    policy: DomainPolicy {
                        mode: Legacy::Paused,
                        ..Default::default()
                    },
                },
            ],
            ..Default::default()
        };
        let scopes = convert(&legacy);
        assert_eq!(scopes.len(), 2);
        let (key, _, enabled, config) = &scopes[0];
        assert_eq!(key, "roots:example.com");
        assert!(*enabled && config.mode == Mode::Scan && config.modules.ct_crtsh.enabled);
        assert!(config.clone().normalize().is_ok());
        assert!(!scopes[1].2, "paused rules import disabled");
        assert!(!scopes[1].3.modules.ct_crtsh.enabled);
    }

    #[test]
    fn inventory_becomes_a_network_scope() {
        let legacy = AutomaticDomainConfig {
            enabled: true,
            source: Source::Inventory,
            inventory: DomainPolicy {
                mode: Legacy::Dns,
                authorized_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
                ..Default::default()
            },
            ..Default::default()
        };
        let scopes = convert(&legacy);
        assert_eq!(scopes.len(), 1);
        let config = scopes[0].3.clone().normalize().unwrap();
        assert!(config.network_domains && config.modules.local_inventory.enabled);
        assert_eq!(config.mode, Mode::Resolve);
    }
}
