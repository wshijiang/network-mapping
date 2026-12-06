//! `/api/domain-scopes/*` and `/api/domain-assets/*`.
use super::store::{self, ScopeInput};
use super::{Error, Result, Viewer};
use crate::admin::UserBaseI;
use crate::audit::AuditContext;
use crate::elasticsearch::ElasticsearchService;
use actix_web::{HttpRequest, HttpResponse, http::StatusCode, web};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

const MAX_IMPORT: usize = 10_000;
const MAX_SELECTION: usize = 500;
const MAX_PAGE: usize = 200;

fn respond<T: Serialize>(result: Result<T>) -> HttpResponse {
    match result {
        Ok(data) => HttpResponse::Ok().json(json!({"success": true, "data": data})),
        Err(error) => HttpResponse::build(error.status).json(json!({
            "success": false, "code": error.code,
            "message": error.message.unwrap_or_else(|| error.code.to_owned()),
        })),
    }
}

fn es_error(error: String) -> Error {
    tracing::warn!(event = "DomainAssetStorageFailed", %error);
    Error::unavailable()
}

fn require_es(es: &ElasticsearchService) -> Result<()> {
    if es.enabled() {
        Ok(())
    } else {
        Err(Error::unavailable())
    }
}

async fn list(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        let rows = store::list(&pool, &viewer).await?;
        let ids: Vec<Uuid> = rows.iter().map(|row| row.get("id")).collect();
        // Asset counts are best effort: the scope list stays usable without ES.
        let counts = if es.enabled() && !ids.is_empty() {
            scope_counts(&es, &ids).await.ok()
        } else {
            None
        };
        let scopes: Vec<Value> = rows
            .iter()
            .map(|row| {
                let mut scope = store::scope_json(row);
                let id: Uuid = row.get("id");
                scope["assets"] = counts.as_ref().map_or(Value::Null, |counts| {
                    counts.get(&id.to_string()).cloned().unwrap_or_else(|| json!({"total": 0, "resolved": 0, "new_24h": 0}))
                });
                scope
            })
            .collect();
        let legacy_migrated: bool = pool
            .get()
            .await?
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM domain_scope_migration WHERE key=$1)",
                &[&super::legacy::MIGRATION_KEY],
            )
            .await?
            .get(0);
        Ok(json!({"scopes": scopes, "can_manage": viewer.can_manage, "assets_available": counts.is_some(), "legacy_migrated": legacy_migrated}))
    }.await)
}

async fn scope_counts(
    es: &ElasticsearchService,
    ids: &[Uuid],
) -> std::result::Result<BTreeMap<String, Value>, String> {
    let result = es
        .domain_asset_search(&json!({
            "size": 0, "track_total_hits": false,
            "query": {"terms": {"scope_id": ids}},
            "aggs": {"scopes": {"terms": {"field": "scope_id", "size": ids.len().max(1)}, "aggs": {
                "resolved": {"filter": {"term": {"status": "resolved"}}},
                "new_24h": {"filter": {"range": {"first_seen_at": {"gte": "now-24h"}}}}
            }}}
        }))
        .await?;
    Ok(result
        .pointer("/aggregations/scopes/buckets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            Some((
                bucket["key"].as_str()?.to_owned(),
                json!({
                    "total": bucket["doc_count"], "resolved": bucket["resolved"]["doc_count"],
                    "new_24h": bucket["new_24h"]["doc_count"],
                }),
            ))
        })
        .collect())
}

async fn create(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<ScopeInput>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::create(
            &pool,
            &viewer,
            &user,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn detail(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let client = pool.get().await?;
            let row = store::visible(&client, &viewer, *id).await?;
            let mut scope = store::scope_json(&row);
            scope["can_manage"] = json!(viewer.manages_scope(row.get("owner_id")));
            scope["activity"] = store::activity(&client, *id).await?;
            let policy: Option<Value> = client
                .query_opt(
                    "SELECT document FROM runtime_configuration WHERE namespace='dns_follow_up'",
                    &[],
                )
                .await?
                .map(|row| row.get(0));
            scope["port_follow_up_enabled"] =
                json!(policy.is_some_and(|policy| policy["enabled"] == true));
            Ok(scope)
        }
        .await,
    )
}

async fn update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<ScopeInput>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::update(
            &pool,
            &viewer,
            &user,
            *id,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn delete(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::delete(
            &pool,
            &viewer,
            &user,
            *id,
            &AuditContext::from_request(&req),
        )
        .await
        .map(|()| json!({"deleted": true})),
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RunInput {
    #[serde(default)]
    modules: Vec<String>,
}

async fn run(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: Option<web::Json<RunInput>>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    let modules = input
        .map(|input| input.into_inner().modules)
        .unwrap_or_default();
    respond(
        store::run_now(
            &pool,
            &viewer,
            &user,
            *id,
            modules,
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn runs(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(store::runs(&pool, &viewer, *id).await)
}

fn buckets(result: &Value, name: &str) -> Value {
    json!(result
        .pointer(&format!("/aggregations/{name}/buckets"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|bucket| json!({"key": bucket.get("key_as_string").unwrap_or(&bucket["key"]), "count": bucket["doc_count"]}))
        .collect::<Vec<_>>())
}

async fn overview(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        store::visible(&pool.get().await?, &viewer, *id).await?;
        require_es(&es)?;
        let result = es
            .domain_asset_search(&json!({
                "size": 0, "track_total_hits": true,
                "query": {"term": {"scope_id": *id}},
                "aggs": {
                    "status": {"terms": {"field": "status", "size": 10}},
                    "sources": {"terms": {"field": "sources", "size": 20}},
                    "suffixes": {"terms": {"field": "suffix", "size": 20}},
                    "authorized": {"filter": {"term": {"in_authorized_network": true}}},
                    "new_24h": {"filter": {"range": {"first_seen_at": {"gte": "now-24h"}}}},
                    "new_7d": {"filter": {"range": {"first_seen_at": {"gte": "now-7d"}}}},
                    "daily": {"filter": {"range": {"first_seen_at": {"gte": "now-30d/d"}}}, "aggs": {
                        "days": {"date_histogram": {"field": "first_seen_at", "calendar_interval": "day", "min_doc_count": 0,
                                 "extended_bounds": {"min": "now-29d/d", "max": "now/d"}}}
                    }}
                }
            }))
            .await
            .map_err(es_error)?;
        Ok(json!({
            "total": result.pointer("/hits/total/value").cloned().unwrap_or(json!(0)),
            "status": buckets(&result, "status"),
            "sources": buckets(&result, "sources"),
            "suffixes": buckets(&result, "suffixes"),
            "authorized": result.pointer("/aggregations/authorized/doc_count"),
            "new_24h": result.pointer("/aggregations/new_24h/doc_count"),
            "new_7d": result.pointer("/aggregations/new_7d/doc_count"),
            "daily": buckets(&result, "daily/days"),
        }))
    }.await)
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    scope: Option<Uuid>,
    sort: Option<String>,
    order: Option<String>,
    /// JSON array of the previous page's last `sort` values.
    after: Option<String>,
    size: Option<usize>,
}

async fn search(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    query: web::Query<SearchQuery>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        require_es(&es)?;
        let filter = super::query::compile(&query.q).map_err(|error| Error {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_query",
            message: Some(error.0),
        })?;
        let scopes = store::list(&pool, &viewer).await?;
        let names: BTreeMap<String, (String, i32)> = scopes
            .iter()
            .map(|row| (row.get::<_, Uuid>("id").to_string(), (row.get("name"), row.get("owner_id"))))
            .collect();
        let ids: Vec<&String> = match query.scope {
            Some(scope) => {
                let key = scope.to_string();
                if !names.contains_key(&key) {
                    return Err(Error::missing());
                }
                names.keys().filter(|id| **id == key).collect()
            }
            None => names.keys().collect(),
        };
        if ids.is_empty() {
            return Ok(json!({"items": [], "total": 0, "next": null}));
        }
        let field = match query.sort.as_deref().unwrap_or("first_seen") {
            "first_seen" => "first_seen_at",
            "last_seen" => "last_seen_at",
            "last_resolved" => "last_resolved_at",
            "confidence" => "confidence",
            "domain" => "domain",
            _ => return Err(Error::bad("invalid_sort")),
        };
        let order = match query.order.as_deref() {
            Some("asc") => "asc",
            Some("desc") | None => if field == "domain" { "asc" } else { "desc" },
            _ => return Err(Error::bad("invalid_order")),
        };
        let size = query.size.unwrap_or(50).clamp(1, MAX_PAGE);
        let mut body = json!({
            "size": size, "track_total_hits": true,
            "query": {"bool": {"filter": [{"terms": {"scope_id": ids}}, filter]}},
            "sort": [{field: {"order": order, "missing": "_last"}}, {"domain": "asc"}, {"scope_id": "asc"}],
            "_source": {"excludes": ["domain_reversed", "labels", "tenant_id"]}
        });
        if let Some(after) = query.after.as_deref().filter(|after| !after.is_empty()) {
            let after: Value = serde_json::from_str(after).map_err(|_| Error::bad("invalid_cursor"))?;
            if after.as_array().is_none_or(|values| values.len() != 3) {
                return Err(Error::bad("invalid_cursor"));
            }
            body["search_after"] = after;
        }
        let result = es.domain_asset_search(&body).await.map_err(es_error)?;
        let hits = result.pointer("/hits/hits").and_then(Value::as_array).cloned().unwrap_or_default();
        let next = (hits.len() == size).then(|| hits.last().and_then(|hit| hit.get("sort").cloned())).flatten();
        let items: Vec<Value> = hits
            .into_iter()
            .map(|mut hit| {
                let mut source = hit["_source"].take();
                if let Some((name, owner)) = source["scope_id"].as_str().and_then(|id| names.get(id)) {
                    source["scope_name"] = json!(name);
                    source["detail_allowed"] = json!(viewer.reads_asset_detail(*owner));
                }
                source
            })
            .collect();
        Ok(json!({"items": items, "total": result.pointer("/hits/total/value"), "next": next}))
    }.await)
}

async fn asset_detail(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    path: web::Path<(Uuid, String)>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    let (id, domain) = path.into_inner();
    respond(async {
        let client = pool.get().await?;
        let row = store::visible(&client, &viewer, id).await?;
        if !viewer.reads_asset_detail(row.get("owner_id")) {
            return Err(Error::forbidden());
        }
        require_es(&es)?;
        let domain = crate::dns::canonical_scan_domain(&domain).map_err(|_| Error::bad("invalid_domain"))?;
        let mut asset = es.domain_asset_get(id, &domain).await.map_err(es_error)?
            .ok_or(Error::status(StatusCode::NOT_FOUND, "asset_not_found"))?;
        let tasks = client
            .query(
                "SELECT t.task_id, st.stage, t.task_status, t.task_create_time FROM domain_scope_task st
                 JOIN scan_task t ON t.id = st.task_id WHERE st.scope_id=$1 AND $2 = ANY(st.domains)
                 ORDER BY st.created_at DESC LIMIT 20",
                &[&id, &domain],
            )
            .await?;
        asset["tasks"] = json!(tasks.iter().map(|row| json!({
            "task_id": row.get::<_, String>("task_id"), "stage": row.get::<_, String>("stage"),
            "status": row.get::<_, String>("task_status"), "created_at": row.get::<_, i64>("task_create_time"),
        })).collect::<Vec<_>>());
        if let Ok(relations) = es.discovery_relations(row.get("owner_id"), &domain).await {
            asset["evidence_runs"] = relations.pointer("/hits/total/value").cloned().unwrap_or(Value::Null);
        }
        Ok(asset)
    }.await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainsInput {
    domains: Vec<String>,
}

async fn manageable(pool: &Pool, viewer: &Viewer, id: Uuid) -> Result<store::Scope> {
    let row = store::visible(&pool.get().await?, viewer, id).await?;
    let scope = store::Scope::from_row(&row)?;
    if !viewer.manages_scope(scope.owner_id) {
        return Err(Error::forbidden());
    }
    Ok(scope)
}

async fn import(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<DomainsInput>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        let scope = manageable(&pool, &viewer, *id).await?;
        require_es(&es)?;
        let input = input.into_inner();
        if input.domains.is_empty() || input.domains.len() > MAX_IMPORT {
            return Err(Error::bad("import_1_to_10000_domains"));
        }
        let submitted = input.domains.len();
        let assets = super::modules::to_assets(&scope.config, input.domains, super::SOURCE_MANUAL, 0, false);
        let assets = super::modules::drop_globally_excluded(&pool, assets).await.map_err(es_error)?;
        let outcome = es.upsert_domain_assets(scope.id, scope.owner_id, &assets).await.map_err(es_error)?;
        let mut event = crate::audit::AuditEvent::user("configuration", "domain_scope.import", "success", &user)
            .resource("domain_scope", scope.id.to_string());
        event.metadata = json!({"submitted": submitted, "accepted": assets.len(), "new": outcome.created.len()});
        crate::audit::write_standalone(&pool, &AuditContext::from_request(&req), &event).await;
        Ok(json!({"submitted": submitted, "accepted": assets.len(), "new": outcome.created.len(), "rejected": submitted - assets.len()}))
    }.await)
}

async fn resolve(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<DomainsInput>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let scope = manageable(&pool, &viewer, *id).await?;
            if !scope.config.mode.resolves() {
                return Err(Error::status(StatusCode::CONFLICT, "scope_not_resolving"));
            }
            require_es(&es)?;
            let domains = input.into_inner().domains;
            if domains.is_empty() || domains.len() > MAX_SELECTION {
                return Err(Error::bad("select_1_to_500_domains"));
            }
            let domains = domains
                .iter()
                .map(|domain| {
                    crate::dns::canonical_scan_domain(domain)
                        .map_err(|_| Error::bad("invalid_domain"))
                })
                .collect::<Result<Vec<_>>>()?;
            let queued = es
                .requeue_domain_resolutions(scope.id, &domains)
                .await
                .map_err(es_error)?;
            Ok(json!({"queued": queued}))
        }
        .await,
    )
}

#[derive(Deserialize)]
struct RelatedQuery {
    status: Option<String>,
}

async fn related_roots(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<RelatedQuery>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let client = pool.get().await?;
            let row = store::visible(&client, &viewer, *id).await?;
            let scope = store::Scope::from_row(&row)?;
            let status = query.status.as_deref().filter(|status| {
                matches!(
                    *status,
                    "pending" | "auto_included" | "included" | "ignored" | "revoked"
                )
            });
            let mut data =
                super::related::list(&client, *id, status, scope.config.root_inclusion).await?;
            data["policy"] = json!({
                "root_inclusion": scope.config.root_inclusion,
                "max_auto_roots_per_day": scope.config.max_auto_roots_per_day,
                "max_depth": scope.config.budget.max_depth,
            });
            Ok(data)
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelatedAction {
    action: super::related::Action,
}

async fn related_root_action(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    path: web::Path<(Uuid, String)>,
    input: web::Json<RelatedAction>,
) -> HttpResponse {
    let viewer = Viewer::from_request(&req, &user);
    let (id, root) = path.into_inner();
    let action = input.into_inner().action;
    respond(
        async {
            let scope = manageable(&pool, &viewer, id).await?;
            require_es(&es)?;
            let root = crate::dns::canonical_scan_domain(&root)
                .map_err(|_| Error::bad("invalid_domain"))?;
            let mut client = pool.get().await?;
            super::related::decide_manually(&mut client, &es, id, &root, action, viewer.user_id)
                .await?;
            let mut event = crate::audit::AuditEvent::user(
                "configuration",
                action.audit_name(),
                "success",
                &user,
            )
            .resource("domain_scope", scope.id.to_string());
            event.metadata = json!({"root": root});
            crate::audit::write_standalone(&pool, &AuditContext::from_request(&req), &event).await;
            Ok(json!({"root": root, "action": action.audit_name()}))
        }
        .await,
    )
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/api/domain-scopes", web::get().to(list))
        .route("/api/domain-scopes", web::post().to(create))
        .route("/api/domain-assets/search", web::get().to(search))
        .route("/api/domain-scopes/{id}", web::get().to(detail))
        .route("/api/domain-scopes/{id}", web::put().to(update))
        .route("/api/domain-scopes/{id}", web::delete().to(delete))
        .route("/api/domain-scopes/{id}/runs", web::get().to(runs))
        .route("/api/domain-scopes/{id}/runs", web::post().to(run))
        .route("/api/domain-scopes/{id}/overview", web::get().to(overview))
        .route(
            "/api/domain-scopes/{id}/assets/import",
            web::post().to(import),
        )
        .route(
            "/api/domain-scopes/{id}/assets/resolve",
            web::post().to(resolve),
        )
        .route(
            "/api/domain-scopes/{id}/related-roots",
            web::get().to(related_roots),
        )
        .route(
            "/api/domain-scopes/{id}/related-roots/{root}",
            web::post().to(related_root_action),
        )
        .route(
            "/api/domain-scopes/{id}/assets/{domain}",
            web::get().to(asset_detail),
        );
}
