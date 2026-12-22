//! Boot reconcile (`apply_stored_current`) must not download filter catalogs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use dnscraft_filtering::{Clock as FilterClock, ServicesUrls, StoreConfig};
use serde_json::json;

use dnscraft_api::{
    ApplyFiltering, Audit, ConfigActor, ConfigService, ConfigStore, Db, ModuleAppliers,
    ModuleFuture,
};
use support::{BridgeClock, FilterApplier, NOW, TempDir, TestServer, at, seed_config};

fn full_snapshot() -> serde_json::Value {
    json!({
        "filtering": {
            "lists": [],
            "sets": [{
                "id": "default",
                "name": "Default",
                "lists": [],
                "custom_rules": "||offline.example^",
                "services": [],
                "block_mode": "refused",
                "mcp_rules": []
            }]
        },
        "clients": {},
        "policy": {},
        "listeners": {},
        "tls": {},
    })
}

#[tokio::test]
async fn apply_stored_current_does_not_fetch_remote_catalog() {
    static FETCHES: AtomicUsize = AtomicUsize::new(0);
    let server = TestServer::start(
        Router::new()
            .route(
                "/services.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            )
            .route(
                "/services_i18n.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            ),
    )
    .await;

    let temp = TempDir::new("stored-offline");
    let clock = BridgeClock::new(at(NOW));
    let filter_clock: Arc<dyn FilterClock> = Arc::clone(&clock) as Arc<dyn FilterClock>;
    let store_config = StoreConfig {
        allow_http_for_tests: true,
        ..Default::default()
    };
    let store = dnscraft_filtering::ListStore::open_with(
        temp.path(),
        store_config,
        Arc::clone(&filter_clock),
    )
    .expect("store");
    let engine = dnscraft_filtering::FilterEngine::open_without_scheduler(
        seed_config(),
        store,
        filter_clock,
    )
    .expect("engine");
    engine
        .set_services_urls(ServicesUrls {
            services: server.url("/services.json"),
            i18n: server.url("/services_i18n.json"),
        })
        .unwrap();

    let db = Db::open_in_memory(Arc::clone(&clock) as Arc<dyn dnscraft_api::Clock>)
        .await
        .unwrap();
    let audit = Audit::new(db.clone());
    let service = ConfigService::new(
        ConfigStore::new(db),
        audit,
        ModuleAppliers {
            filtering: Some(FilterApplier::new(Arc::clone(&engine))),
            filtering_engine: Some(Arc::clone(&engine)),
            ..ModuleAppliers::default()
        },
        "node-a",
    );

    let body = full_snapshot();
    service
        .replace(body.clone(), &ConfigActor::local(), None)
        .await
        .expect("first versioned write refreshes lists");
    let hits_after_replace = FETCHES.load(Ordering::SeqCst);
    assert!(
        hits_after_replace >= 2,
        "first replace should refresh the services catalog (hits={hits_after_replace})"
    );

    FETCHES.store(0, Ordering::SeqCst);
    let mut rule_only = body;
    rule_only["filtering"]["sets"][0]["custom_rules"] =
        json!("||offline.example^\n||extra.example^");
    service
        .replace(rule_only, &ConfigActor::local(), None)
        .await
        .expect("custom-rule edit applies");
    assert_eq!(
        FETCHES.load(Ordering::SeqCst),
        0,
        "custom-rule replace must not re-fetch remote lists/catalog"
    );

    FETCHES.store(0, Ordering::SeqCst);
    assert_eq!(
        service.apply_stored_current().await.unwrap(),
        Some(2),
        "re-applies the stored row (version 2 after rule-only replace)"
    );
    assert_eq!(
        FETCHES.load(Ordering::SeqCst),
        0,
        "boot reconcile must not hit remote catalog URLs"
    );
    assert!(
        engine.services().is_none(),
        "catalog stays unavailable without a cached services.json"
    );
}

#[tokio::test]
async fn seed_if_empty_does_not_fetch_remote_catalog() {
    static FETCHES: AtomicUsize = AtomicUsize::new(0);
    let server = TestServer::start(
        Router::new()
            .route(
                "/services.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            )
            .route(
                "/services_i18n.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            ),
    )
    .await;

    let temp = TempDir::new("seed-offline");
    let clock = BridgeClock::new(at(NOW));
    let filter_clock: Arc<dyn FilterClock> = Arc::clone(&clock) as Arc<dyn FilterClock>;
    let store_config = StoreConfig {
        allow_http_for_tests: true,
        ..Default::default()
    };
    let store = dnscraft_filtering::ListStore::open_with(
        temp.path(),
        store_config,
        Arc::clone(&filter_clock),
    )
    .expect("store");
    let engine = dnscraft_filtering::FilterEngine::open_without_scheduler(
        seed_config(),
        store,
        filter_clock,
    )
    .expect("engine");
    engine
        .set_services_urls(ServicesUrls {
            services: server.url("/services.json"),
            i18n: server.url("/services_i18n.json"),
        })
        .unwrap();

    let db = Db::open_in_memory(Arc::clone(&clock) as Arc<dyn dnscraft_api::Clock>)
        .await
        .unwrap();
    let audit = Audit::new(db.clone());
    let service = ConfigService::new(
        ConfigStore::new(db),
        audit,
        ModuleAppliers {
            filtering: Some(FilterApplier::new(Arc::clone(&engine))),
            filtering_engine: Some(Arc::clone(&engine)),
            ..ModuleAppliers::default()
        },
        "node-a",
    );

    assert_eq!(
        service.seed_if_empty(full_snapshot()).await.unwrap(),
        Some(1),
        "first boot seed stores version 1"
    );
    assert_eq!(
        FETCHES.load(Ordering::SeqCst),
        0,
        "bootstrap seed must not download the services catalog"
    );
    assert!(
        engine.services().is_none(),
        "catalog stays unavailable without a cached services.json"
    );
}

#[tokio::test]
async fn apply_synced_config_does_not_fetch_remote_catalog() {
    static FETCHES: AtomicUsize = AtomicUsize::new(0);
    let server = TestServer::start(
        Router::new()
            .route(
                "/services.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            )
            .route(
                "/services_i18n.json",
                get(|| async {
                    FETCHES.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}")
                }),
            ),
    )
    .await;

    let temp = TempDir::new("sync-offline");
    let clock = BridgeClock::new(at(NOW));
    let filter_clock: Arc<dyn FilterClock> = Arc::clone(&clock) as Arc<dyn FilterClock>;
    let store_config = StoreConfig {
        allow_http_for_tests: true,
        ..Default::default()
    };
    let store = dnscraft_filtering::ListStore::open_with(
        temp.path(),
        store_config,
        Arc::clone(&filter_clock),
    )
    .expect("store");
    let engine = dnscraft_filtering::FilterEngine::open_without_scheduler(
        seed_config(),
        store,
        filter_clock,
    )
    .expect("engine");
    engine
        .set_services_urls(ServicesUrls {
            services: server.url("/services.json"),
            i18n: server.url("/services_i18n.json"),
        })
        .unwrap();

    let db = Db::open_in_memory(Arc::clone(&clock) as Arc<dyn dnscraft_api::Clock>)
        .await
        .unwrap();
    let audit = Audit::new(db.clone());
    let service = ConfigService::new(
        ConfigStore::new(db),
        audit,
        ModuleAppliers {
            filtering: Some(FilterApplier::new(Arc::clone(&engine))),
            filtering_engine: Some(Arc::clone(&engine)),
            ..ModuleAppliers::default()
        },
        "node-b",
    );

    assert_eq!(
        service
            .apply_synced_config(full_snapshot(), 1)
            .await
            .expect("cluster push applies offline"),
        1
    );
    assert_eq!(
        FETCHES.load(Ordering::SeqCst),
        0,
        "cluster sync must not block on catalog download"
    );
}

/// Points `https://lists.example` at the loopback server: the config itself
/// accepts only public https sources.
struct LocalLists {
    base: String,
    inner: Arc<FilterApplier>,
}

impl ApplyFiltering for LocalLists {
    fn apply<'a>(&'a self, config: &'a serde_json::Value) -> ModuleFuture<'a> {
        Box::pin(async move {
            let local = config
                .to_string()
                .replace("https://lists.example", &self.base);
            self.inner
                .apply(&serde_json::from_str(&local).unwrap())
                .await
        })
    }
}

#[tokio::test]
async fn a_failed_list_refresh_puts_the_previous_filtering_config_back() {
    static OLD_LIST_DOWN: AtomicBool = AtomicBool::new(false);
    let server = TestServer::start(
        Router::new()
            .route(
                "/old.txt",
                get(|| async {
                    if OLD_LIST_DOWN.load(Ordering::SeqCst) {
                        Err(axum::http::StatusCode::NOT_FOUND)
                    } else {
                        Ok("||old.example^\n")
                    }
                }),
            )
            .route("/new.txt", get(|| async { "||new.example^\n" }))
            .route("/services.json", get(|| async { "{}" }))
            .route("/services_i18n.json", get(|| async { "{}" })),
    )
    .await;
    let temp = TempDir::new("refresh-restore");
    let clock = BridgeClock::new(at(NOW));
    let filter_clock: Arc<dyn FilterClock> = Arc::clone(&clock) as Arc<dyn FilterClock>;
    let store_config = StoreConfig {
        allow_http_for_tests: true,
        ..Default::default()
    };
    let store = dnscraft_filtering::ListStore::open_with(
        temp.path(),
        store_config,
        Arc::clone(&filter_clock),
    )
    .expect("store");
    let engine = dnscraft_filtering::FilterEngine::open_without_scheduler(
        seed_config(),
        store,
        filter_clock,
    )
    .expect("engine");
    engine
        .set_services_urls(ServicesUrls {
            services: server.url("/services.json"),
            i18n: server.url("/services_i18n.json"),
        })
        .unwrap();
    let db = Db::open_in_memory(Arc::clone(&clock) as Arc<dyn dnscraft_api::Clock>)
        .await
        .unwrap();
    let service = ConfigService::new(
        ConfigStore::new(db.clone()),
        Audit::new(db),
        ModuleAppliers {
            filtering: Some(Arc::new(LocalLists {
                base: server.url(""),
                inner: FilterApplier::new(Arc::clone(&engine)),
            })),
            filtering_engine: Some(Arc::clone(&engine)),
            ..ModuleAppliers::default()
        },
        "node-a",
    );
    service
        .replace(full_snapshot(), &ConfigActor::local(), None)
        .await
        .unwrap();
    let mut body = full_snapshot();
    body["filtering"]["lists"] = json!([{
        "id": "gone",
        "name": "Gone",
        "source": { "url": "https://lists.example/missing.txt" },
        "enabled": true,
    }]);
    body["filtering"]["sets"][0]["custom_rules"] = json!("||rejected.example^");
    let error = service
        .replace(body, &ConfigActor::local(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "filter_list.fetch_failed");
    assert_eq!(service.current().await.unwrap().0, Some(1));
    let live = engine.installed_config().unwrap();
    assert_eq!(live.sets[0].custom_rules, "||offline.example^");
    assert!(live.lists.is_empty(), "the rejected list is gone");

    // Only the lists a write changes can fail it: "old" going down later does
    // not block adding "new".
    let list = |id: &str| {
        json!({
            "id": id,
            "name": id,
            "source": { "url": format!("https://lists.example/{id}.txt") },
            "enabled": true,
        })
    };
    let mut body = full_snapshot();
    body["filtering"]["lists"] = json!([list("old")]);
    service
        .replace(body.clone(), &ConfigActor::local(), None)
        .await
        .unwrap();
    OLD_LIST_DOWN.store(true, Ordering::SeqCst);
    body["filtering"]["lists"] = json!([list("old"), list("new")]);
    service
        .replace(body, &ConfigActor::local(), None)
        .await
        .unwrap();
}
