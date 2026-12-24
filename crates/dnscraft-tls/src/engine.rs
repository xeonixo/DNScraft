//! [`TlsEngine`]: load certs, schedule renewal and DynDNS, expose status.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use tokio::sync::{Mutex, Notify, RwLock, broadcast};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::acme::{
    AcmeAccountStatus, AcmeBackend, AcmeOrderStatus, InstantAcme, RevocationReason, account_status,
};
use crate::clock::Clock;
use crate::cloudflare::{
    CLOUDFLARE_API_BASE, CloudflareClient, DnsRecord, DnsRecordSpec, ListZoneRecordsQuery,
    ZoneInfo, ZoneRecordsPage,
};
use crate::config::{DnsProviderKind, TlsConfig, ZoneConfig};
use crate::dyndns::{DynDnsResult, EchoClient, InventoryRecord, dyndns_interval, dyndns_pass};
use crate::error::TlsError;
use crate::issue::{issue, sign_csr};
use crate::pem_util::{certified_key_from_pem, fingerprint_sha256, parse_leaf_info};
use crate::renew::{
    AriWindow, RenewFn, RenewScheduler, ScheduleFn, StatusFn, current_ari_window, next_renewal,
    renewal_not_needed,
};
use crate::resolver::CertResolver;
use crate::status::{
    AriStatus, CertSource, DynDnsAuditEntry, IssueOutcome, IssueRecord, PreflightCheck,
    PreflightReport, RateLimitStatus, TlsMetrics, TlsStatus,
};
use crate::store::{CertMeta, CertStore, push_dyndns_audit, push_history};
use crate::{CLOUDFLARE_API_TOKEN_ENV, Secret, read_secret};

/// One attached Domain-Zone (`public_domain` or an entry in `dns_provider.zones`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AttachedDomainZone {
    /// Cloudflare zone id when known (configured or resolved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Zone apex name.
    pub name: String,
    /// Cloudflare lifecycle status when resolved (`active`, `pending`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Authoritative nameserver hostnames when resolved.
    pub name_servers: Vec<String>,
    /// `public_domain` or `dns_provider`.
    pub source: String,
}

fn apply_zone_info(zone: &mut AttachedDomainZone, info: ZoneInfo) {
    zone.id = Some(info.id);
    zone.name = info.name;
    zone.status = Some(info.status);
    zone.name_servers = info.name_servers;
}

fn normalise_apex(name: &str) -> Result<String, TlsError> {
    dnscraft_common::config::normalise_domain(name).map_err(TlsError::config)
}

/// Injectable dependencies for [`TlsEngine::open_with`] (tests / custom ACME).
pub struct EngineDeps {
    /// ACME directory + order backend.
    pub acme: Arc<dyn AcmeBackend>,
    /// Cloudflare API base (`None` → production).
    pub cloudflare_base_url: Option<String>,
    /// Public IP echo client.
    pub echo: EchoClient,
    /// Cloudflare API token.
    pub token: Secret,
    /// Accept loopback `http://` URLs during validation (tests only).
    #[doc(hidden)]
    pub allow_http_for_tests: bool,
}

/// Callback run with the certificate names after a successful issuance.
pub type IssuedHook = Arc<dyn Fn(&[String]) + Send + Sync>;

/// Owns the certificate store, hot-reload resolver, and background tasks.
///
/// Drop aborts the renew scheduler and DynDNS loop. Background tasks hold only
/// a [`Weak`] to the shared state so they exit when the engine is dropped.
pub struct TlsEngine {
    inner: Arc<EngineInner>,
    renew: Option<RenewScheduler>,
    dyndns_handle: Option<JoinHandle<()>>,
    stop: Arc<Notify>,
}

/// Shared state held by the engine and (weakly) by background tasks.
///
/// Public so lifecycle tests can [`TlsEngine::downgrade`] and observe drop.
pub struct EngineInner {
    clock: Arc<dyn Clock>,
    store: CertStore,
    resolver: Arc<CertResolver>,
    config: RwLock<TlsConfig>,
    acme: Arc<dyn AcmeBackend>,
    cloudflare: RwLock<CloudflareClient>,
    echo: EchoClient,
    token: RwLock<Secret>,
    cloudflare_base_url: Option<String>,
    status: RwLock<TlsStatus>,
    ari_window: RwLock<Option<AriWindow>>,
    rate_limit: RwLock<RateLimitStatus>,
    /// Single-flight issuance: waiters join the in-flight attempt.
    issue_flight: Mutex<Option<broadcast::Sender<Result<(), TlsError>>>>,
    /// Single-flight for DynDNS.
    dyndns_lock: Mutex<()>,
    /// Serializes ACME orders: the account has one pending-order slot, so a
    /// node CSR order and the master's own renewal must not overlap.
    order_lock: Mutex<()>,
    acme_enabled: Arc<AtomicBool>,
    /// False on a cluster sub-node: certificates come from the master, this
    /// node never orders them itself.
    acme_allowed: AtomicBool,
    /// Called with the certificate names after every successful issuance.
    on_issued: std::sync::RwLock<Option<IssuedHook>>,
    /// This node's id (from config); `None` falls back to `DNSCRAFT_NODE_ID`.
    node_id: std::sync::RwLock<Option<String>>,
    dyndns_enabled: Arc<AtomicBool>,
    allow_http_for_tests: bool,
    renew_success: AtomicU64,
    renew_failure: AtomicU64,
}

impl Drop for TlsEngine {
    fn drop(&mut self) {
        self.stop.notify_waiters();
        if let Some(r) = self.renew.take() {
            drop(r);
        }
        if let Some(h) = self.dyndns_handle.take() {
            h.abort();
        }
    }
}

impl TlsEngine {
    /// Opens the engine with production ACME / Cloudflare / echo clients.
    ///
    /// Loads any last-good certificate into the resolver even when ACME or
    /// Cloudflare are unreachable. Background tasks start on the current Tokio
    /// runtime.
    pub fn open(
        config: TlsConfig,
        data_dir: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TlsError> {
        Self::open_for_role(config, data_dir, clock, false)
    }

    /// Like [`Self::open`], for a cluster role. With `sub_node` the engine
    /// never orders ACME certificates, from the very first instant: the flag
    /// is part of construction, so neither the renew scheduler nor a startup
    /// renewal can race a later [`Self::set_node_context`].
    pub fn open_for_role(
        mut config: TlsConfig,
        data_dir: &Path,
        clock: Arc<dyn Clock>,
        sub_node: bool,
    ) -> Result<Self, TlsError> {
        config.validate()?;
        // Env / `*_FILE` when present; empty when the UI/kv will supply it later.
        let token = read_secret(CLOUDFLARE_API_TOKEN_ENV).unwrap_or_else(|_| Secret::new(""));
        let deps = EngineDeps {
            acme: Arc::new(InstantAcme::new()?),
            cloudflare_base_url: None,
            echo: EchoClient::new()?,
            token,
            allow_http_for_tests: false,
        };
        Self::open_with_role(config, data_dir, clock, deps, sub_node)
    }

    /// Like [`Self::open`] with injectable ACME, Cloudflare base URL, and echo.
    pub fn open_with(
        config: TlsConfig,
        data_dir: &Path,
        clock: Arc<dyn Clock>,
        deps: EngineDeps,
    ) -> Result<Self, TlsError> {
        Self::open_with_role(config, data_dir, clock, deps, false)
    }

    /// [`Self::open_with`] for a cluster role; see [`Self::open_for_role`].
    pub fn open_with_role(
        mut config: TlsConfig,
        data_dir: &Path,
        clock: Arc<dyn Clock>,
        deps: EngineDeps,
        sub_node: bool,
    ) -> Result<Self, TlsError> {
        let acme_allowed = !sub_node;
        let token_for_validate = deps.token.clone();
        config.validate_with_token_impl(|_| Ok(token_for_validate), deps.allow_http_for_tests)?;

        let store = CertStore::open(data_dir)?;
        let resolver = Arc::new(CertResolver::new());

        // Permission problems on key.pem / account.json must not panic or abort
        // open: refuse to install a too-open key, record tls.store.permissions
        // in state/status, leave files for the operator to chmod (see README).
        let mut permissions_err: Option<TlsError> = None;
        if let Err(e) = store.check_account_permissions() {
            permissions_err = Some(e);
        }
        let loaded = match store.load() {
            Ok(v) => v,
            Err(e @ TlsError::StorePermissions { .. }) => {
                permissions_err = Some(e);
                None
            }
            Err(e) => return Err(e),
        };
        if let Some(loaded) = &loaded {
            if state_revoked(&store) {
                warn!("stored certificate is marked revoked; not serving it");
            } else if let Err(e) = resolver.install(&loaded.chain_pem, loaded.key.as_bytes()) {
                warn!(code = e.code(), "stored cert could not be installed: {e}");
            } else {
                info!("loaded last-good certificate into resolver");
            }
        }

        // Bootstrap manual material only when the store has no certificate yet;
        // a later API upload must not be reverted on restart.
        if loaded.is_none()
            && !state_revoked(&store)
            && let Some(manual) = &config.manual
        {
            let fullchain = manual.fullchain_pem();
            match store.save(
                fullchain.as_bytes(),
                manual.key_pem.expose().as_bytes(),
                &CertMeta {
                    source: CertSource::Manual,
                    ..CertMeta::default()
                },
            ) {
                Ok(()) => {
                    if let Err(e) =
                        resolver.install(fullchain.as_bytes(), manual.key_pem.expose().as_bytes())
                    {
                        warn!(code = e.code(), "manual cert could not be installed: {e}");
                    } else {
                        info!("installed configured manual certificate");
                    }
                }
                Err(e) => warn!(code = e.code(), "manual cert could not be saved: {e}"),
            }
        }
        if let Some(ref e) = permissions_err {
            warn!(code = e.code(), "{e}");
            let mut state = store.load_state();
            state.last_error = Some(e.code().to_owned());
            if let Err(save_err) = store.save_state(&state) {
                warn!(
                    code = save_err.code(),
                    "could not persist store permissions error"
                );
            }
        }

        let base = deps
            .cloudflare_base_url
            .clone()
            .unwrap_or_else(|| CLOUDFLARE_API_BASE.to_owned());
        let cloudflare = CloudflareClient::with_base_url(
            deps.token.clone(),
            config.public_domain.clone(),
            &config.dns_provider.cloudflare,
            base,
        )?
        .with_zones(config.dns_provider.zones.clone());

        let acme_enabled = Arc::new(AtomicBool::new(config.acme.enabled && acme_allowed));
        let dyndns_enabled = Arc::new(AtomicBool::new(config.dyndns.enabled));

        let status = build_status(&config, &store, clock.as_ref(), None);

        let rate_limit = persisted_rate_limit(&store, clock.now());
        let inner = Arc::new(EngineInner {
            clock: Arc::clone(&clock),
            store,
            resolver,
            config: RwLock::new(config),
            acme: deps.acme,
            cloudflare: RwLock::new(cloudflare),
            echo: deps.echo,
            token: RwLock::new(deps.token),
            cloudflare_base_url: deps.cloudflare_base_url,
            status: RwLock::new(status),
            ari_window: RwLock::new(None),
            rate_limit: RwLock::new(rate_limit),
            issue_flight: Mutex::new(None),
            dyndns_lock: Mutex::new(()),
            order_lock: Mutex::new(()),
            acme_enabled: Arc::clone(&acme_enabled),
            acme_allowed: AtomicBool::new(acme_allowed),
            on_issued: std::sync::RwLock::new(None),
            node_id: std::sync::RwLock::new(None),
            dyndns_enabled: Arc::clone(&dyndns_enabled),
            allow_http_for_tests: deps.allow_http_for_tests,
            renew_success: AtomicU64::new(0),
            renew_failure: AtomicU64::new(0),
        });

        let stop = Arc::new(Notify::new());
        let renew = start_renew_scheduler(Arc::clone(&inner), Arc::clone(&acme_enabled));
        let dyndns_handle = start_dyndns_loop(Arc::clone(&inner), Arc::clone(&stop));

        {
            let weak = Arc::downgrade(&inner);
            tokio::spawn(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.refresh_ari().await;
                    inner.refresh_status().await;
                }
            });
        }

        Ok(Self {
            inner,
            renew: Some(renew),
            dyndns_handle: Some(dyndns_handle),
            stop,
        })
    }

    /// Shared cert resolver for listeners.
    pub fn resolver(&self) -> Arc<CertResolver> {
        Arc::clone(&self.inner.resolver)
    }

    /// Snapshot of certificate / DynDNS / error status.
    ///
    /// Prefer [`Self::status_async`] from async code (this may block briefly).
    pub fn status(&self) -> TlsStatus {
        let expiry_warn = self.inner.config.blocking_read().expiry_warn;
        let mut status = self.inner.status.blocking_read().clone();
        status.refresh_expiry(self.inner.clock.now(), expiry_warn);
        status
    }

    /// Async status read.
    pub async fn status_async(&self) -> TlsStatus {
        let expiry_warn = self.inner.config.read().await.expiry_warn;
        let mut status = self.inner.status.read().await.clone();
        status.refresh_expiry(self.inner.clock.now(), expiry_warn);
        status
    }

    /// Days-to-expiry gauge and renewal success/failure totals.
    pub async fn metrics(&self) -> TlsMetrics {
        TlsMetrics {
            days_to_expiry: self.status_async().await.days_to_expiry,
            renew_success_total: self.inner.renew_success.load(Ordering::Relaxed),
            renew_failure_total: self.inner.renew_failure.load(Ordering::Relaxed),
        }
    }

    /// Installs or clears the Cloudflare API token (UI/kv or env bootstrap).
    ///
    /// Rebuilds the Cloudflare client against the current config. An empty
    /// secret clears the in-memory token.
    pub async fn set_cloudflare_token(&self, token: Secret) -> Result<(), TlsError> {
        let config = self.inner.config.read().await.clone();
        let base = self
            .inner
            .cloudflare_base_url
            .clone()
            .unwrap_or_else(|| CLOUDFLARE_API_BASE.to_owned());
        let cf = CloudflareClient::with_base_url(
            token.clone(),
            config.public_domain.clone(),
            &config.dns_provider.cloudflare,
            base,
        )?
        .with_zones(config.dns_provider.zones.clone());
        *self.inner.token.write().await = token;
        *self.inner.cloudflare.write().await = cf;
        Ok(())
    }

    /// Sets the cluster context: this node's id (used for per-node DynDNS
    /// profiles) and whether this node may order ACME certificates itself
    /// (`false` on a sub-node). DynDNS, store loading and hot reload are
    /// unaffected.
    pub fn set_node_context(&self, node_id: Option<String>, acme_allowed: bool) {
        *self
            .inner
            .node_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = node_id;
        self.inner
            .acme_allowed
            .store(acme_allowed, Ordering::SeqCst);
        if !acme_allowed {
            self.inner.acme_enabled.store(false, Ordering::SeqCst);
        }
    }

    /// Registers a callback run after every successful issuance/renewal
    /// (the cluster master uses it to tell sub-nodes to fetch the new cert).
    pub fn set_on_issued(&self, hook: IssuedHook) {
        *self
            .inner
            .on_issued
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Validates `config`, swaps it in, and updates background flags.
    ///
    /// A change of `public_domain` triggers a renewal when ACME is enabled.
    /// Does not kick the scheduler for that renewal (avoids a duplicate order
    /// after `renew_now` finishes).
    pub async fn apply_config(&self, mut config: TlsConfig) -> Result<(), TlsError> {
        let token = self.inner.token.read().await.clone();
        config.validate_with_token_impl(|_| Ok(token.clone()), self.inner.allow_http_for_tests)?;

        let old_domain = self.inner.config.read().await.public_domain.clone();
        let domain_changed = old_domain != config.public_domain;
        let acme_on = config.acme.enabled && self.inner.acme_allowed.load(Ordering::SeqCst);
        let acme_was_on = self.inner.acme_enabled.load(Ordering::SeqCst);
        let auto_deactivate = config.acme.account.auto_deactivate;
        let manual = config.manual.clone();

        self.inner.acme_enabled.store(acme_on, Ordering::SeqCst);
        self.inner
            .dyndns_enabled
            .store(config.dyndns.enabled, Ordering::SeqCst);

        let base = self
            .inner
            .cloudflare_base_url
            .clone()
            .unwrap_or_else(|| CLOUDFLARE_API_BASE.to_owned());
        let cf = CloudflareClient::with_base_url(
            token,
            config.public_domain.clone(),
            &config.dns_provider.cloudflare,
            base,
        )?
        .with_zones(config.dns_provider.zones.clone());
        *self.inner.cloudflare.write().await = cf;
        *self.inner.config.write().await = config;

        // Bootstrap manual material only when the store has no certificate yet
        // (mirror `open`): never revert a newer API upload, and never clear a
        // persisted revocation by re-installing configured material.
        let no_cert = matches!(self.inner.store.load(), Ok(None));
        if let Some(manual) = manual
            && no_cert
            && !state_revoked(&self.inner.store)
        {
            self.upload_manual_cert(&manual.cert_pem, &manual.key_pem, &manual.chain_pem)
                .await?;
        }

        if acme_was_on && !acme_on && auto_deactivate {
            let cfg = self.inner.config.read().await.clone();
            if let Err(e) = self
                .inner
                .acme
                .deactivate_account(&self.inner.store, &cfg.acme)
                .await
            {
                warn!(code = e.code(), "ACME account deactivation failed: {e}");
            } else {
                info!("ACME account deactivated");
            }
        }

        self.inner.refresh_ari().await;
        self.inner.refresh_status().await;

        if domain_changed && acme_on {
            info!(old = %old_domain, "public_domain changed; renewing");
            let _ = self.renew_now().await;
        } else if let (true, Some(r)) = (acme_on && !acme_was_on, &self.renew) {
            // A kick forces an order (it skips the schedule and any backoff),
            // so only ACME being switched on may kick; other config changes
            // would otherwise hit the CA on every save.
            r.kick();
        }
        Ok(())
    }

    /// Runs one issuance/renewal now (single-flight with the scheduler).
    pub async fn renew_now(&self) -> Result<(), TlsError> {
        self.inner.do_issue().await
    }

    /// Runs one DynDNS pass now (single-flight with the background loop).
    pub async fn dyndns_now(&self) -> Result<DynDnsResult, TlsError> {
        self.inner.do_dyndns().await
    }

    /// Validates and installs an operator-supplied certificate + key + chain.
    ///
    /// The key is written to `key.pem` (0o600) and never returned or logged.
    /// Persisted metadata records [`CertSource::Manual`].
    pub async fn upload_manual_cert(
        &self,
        cert_pem: &str,
        key_pem: &Secret,
        chain_pem: &str,
    ) -> Result<(), TlsError> {
        let fullchain = join_pem(cert_pem, chain_pem);
        let key_bytes = key_pem.expose().as_bytes();
        certified_key_from_pem(fullchain.as_bytes(), key_bytes).map_err(|message| {
            TlsError::CertManualInvalid {
                message: format!("certificate/key mismatch or invalid PEM: {message}"),
            }
        })?;
        let info = parse_leaf_info(fullchain.as_bytes()).map_err(|message| {
            TlsError::CertManualInvalid {
                message: format!("leaf certificate: {message}"),
            }
        })?;
        self.inner.store.save(
            fullchain.as_bytes(),
            key_bytes,
            &CertMeta {
                source: CertSource::Manual,
                ..CertMeta::default()
            },
        )?;
        self.inner
            .resolver
            .install(fullchain.as_bytes(), key_bytes)
            .map_err(|e| TlsError::CertManualInvalid {
                message: format!("install: {e}"),
            })?;

        let now = self.inner.clock.now();
        let mut state = self.inner.store.load_state();
        state.last_error = None;
        state.last_issue_unix = Some(unix_secs(now));
        state.last_renew_attempt_unix = Some(unix_secs(now));
        state.revoked = false;
        state.revoked_reason = None;
        push_history(
            &mut state,
            IssueRecord {
                timestamp: now,
                outcome: IssueOutcome::Issued,
                error: None,
                serial: info.detail.serial,
            },
        );
        self.inner.store.save_state(&state)?;

        self.inner.refresh_ari().await;
        self.inner.refresh_status().await;
        Ok(())
    }

    /// Revokes the stored certificate (ACME CA when applicable) and stops serving it.
    ///
    /// `reason` accepts `key_compromise`, `superseded`, … (see
    /// [`RevocationReason::parse`]); `None` means `unspecified`.
    pub async fn revoke(&self, reason: Option<&str>) -> Result<(), TlsError> {
        let cfg = self.inner.config.read().await.clone();
        let loaded = self.inner.store.load()?.ok_or(TlsError::CertAbsent)?;
        let parsed = RevocationReason::parse(reason.unwrap_or("unspecified"))?;

        if loaded.meta.source == CertSource::Acme {
            self.inner
                .acme
                .revoke_certificate(&self.inner.store, &cfg.acme, &loaded.chain_pem, parsed)
                .await?;
        }

        let mut state = self.inner.store.load_state();
        state.revoked = true;
        state.revoked_reason = Some(reason.unwrap_or("unspecified").to_owned());
        state.last_error = Some(TlsError::CertRevoked.code().to_owned());
        self.inner.store.save_state(&state)?;
        self.inner.resolver.clear();
        self.inner.refresh_status().await;
        Ok(())
    }

    /// Offline dry-run: checks config, store health, trust pin, account and DNS provider.
    ///
    /// Never contacts the CA, Cloudflare, or the echo service.
    pub async fn preflight(&self) -> PreflightReport {
        let cfg = self.inner.config.read().await.clone();
        let mut checks = Vec::new();

        let health = self.inner.store.health();
        checks.push(PreflightCheck {
            name: "store".into(),
            ok: health.writable && !health.corrupt,
            code: (!health.writable || health.corrupt).then(|| {
                TlsError::StoreUnhealthy {
                    message: String::new(),
                }
                .code()
                .to_owned()
            }),
            message: Some(format!(
                "path={} writable={} corrupt={}",
                health.path, health.writable, health.corrupt
            )),
        });

        let loaded = self.inner.store.load().ok().flatten();
        checks.push(PreflightCheck {
            name: "certificate".into(),
            ok: loaded.is_some() || !health.corrupt,
            code: health.corrupt.then(|| {
                TlsError::StoreUnhealthy {
                    message: String::new(),
                }
                .code()
                .to_owned()
            }),
            message: Some(if loaded.is_some() {
                "certificate loaded".into()
            } else {
                "no certificate yet".into()
            }),
        });

        if let Some(pin) = &cfg.trust_pin {
            let actual = loaded.as_ref().and_then(|cert| {
                crate::pem_util::parse_cert_chain(&cert.chain_pem)
                    .ok()
                    .and_then(|certs| certs.first().map(|der| fingerprint_sha256(der.as_ref())))
            });
            let ok = actual
                .as_deref()
                .is_some_and(|fp| fp.eq_ignore_ascii_case(&pin.sha256));
            checks.push(PreflightCheck {
                name: "trust_pin".into(),
                ok,
                code: (!ok).then(|| TlsError::PinMismatch.code().to_owned()),
                message: actual.map(|actual| format!("actual sha256={actual}")),
            });
        }

        let status = account_status(&self.inner.store, &cfg.acme).ok();
        let ok = status.as_ref().is_some_and(|s| s.exists || s.tos_agreed);
        checks.push(PreflightCheck {
            name: "acme_account".into(),
            ok,
            code: (!ok).then(|| {
                TlsError::AcmeAccountTos {
                    message: String::new(),
                }
                .code()
                .to_owned()
            }),
            message: status.map(|s| format!("exists={} directory={}", s.exists, s.directory)),
        });

        let (ok, code) = match cfg.dns_provider.kind {
            DnsProviderKind::Cloudflare => (true, None),
            DnsProviderKind::Manual => (
                false,
                Some(
                    TlsError::DnsManual {
                        message: String::new(),
                    }
                    .code()
                    .to_owned(),
                ),
            ),
            DnsProviderKind::None => (
                false,
                Some(
                    TlsError::DnsProviderAuth {
                        message: String::new(),
                    }
                    .code()
                    .to_owned(),
                ),
            ),
        };
        checks.push(PreflightCheck {
            name: "dns_provider".into(),
            ok,
            code,
            message: Some(format!("kind={:?}", cfg.dns_provider.kind)),
        });

        PreflightReport::from_checks(checks)
    }

    /// Signs a node's CSR for the public names through the master's ACME
    /// account. The node keeps its key; the master's stored certificate is
    /// untouched. See [`crate::sign_csr`].
    pub async fn sign_csr(&self, csr_pem: &str) -> Result<String, TlsError> {
        self.inner.sign_csr(csr_pem).await
    }

    /// The stored certificate chain and private key, for the cluster master to
    /// push to its sub-nodes over the mTLS channel.
    ///
    /// Internal: not reachable through any API, status or export route (see
    /// [`Self::export_cert`], which never returns the key). `None` when no
    /// certificate is stored or it is revoked. The caller must not log it.
    pub fn cluster_certificate(&self) -> Result<Option<(String, Secret)>, TlsError> {
        if state_revoked(&self.inner.store) {
            return Ok(None);
        }
        let Some(loaded) = self.inner.store.load()? else {
            return Ok(None);
        };
        let utf8 = |bytes: &[u8]| {
            String::from_utf8(bytes.to_vec()).map_err(|_| TlsError::StoreCorrupt {
                message: "certificate store is not UTF-8".into(),
            })
        };
        Ok(Some((
            utf8(&loaded.chain_pem)?,
            Secret::new(utf8(loaded.key.as_bytes())?),
        )))
    }

    /// Sub-node: installs the certificate pushed by the cluster master.
    ///
    /// Validated first: the chain parses, the key matches the leaf, the leaf
    /// covers `dns.<public_domain>` and `*.dns.<public_domain>`. A certificate
    /// that is not newer than the installed one is ignored (`Ok(false)`).
    /// Otherwise it is persisted (`tls/`, 0600) and hot-installed (`Ok(true)`).
    /// Errors never contain key material.
    pub async fn install_cluster_certificate(
        &self,
        chain_pem: &str,
        key_pem: &Secret,
    ) -> Result<bool, TlsError> {
        let invalid = |message: String| TlsError::CertManualInvalid { message };
        let key_bytes = key_pem.expose().as_bytes();
        certified_key_from_pem(chain_pem.as_bytes(), key_bytes).map_err(|m| {
            invalid(format!(
                "pushed certificate/key mismatch or invalid PEM: {m}"
            ))
        })?;
        let info = parse_leaf_info(chain_pem.as_bytes())
            .map_err(|m| invalid(format!("pushed leaf certificate: {m}")))?;
        let domain = self.inner.config.read().await.public_domain.clone();
        for name in crate::default_identifiers(&domain) {
            if !info.identifiers.iter().any(|san| san_covers(san, &name)) {
                return Err(invalid(format!("pushed certificate does not cover {name}")));
            }
        }
        if let Ok(Some(current)) = self.inner.store.load()
            && current.not_after >= info.not_after
            && !state_revoked(&self.inner.store)
        {
            return Ok(false);
        }
        self.inner.store.save(
            chain_pem.as_bytes(),
            key_bytes,
            &CertMeta {
                source: CertSource::Acme,
                ..CertMeta::default()
            },
        )?;
        self.inner
            .resolver
            .install(chain_pem.as_bytes(), key_bytes)
            .map_err(|e| invalid(format!("install: {e}")))?;
        let mut state = self.inner.store.load_state();
        state.last_error = None;
        state.last_issue_unix = Some(unix_secs(self.inner.clock.now()));
        state.revoked = false;
        state.revoked_reason = None;
        self.inner.store.save_state(&state)?;
        self.inner.refresh_status().await;
        Ok(true)
    }

    /// Forces a new certificate with a fresh private key.
    pub async fn rotate_key(&self) -> Result<(), TlsError> {
        let acme_enabled = self.inner.config.read().await.acme.enabled
            && self.inner.acme_allowed.load(Ordering::SeqCst);
        if !acme_enabled {
            return Err(TlsError::CertRotateFailed {
                message: "ACME is disabled".into(),
            });
        }
        self.inner
            .do_issue()
            .await
            .map_err(|e| TlsError::CertRotateFailed {
                message: format!("{}: {e}", e.code()),
            })
    }

    /// Fullchain PEM export (certificates only; never the private key).
    pub fn export_cert(&self) -> Result<String, TlsError> {
        let loaded = self.inner.store.load()?.ok_or(TlsError::CertAbsent)?;
        let text = String::from_utf8(loaded.chain_pem).map_err(|_| TlsError::StoreCorrupt {
            message: "cert.pem is not UTF-8".into(),
        })?;
        if text.contains("PRIVATE KEY") {
            return Err(TlsError::StoreCorrupt {
                message: "refusing to export a bundle containing a private key".into(),
            });
        }
        Ok(text)
    }

    /// ACME account state (never includes the account key).
    pub async fn acme_account_status(&self) -> Result<AcmeAccountStatus, TlsError> {
        let cfg = self.inner.config.read().await.clone();
        account_status(&self.inner.store, &cfg.acme)
    }

    /// Rolls the ACME account key and rewrites `account.json`.
    ///
    /// Works whether or not ACME issuance is currently enabled, as long as the
    /// configured directory has (or can create) an account. A CA that does not
    /// support rollover surfaces `tls.acme.account.rollover`.
    pub async fn rollover_account_key(&self) -> Result<(), TlsError> {
        let cfg = self.inner.config.read().await.clone();
        self.inner
            .acme
            .rollover_key(&self.inner.store, &cfg.acme)
            .await
    }

    /// Most recent ACME order progress snapshot.
    pub fn order_status(&self) -> AcmeOrderStatus {
        self.inner.acme.order_status()
    }

    /// Rate-limit state of the most recent ACME attempt.
    pub async fn rate_limit_status(&self) -> RateLimitStatus {
        self.inner.rate_limit.read().await.clone()
    }

    /// Lists the A/AAAA records this node manages.
    pub async fn record_inventory(&self) -> Result<Vec<InventoryRecord>, TlsError> {
        let cfg = self.inner.config.read().await.clone();
        if !cfg.dns_provider.uses_cloudflare() {
            return Err(TlsError::DnsProviderAuth {
                message: "record inventory requires dns_provider.kind = cloudflare".into(),
            });
        }
        let cloudflare = self.inner.cloudflare.read().await.clone();
        crate::dyndns::record_inventory(&cfg.dyndns, &cfg.public_domain, &cloudflare).await
    }

    /// Whether a non-empty Cloudflare API token is loaded in the engine.
    pub async fn has_cloudflare_token(&self) -> bool {
        !self.inner.token.read().await.expose().is_empty()
    }

    /// Attached Domain-Zonen: `public_domain` plus `dns_provider.zones`.
    ///
    /// When a token is present, each entry is enriched from Cloudflare (id,
    /// status, nameservers). Without a token the response is config-only.
    pub async fn attached_domain_zones(&self) -> Result<Vec<AttachedDomainZone>, TlsError> {
        let cfg = self.inner.config.read().await.clone();
        let has_token = self.has_cloudflare_token().await;
        let cloudflare = if has_token {
            Some(self.inner.cloudflare.read().await.clone())
        } else {
            None
        };

        let mut out = Vec::new();
        if !cfg.public_domain.is_empty() {
            let mut zone = AttachedDomainZone {
                id: cfg.dns_provider.cloudflare.zone_id.clone(),
                name: cfg.public_domain.clone(),
                status: None,
                name_servers: Vec::new(),
                source: "public_domain".into(),
            };
            if let Some(cf) = cloudflare.as_ref() {
                match cf.zone().await {
                    Ok(info) => apply_zone_info(&mut zone, info),
                    Err(TlsError::SecretMissing { .. } | TlsError::DnsProviderAuth { .. }) => {
                        return Err(TlsError::SecretMissing {
                            name: CLOUDFLARE_API_TOKEN_ENV.to_owned(),
                        });
                    }
                    Err(TlsError::CloudflareHttp {
                        status: Some(401 | 403),
                        ..
                    }) => {
                        return Err(TlsError::DnsProviderAuth {
                            message: "Cloudflare rejected the API token".into(),
                        });
                    }
                    Err(_) => {}
                }
            }
            out.push(zone);
        }

        for configured in &cfg.dns_provider.zones {
            if configured.name.is_empty()
                || configured.name.eq_ignore_ascii_case(&cfg.public_domain)
            {
                continue;
            }
            let mut zone = AttachedDomainZone {
                id: configured.zone_id.clone(),
                name: configured.name.clone(),
                status: None,
                name_servers: Vec::new(),
                source: "dns_provider".into(),
            };
            if let Some(cf) = cloudflare.as_ref() {
                match cf.zone_for_name(&configured.name).await {
                    Ok(info) => apply_zone_info(&mut zone, info),
                    Err(TlsError::SecretMissing { .. } | TlsError::DnsProviderAuth { .. }) => {
                        return Err(TlsError::SecretMissing {
                            name: CLOUDFLARE_API_TOKEN_ENV.to_owned(),
                        });
                    }
                    Err(TlsError::CloudflareHttp {
                        status: Some(401 | 403),
                        ..
                    }) => {
                        return Err(TlsError::DnsProviderAuth {
                            message: "Cloudflare rejected the API token".into(),
                        });
                    }
                    Err(_) => {}
                }
            }
            out.push(zone);
        }
        Ok(out)
    }

    /// Zones visible to the Cloudflare token (discover / attach inventory).
    pub async fn discover_domain_zones(&self) -> Result<Vec<ZoneInfo>, TlsError> {
        let cloudflare = self.require_cloudflare_client().await?;
        cloudflare.list_zones().await
    }

    /// Paginated DNS records for an attached Cloudflare zone id.
    ///
    /// Returns [`TlsError::CloudflareZone`] when `zone_id` is not among the
    /// attached Domain-Zonen (control-api maps that to `control_api.not_found`).
    pub async fn list_domain_zone_records(
        &self,
        zone_id: &str,
        query: &ListZoneRecordsQuery,
    ) -> Result<ZoneRecordsPage, TlsError> {
        let cloudflare = self.require_cloudflare_client().await?;
        self.ensure_zone_attached(zone_id).await?;
        cloudflare.list_zone_records(zone_id, query).await
    }

    /// Creates a DNS record on an attached zone. Holds the Cloudflare write guard.
    pub async fn create_domain_zone_record(
        &self,
        zone_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, TlsError> {
        let cloudflare = self.require_cloudflare_client().await?;
        self.ensure_zone_attached(zone_id).await?;
        let _guard = cloudflare.write_guard().await;
        cloudflare.create_record_in(zone_id, spec).await
    }

    /// Updates a DNS record on an attached zone. Holds the Cloudflare write guard.
    pub async fn update_domain_zone_record(
        &self,
        zone_id: &str,
        record_id: &str,
        spec: &DnsRecordSpec,
    ) -> Result<DnsRecord, TlsError> {
        let cloudflare = self.require_cloudflare_client().await?;
        self.ensure_zone_attached(zone_id).await?;
        let _guard = cloudflare.write_guard().await;
        cloudflare.update_record_in(zone_id, record_id, spec).await
    }

    /// Deletes a DNS record on an attached zone. Holds the Cloudflare write guard.
    ///
    /// Does not delete the Cloudflare zone itself.
    pub async fn delete_domain_zone_record(
        &self,
        zone_id: &str,
        record_id: &str,
    ) -> Result<(), TlsError> {
        let cloudflare = self.require_cloudflare_client().await?;
        self.ensure_zone_attached(zone_id).await?;
        let _guard = cloudflare.write_guard().await;
        cloudflare.delete_record_in(zone_id, record_id).await
    }

    /// Attaches an apex to `dns_provider.zones` (config + live Cloudflare client).
    ///
    /// When `zone_id` is omitted, resolves it via Cloudflare `list_zones` by name.
    /// Attaching `public_domain` is a no-op (already attached). Does not create a
    /// Cloudflare zone.
    pub async fn attach_domain_zone(
        &self,
        name: &str,
        zone_id: Option<String>,
    ) -> Result<AttachedDomainZone, TlsError> {
        let name = normalise_apex(name)?;
        let mut cfg = self.inner.config.read().await.clone();
        if name.eq_ignore_ascii_case(&cfg.public_domain) {
            let zones = self.attached_domain_zones().await?;
            return zones
                .into_iter()
                .find(|z| z.source == "public_domain")
                .ok_or_else(|| TlsError::ConfigInvalid {
                    reason: "public_domain is not configured".into(),
                });
        }

        let resolved_id = match zone_id {
            Some(id) if !id.trim().is_empty() => Some(id.trim().to_owned()),
            _ => {
                let cloudflare = self.require_cloudflare_client().await?;
                let found = cloudflare
                    .list_zones()
                    .await?
                    .into_iter()
                    .find(|z| z.name.eq_ignore_ascii_case(&name));
                match found {
                    Some(z) => Some(z.id),
                    None => {
                        return Err(TlsError::CloudflareZone {
                            message: format!("no Cloudflare zone named {name}"),
                        });
                    }
                }
            }
        };

        if let Some(existing) = cfg
            .dns_provider
            .zones
            .iter_mut()
            .find(|z| z.name.eq_ignore_ascii_case(&name))
        {
            existing.zone_id = resolved_id.clone();
            existing.name = name.clone();
        } else {
            cfg.dns_provider.zones.push(ZoneConfig {
                name: name.clone(),
                zone_id: resolved_id.clone(),
            });
        }

        self.install_zones(cfg.dns_provider.zones.clone()).await;
        *self.inner.config.write().await = cfg;

        let zones = self.attached_domain_zones().await?;
        zones
            .into_iter()
            .find(|z| z.name.eq_ignore_ascii_case(&name))
            .ok_or_else(|| TlsError::ConfigInvalid {
                reason: format!("attached zone {name} missing after attach"),
            })
    }

    /// Detaches an apex from `dns_provider.zones`. Does **not** delete the
    /// Cloudflare zone. Refuses to detach `public_domain`.
    pub async fn detach_domain_zone(&self, apex: &str) -> Result<(), TlsError> {
        let apex = normalise_apex(apex)?;
        let mut cfg = self.inner.config.read().await.clone();
        if apex.eq_ignore_ascii_case(&cfg.public_domain) {
            return Err(TlsError::ConfigInvalid {
                reason: "cannot detach public_domain; change tls.public_domain instead".into(),
            });
        }
        let before = cfg.dns_provider.zones.len();
        cfg.dns_provider
            .zones
            .retain(|z| !z.name.eq_ignore_ascii_case(&apex));
        if cfg.dns_provider.zones.len() == before {
            return Err(TlsError::CloudflareZone {
                message: format!("zone {apex} is not attached"),
            });
        }
        self.install_zones(cfg.dns_provider.zones.clone()).await;
        *self.inner.config.write().await = cfg;
        Ok(())
    }

    /// Current `dns_provider.zones` (for persisting attach/detach into config).
    pub async fn domain_zone_configs(&self) -> Vec<ZoneConfig> {
        self.inner.config.read().await.dns_provider.zones.clone()
    }

    /// Current `public_domain` (for seeding an empty stored tls section).
    pub async fn public_domain(&self) -> String {
        self.inner.config.read().await.public_domain.clone()
    }

    async fn install_zones(&self, zones: Vec<ZoneConfig>) {
        let mut guard = self.inner.cloudflare.write().await;
        let mut client = guard.clone();
        client.set_zones(zones);
        client.clear_zone_caches().await;
        *guard = client;
    }

    async fn ensure_zone_attached(&self, zone_id: &str) -> Result<(), TlsError> {
        let attached = self.attached_domain_zones().await?;
        let attached = attached
            .iter()
            .any(|zone| zone.id.as_deref() == Some(zone_id));
        if !attached {
            return Err(TlsError::CloudflareZone {
                message: format!("zone {zone_id} is not attached"),
            });
        }
        Ok(())
    }

    async fn require_cloudflare_client(&self) -> Result<CloudflareClient, TlsError> {
        if !self.has_cloudflare_token().await {
            return Err(TlsError::SecretMissing {
                name: CLOUDFLARE_API_TOKEN_ENV.to_owned(),
            });
        }
        Ok(self.inner.cloudflare.read().await.clone())
    }

    /// DynDNS audit trail (bounded, oldest first).
    pub async fn dyndns_audit(&self) -> Vec<DynDnsAuditEntry> {
        self.inner.store.load_state().dyndns_audit
    }

    /// Weak reference to the shared state (drop / lifecycle tests).
    pub fn downgrade(&self) -> Weak<EngineInner> {
        Arc::downgrade(&self.inner)
    }
}

impl EngineInner {
    /// Runs one issuance/renewal now (single-flight with the scheduler).
    ///
    /// The attempt runs on its own task and every caller — including the
    /// leader — waits on the broadcast: a dropped caller (a browser aborting
    /// the HTTP request mid-renewal) must not strand the in-flight slot,
    /// which would wedge every later renewal on a channel nobody sends to.
    /// The spawned attempt always runs to its cleanup.
    async fn do_issue(self: &Arc<Self>) -> Result<(), TlsError> {
        let tx = {
            let mut slot = self.issue_flight.lock().await;
            if let Some(tx) = slot.as_ref() {
                let mut rx = tx.subscribe();
                drop(slot);
                return match rx.recv().await {
                    Ok(r) => r,
                    Err(_) => Err(TlsError::AcmeOrder {
                        message: "in-flight issuance dropped".into(),
                    }),
                };
            }
            let (tx, _rx) = broadcast::channel(16);
            *slot = Some(tx.clone());
            tx
        };

        let runner = Arc::downgrade(self);
        let result_tx = tx.clone();
        tokio::spawn(async move {
            let Some(inner) = runner.upgrade() else {
                // Engine already gone: still answer the waiters.
                let _ = result_tx.send(Err(TlsError::AcmeOrder {
                    message: "engine dropped before the renewal ran".into(),
                }));
                return;
            };
            let result = inner.issue_once().await;
            let _ = result_tx.send(result);
            *inner.issue_flight.lock().await = None;
        });

        let mut rx = tx.subscribe();
        match rx.recv().await {
            Ok(r) => r,
            Err(_) => Err(TlsError::AcmeOrder {
                message: "in-flight issuance dropped".into(),
            }),
        }
    }

    /// One issuance attempt plus its bookkeeping (rate limit, counters, ARI).
    async fn issue_once(&self) -> Result<(), TlsError> {
        let cfg = self.config.read().await.clone();
        let result = if !self.acme_allowed.load(Ordering::SeqCst) {
            info!(code = "tls.acme.disabled_on_sub_node", "ACME order skipped");
            Err(TlsError::config("ACME is disabled on a sub-node"))
        } else if !cfg.acme.enabled {
            Err(TlsError::config("ACME is disabled"))
        } else {
            let _order = self.order_lock.lock().await;
            let now = self.clock.now();
            let blocked = self.rate_limit.read().await.retry_at.filter(|at| *at > now);
            if let Some(at) = blocked {
                // Do not ask the CA again while its rate limit is known to be active.
                Err(TlsError::AcmeRateLimited {
                    message: "CA rate limit still active; not retrying yet".into(),
                    retry_after: at.duration_since(now).ok(),
                })
            } else {
                let cf = self.cloudflare.read().await.clone();
                issue(
                    self.acme.as_ref(),
                    &cf,
                    &self.store,
                    self.resolver.as_ref(),
                    &cfg,
                    self.clock.as_ref(),
                )
                .await
            }
        };

        if result.is_ok() {
            let hook = self
                .on_issued
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(&crate::default_identifiers(&cfg.public_domain));
            }
        }

        if cfg.acme.enabled && self.acme_allowed.load(Ordering::SeqCst) {
            let counter = if result.is_ok() {
                &self.renew_success
            } else {
                &self.renew_failure
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }

        let limit = rate_limit_after(&result, self.clock.now());
        persist_rate_limit(&self.store, &limit);
        *self.rate_limit.write().await = limit;

        // Refresh ARI so ScheduleFn does not immediately re-fire after a kick
        // that arrived during this renew.
        self.refresh_ari().await;
        self.refresh_status().await;
        result
    }

    async fn sign_csr(&self, csr_pem: &str) -> Result<String, TlsError> {
        if !self.acme_allowed.load(Ordering::SeqCst) {
            return Err(TlsError::config("ACME is disabled on a sub-node"));
        }
        let _order = self.order_lock.lock().await;
        let cfg = self.config.read().await.clone();
        let cf = self.cloudflare.read().await.clone();
        let result = sign_csr(
            self.acme.as_ref(),
            &cf,
            &self.store,
            &cfg,
            csr_pem,
            self.clock.as_ref(),
        )
        .await;
        let outcome = result.as_ref().map(|_| ()).map_err(TlsError::clone);
        *self.rate_limit.write().await = rate_limit_after(&outcome, self.clock.now());
        result
    }

    async fn do_dyndns(&self) -> Result<DynDnsResult, TlsError> {
        let _guard = self.dyndns_lock.lock().await;
        let cfg = self.config.read().await.clone();
        if !cfg.dyndns.enabled {
            return Ok(DynDnsResult::default());
        }
        let cf = self.cloudflare.read().await.clone();
        // Cluster: pick this node's hostname / public_entry from dyndns.nodes.
        let node_id = self
            .node_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .or_else(|| std::env::var("DNSCRAFT_NODE_ID").ok());
        let dyndns = cfg.dyndns.resolve_for_node(node_id.as_deref());
        let (result, outcome) = dyndns_pass(&dyndns, &cfg.public_domain, &self.echo, &cf).await;
        let now = self.clock.now();
        let next = now + dyndns_interval(cfg.dyndns.interval);

        // Persist audit for every write that succeeded, even when a later write
        // in this pass failed.
        if !result.audit.is_empty() {
            let mut state = self.store.load_state();
            push_dyndns_audit(&mut state, result.audit.iter().cloned());
            if let Err(e) = self.store.save_state(&state) {
                warn!(code = e.code(), "could not persist DynDNS audit: {e}");
            }
        }

        match &outcome {
            Ok(()) => {
                let mut st = self.status.write().await;
                if let Some(v4) = result.ipv4 {
                    st.dyndns_ipv4 = Some(v4.to_string());
                }
                if let Some(v6) = result.ipv6 {
                    st.dyndns_ipv6 = Some(v6.to_string());
                }
                if let Some(t) = result.last_change {
                    st.dyndns_last_change = Some(t);
                }
                st.dyndns_stale = false;
                st.last_dyndns_success = Some(now);
                st.next_dyndns_at = Some(next);
                // Drops an earlier DynDNS error but keeps a certificate error:
                // only the latter is persisted.
                st.last_error = self.store.load_state().last_error;
            }
            Err(e) => {
                let mut st = self.status.write().await;
                st.last_error = Some(e.code().to_owned());
                st.dyndns_stale = true;
                st.next_dyndns_at = Some(next);
            }
        }
        outcome.map(|()| result)
    }

    async fn refresh_ari(&self) {
        let cfg = self.config.read().await.clone();
        let window = current_ari_window(self.acme.as_ref(), &self.store, &cfg.acme).await;
        *self.ari_window.write().await = window;
    }

    async fn refresh_status(&self) {
        let cfg = self.config.read().await.clone();
        let window = *self.ari_window.read().await;
        let mut next = build_status(&cfg, &self.store, self.clock.as_ref(), window);
        {
            let prev = self.status.read().await;
            next.dyndns_ipv4 = prev.dyndns_ipv4.clone();
            next.dyndns_ipv6 = prev.dyndns_ipv6.clone();
            next.dyndns_last_change = prev.dyndns_last_change;
            next.dyndns_stale = prev.dyndns_stale;
            next.last_dyndns_success = prev.last_dyndns_success;
            next.next_dyndns_at = prev.next_dyndns_at.or(next.next_dyndns_at);
        }
        *self.status.write().await = next;
    }
}

/// Whether certificate SAN `san` covers `name` (exact, or a one-label wildcard).
fn san_covers(san: &str, name: &str) -> bool {
    let (san, name) = (san.to_ascii_lowercase(), name.to_ascii_lowercase());
    if san == name {
        return true;
    }
    match (san.strip_prefix("*."), name.split_once('.')) {
        (Some(rest), Some((label, tail))) => label != "*" && tail == rest,
        _ => false,
    }
}

fn state_revoked(store: &CertStore) -> bool {
    store.load_state().revoked
}

/// Rate-limit status for the most recent ACME attempt.
///
/// A non-rate-limit failure (or success) clears a previous rate-limit state:
/// the status always describes the latest attempt, never an older one.
fn rate_limit_after(result: &Result<(), TlsError>, now: SystemTime) -> RateLimitStatus {
    match result {
        Err(e) if e.code() == "tls.acme.rate_limited" => RateLimitStatus {
            limited: true,
            retry_after: e.retry_after(),
            retry_at: e.retry_after().map(|delay| now + delay),
        },
        _ => RateLimitStatus::default(),
    }
}

/// Rate-limit state saved by a previous run, if it is still in force.
fn persisted_rate_limit(store: &CertStore, now: SystemTime) -> RateLimitStatus {
    let until = store
        .load_state()
        .rate_limited_until_unix
        .and_then(|s| u64::try_from(s).ok())
        .map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s))
        .filter(|at| *at > now);
    RateLimitStatus {
        limited: until.is_some(),
        retry_after: until.and_then(|at| at.duration_since(now).ok()),
        retry_at: until,
    }
}

/// Saves (or clears) the rate-limit deadline in `state.json`; best effort.
fn persist_rate_limit(store: &CertStore, limit: &RateLimitStatus) {
    let until = limit.retry_at.and_then(|at| {
        let secs = at.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
        i64::try_from(secs).ok()
    });
    let mut state = store.load_state();
    if state.rate_limited_until_unix != until {
        state.rate_limited_until_unix = until;
        if let Err(e) = store.save_state(&state) {
            warn!(code = e.code(), "could not persist rate-limit state: {e}");
        }
    }
}

/// Leaf PEM followed by an optional intermediate chain PEM.
fn join_pem(cert_pem: &str, chain_pem: &str) -> String {
    let mut out = cert_pem.trim().to_owned();
    let chain = chain_pem.trim();
    if !chain.is_empty() {
        out.push('\n');
        out.push_str(chain);
    }
    out.push('\n');
    out
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn build_status(
    cfg: &TlsConfig,
    store: &CertStore,
    clock: &dyn Clock,
    window: Option<AriWindow>,
) -> TlsStatus {
    let loaded = store.load().ok().flatten();
    let state = store.load_state();
    let now = clock.now();
    let mut status = TlsStatus::from_cert(
        loaded.as_ref(),
        &state,
        now,
        cfg.expiry_warn,
        &cfg.acme.directory,
        cfg.acme.enabled,
    );
    status.ari = loaded.as_ref().map(|cert| {
        AriStatus::new(
            window.map(|w| w.start),
            window.map(|w| w.end),
            cert.meta.ari_cert_id.clone(),
        )
    });
    status.next_renew_at = cfg.acme.enabled.then(|| {
        next_renewal(
            loaded.as_ref().map(|c| c.not_after),
            cfg.renew_before,
            window,
            now,
        )
    });
    status.store = Some(store.health());
    if cfg.dyndns.enabled {
        status.next_dyndns_at = Some(now + dyndns_interval(cfg.dyndns.interval));
    }
    status
}

fn start_renew_scheduler(inner: Arc<EngineInner>, acme_enabled: Arc<AtomicBool>) -> RenewScheduler {
    let weak_sched: Weak<EngineInner> = Arc::downgrade(&inner);
    let weak_renew = Arc::downgrade(&inner);
    let weak_status = Arc::downgrade(&inner);

    let schedule: ScheduleFn = Arc::new(move |now| {
        let Some(inner) = weak_sched.upgrade() else {
            return now;
        };
        // Called from the Tokio renew task — never `blocking_read` (panics in runtime).
        let Ok(cfg) = inner.config.try_read() else {
            return now;
        };
        let Ok(ari) = inner.ari_window.try_read() else {
            return now;
        };
        let ari = *ari;
        let not_after = inner.store.load().ok().flatten().map(|c| c.not_after);
        next_renewal(not_after, cfg.renew_before, ari, now)
    });

    // The first scheduled run after a process start must not open an ACME
    // order for a certificate that is still valid and outside `renew_before`
    // (the schedule can say "now" while the ARI window is not fetched yet).
    let first_run = Arc::new(AtomicBool::new(true));
    let renew: RenewFn = Arc::new(move || {
        let weak = weak_renew.clone();
        let first_run = Arc::clone(&first_run);
        Box::pin(async move {
            let Some(inner) = weak.upgrade() else {
                return Ok(());
            };
            if first_run.swap(false, Ordering::SeqCst) {
                let renew_before = inner.config.read().await.renew_before;
                let not_after = inner.store.load().ok().flatten().map(|c| c.not_after);
                if renewal_not_needed(not_after, renew_before, inner.clock.now()) {
                    tracing::info!(
                        "certificate valid and outside renew window; skipping startup renewal"
                    );
                    return Ok(());
                }
            }
            inner.do_issue().await
        })
    });

    let on_status: StatusFn = Arc::new(move || {
        let Some(inner) = weak_status.upgrade() else {
            return TlsStatus::default();
        };
        // Called from the Tokio renew task — never `blocking_read` (panics in runtime).
        match inner.status.try_read() {
            Ok(guard) => guard.clone(),
            Err(_) => TlsStatus::default(),
        }
    });

    RenewScheduler::start(
        Arc::clone(&inner.clock),
        acme_enabled,
        schedule,
        renew,
        on_status,
    )
}

fn start_dyndns_loop(inner: Arc<EngineInner>, stop: Arc<Notify>) -> JoinHandle<()> {
    let weak = Arc::downgrade(&inner);
    tokio::spawn(async move {
        loop {
            let Some(inner) = weak.upgrade() else {
                return;
            };
            if inner.dyndns_enabled.load(Ordering::SeqCst) {
                match inner.do_dyndns().await {
                    Ok(r) => {
                        if r.changed {
                            debug!("DynDNS updated records");
                        }
                    }
                    Err(e) => warn!(code = e.code(), "DynDNS failed: {e}"),
                }
            }
            let interval = {
                let cfg = inner.config.read().await;
                if cfg.dyndns.enabled {
                    dyndns_interval(cfg.dyndns.interval)
                } else {
                    Duration::from_secs(60)
                }
            };
            drop(inner);

            tokio::select! {
                () = stop.notified() => return,
                () = tokio::time::sleep(interval) => {}
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod unit {
    use super::*;

    #[test]
    fn rate_limit_status_reflects_most_recent_attempt() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let limited = Err(TlsError::AcmeRateLimited {
            message: "slow down".into(),
            retry_after: Some(Duration::from_secs(120)),
        });
        let status = rate_limit_after(&limited, now);
        assert!(status.limited);
        assert_eq!(status.retry_after, Some(Duration::from_secs(120)));
        assert_eq!(status.retry_at, Some(now + Duration::from_secs(120)));

        // A later attempt failing for another reason clears the stale state.
        let other = Err(TlsError::AcmeOrder {
            message: "boom".into(),
        });
        let status = rate_limit_after(&other, now);
        assert!(!status.limited);
        assert_eq!(status.retry_after, None);
        assert_eq!(status.retry_at, None);
    }
}
