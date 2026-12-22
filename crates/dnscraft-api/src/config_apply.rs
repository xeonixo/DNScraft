//! Atomic config replace and rollback.
//!
//! Every write validates the whole snapshot first, applies the module sections
//! in the fixed order `filtering → resolver → clients → policy → listeners → tls`, and
//! only stores a new `config_versions` row after every apply succeeded. A
//! failure re-applies the previously active snapshot for the modules that were
//! already touched, then returns the failing module's stable code unchanged. A
//! list refresh or store that fails after the apply does the same for all of it.
//!
//! Persisting after apply (rather than persisting first and marking the row
//! failed) means a version that failed to apply can never become the current
//! version: the schema has no failed-status column, and `MAX(version)` is the
//! current pointer. The previous version simply remains current.
//!
//! [`mcp_rules`](merge_mcp_rules) are the one merge exception: omitting the
//! field carries the stored rules of the same filter set over; an explicit
//! empty array deletes them; any unknown field is rejected instead of being
//! silently dropped.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value, json};

use crate::audit::{Audit, ConfigChangeRecord, redact};
use crate::config::IpTruncate;
use crate::config_validate::{
    check_if_match, diff_snapshots, empty_snapshot, merge_mcp_rules, validate_cross_module,
};
pub(crate) use crate::config_validate::{list_source_path_is_safe, list_source_url_is_safe};
use crate::error::ControlApiError;
use crate::filter_apply::{LIST_TOO_LARGE, refresh_filter_lists_after_config};
use crate::modules::ModuleAppliers;
use crate::storage::ConfigStore;

/// The fixed leaf-first apply order.
const APPLY_ORDER: [&str; 6] = [
    "filtering",
    "resolver",
    "clients",
    "policy",
    "listeners",
    "tls",
];

/// Sub-blocks of the `tls` section reported separately by the field diff
/// (control-api Q6). Top-level TLS fields (`public_domain`, `key_type`, …) are
/// reported as `tls`.
const TLS_SUB_BLOCKS: [&str; 5] = ["acme", "dyndns", "dns_provider", "notifications", "manual"];

/// The actor performing a config change (from the authenticated principal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigActor {
    /// User or token identifier.
    pub actor_id: String,
    /// `user` or `token`.
    pub actor_type: String,
    /// Originating cluster node, when the write was relayed by a sub-node.
    ///
    /// `None` means the local node performed the action.
    node_id: Option<String>,
}

impl ConfigActor {
    /// Builds an actor from raw fields.
    pub fn new(actor_id: impl Into<String>, actor_type: impl Into<String>) -> Self {
        Self {
            actor_id: actor_id.into(),
            actor_type: actor_type.into(),
            node_id: None,
        }
    }

    /// Attributes the change to the cluster node that originated it.
    pub fn on_node(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = Some(node_id.into());
        self
    }

    /// The originating node override, if any.
    fn audit_node_id<'a>(&'a self, local: &'a str) -> &'a str {
        self.node_id.as_deref().unwrap_or(local)
    }

    /// The actor used when the API is embedded without authentication.
    pub fn local() -> Self {
        Self::new("local", "user")
    }
}

/// Audit content captured by an audited config mutation.
///
/// The service fills `config_version` and commits the record with the config
/// version; the closure supplies the redaction-ready `before`/`after` shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MutationAudit {
    /// Pre-change state.
    pub before: Option<Value>,
    /// Post-change state; `config_version` is filled by the service.
    pub after: Value,
}

/// Result of a rollback: the newly created version and the restored source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackOutcome {
    /// Newly stored version (rollback always creates a new row).
    pub version: i64,
    /// Version whose snapshot was restored.
    pub restored_from: i64,
}

/// Result of a dry run ([`ConfigService::validate`]).
pub(crate) struct Validation {
    /// The stored version the check ran against.
    pub(crate) config_version: Option<i64>,
    /// Every rejection the real write would hit; empty when it would pass.
    pub(crate) errors: Vec<ControlApiError>,
    /// Section and sub-key diff of the merged snapshot against the stored one.
    pub(crate) diff: Value,
}

/// How a committed snapshot is versioned and whether GF2 list refresh runs first.
enum ApplyStoreMode {
    /// Auto-increment; optionally refresh remote lists before store.
    Bump { refresh_lists: bool },
    /// Auto-increment and commit this audit row in the same transaction.
    Audited(MutationAudit),
    /// Adopt the master's version; refresh is deferred to the filtering scheduler.
    Adopt(i64),
}

/// The stored version and snapshot, read under the apply lock this holds.
pub(crate) struct Locked {
    guard: tokio::sync::OwnedMutexGuard<()>,
    pub(crate) version: Option<i64>,
    snapshot: Option<Value>,
}

/// The atomic config service shared by every config route.
///
/// Clones share the store, the engines and the apply lock.
#[derive(Clone)]
pub struct ConfigService {
    store: ConfigStore,
    audit: Audit,
    modules: ModuleAppliers,
    node_id: String,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
    changes: tokio::sync::watch::Sender<Option<i64>>,
    /// Set on a cluster sub-node: only the master's snapshots may be stored.
    sub_node: Arc<AtomicBool>,
}

impl ConfigService {
    /// Builds the service around a store, audit log and module appliers.
    pub fn new(
        store: ConfigStore,
        audit: Audit,
        modules: ModuleAppliers,
        node_id: impl Into<String>,
    ) -> Self {
        Self {
            store,
            audit,
            modules,
            node_id: node_id.into(),
            apply_lock: Arc::default(),
            changes: tokio::sync::watch::channel(None).0,
            sub_node: Arc::default(),
        }
    }

    /// Rejects every local write from now on when this process is a sub-node.
    pub(crate) fn set_sub_node(&self, sub_node: bool) {
        self.sub_node.store(sub_node, Ordering::Relaxed);
    }

    /// Takes the apply lock and reads the stored version it protects.
    pub(crate) async fn lock(&self) -> Result<Locked, ControlApiError> {
        let guard = Arc::clone(&self.apply_lock).lock_owned().await;
        let (version, snapshot) = self.current().await?;
        Ok(Locked {
            guard,
            version,
            snapshot,
        })
    }

    /// Subscribes to successful config-version changes.
    ///
    /// The cluster master runtime uses this to publish the new snapshot to
    /// [`dnscraft_cluster::ConfigSync`] after every apply or rollback. Every
    /// successful [`Self::replace`], [`Self::mutate`],
    /// [`Self::mutate_audited`], [`Self::apply_synced_config`] and
    /// [`Self::rollback`] sends the new version.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<i64>> {
        self.changes.subscribe()
    }

    fn notify_change(&self, version: i64) {
        let _ = self.changes.send(Some(version));
    }

    /// The current version and its stored (already redacted) snapshot.
    /// The node this service runs on (audit node id of local actions).
    pub(crate) fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Current `(version, snapshot)`.
    pub async fn current(&self) -> Result<(Option<i64>, Option<Value>), ControlApiError> {
        let version = self.store.current().await?;
        let snapshot = match version {
            Some(version) => self.store.load(version).await?,
            None => None,
        };
        Ok((version, snapshot))
    }

    /// Holds the config apply lock across a volatile mutation that reads the
    /// current snapshot and then mutates engine state (protected-domain check +
    /// temporary allow), so a concurrent config replace cannot interleave.
    pub(crate) async fn apply_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.apply_lock.lock().await
    }

    /// Records a runtime action (temporary allow, pause, resume) in the audit
    /// log without creating a config version.
    ///
    /// The current version is recorded for context. An audit failure is logged
    /// and never masks the outcome of the action itself.
    pub(crate) async fn record_action(
        &self,
        actor: &ConfigActor,
        action: &str,
        before: Option<&Value>,
        after: Option<&Value>,
        error_code: Option<&str>,
    ) {
        let version = self.store.current().await.ok().flatten();
        let result = if error_code.is_some() { "error" } else { "ok" };
        self.record(actor, action, version, before, after, result, error_code)
            .await;
    }

    /// Lists stored versions newest first.
    pub async fn versions(
        &self,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<(i64, i64)>, ControlApiError> {
        self.store.versions(limit, offset).await
    }

    /// Stores `snapshot` as the first version when SQLite holds no config yet
    /// (bootstrap seed, GA28). Returns the new version, or `None` when a config
    /// already exists and the bootstrap values are ignored.
    ///
    /// Called once at startup, never on a sub-node.
    pub async fn seed_if_empty(&self, snapshot: Value) -> Result<Option<i64>, ControlApiError> {
        let locked = self.lock().await?;
        if locked.version.is_some() {
            return Ok(None);
        }
        let snapshot = merge_mcp_rules(snapshot, None)?;
        self.commit(
            &ConfigActor::local(),
            "config.write",
            locked,
            snapshot,
            ApplyStoreMode::Bump {
                refresh_lists: false,
            },
        )
        .await
        .map(Some)
    }

    /// Applies the current stored snapshot to live modules without writing a
    /// new version (assembler boot, D4).
    ///
    /// Returns the applied version, or `None` when the store is still empty.
    /// The TOML-built engines are the replay baseline on failure (`previous`
    /// is `None`), so a bad stored snapshot fails startup instead of silently
    /// serving stale TOML.
    pub async fn apply_stored_current(&self) -> Result<Option<i64>, ControlApiError> {
        let _guard = self.apply_lock.lock().await;
        let Some(version) = self.store.current().await? else {
            return Ok(None);
        };
        let Some(snapshot) = self.store.load(version).await? else {
            return Err(ControlApiError::Internal {
                message: format!(
                    "config store points at version {version} but no snapshot is stored"
                ),
            });
        };
        self.validate_and_apply(&snapshot, None).await?;
        self.spawn_list_refresh();
        Ok(Some(version))
    }

    /// Validates, applies and stores a full config replace.
    ///
    /// Returns the new version. `if_match` is the raw `If-Match` header value.
    pub async fn replace(
        &self,
        body: Value,
        actor: &ConfigActor,
        if_match: Option<&str>,
    ) -> Result<i64, ControlApiError> {
        self.edit(actor, if_match, |snapshot| {
            *snapshot = body;
            Ok(())
        })
        .await
        .map(|(version, ())| version)
    }

    /// Edits the stored snapshot (the empty sections on a fresh install) and
    /// writes it like [`Self::replace`], all under the apply lock, so
    /// concurrent edits cannot erase one another.
    ///
    /// Returns the new version and what `edit` returned. An error from `edit`
    /// is returned as is: nothing changed, so nothing is audited.
    pub(crate) async fn edit<T>(
        &self,
        actor: &ConfigActor,
        if_match: Option<&str>,
        edit: impl FnOnce(&mut Value) -> Result<T, ControlApiError>,
    ) -> Result<(i64, T), ControlApiError> {
        self.edit_locked(self.lock().await?, actor, if_match, edit)
            .await
    }

    /// [`Self::edit`] for a caller that already holds the lock.
    pub(crate) async fn edit_locked<T>(
        &self,
        locked: Locked,
        actor: &ConfigActor,
        if_match: Option<&str>,
        edit: impl FnOnce(&mut Value) -> Result<T, ControlApiError>,
    ) -> Result<(i64, T), ControlApiError> {
        let mut body = locked.snapshot.clone().unwrap_or_else(empty_snapshot);
        let edited = edit(&mut body)?;
        check_if_match(if_match, locked.version)?;
        let snapshot = match merge_mcp_rules(body, locked.snapshot.as_ref()) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                self.record(
                    actor,
                    "config.write",
                    locked.version,
                    locked.snapshot.as_ref(),
                    None,
                    "error",
                    Some(err.code()),
                )
                .await;
                return Err(err);
            }
        };
        // Remote list refresh is only needed when list sources/enablement change
        // (GF2). Custom-rule / set edits reuse cached bodies; the scheduler and
        // explicit "update now" cover freshness.
        let refresh_lists = remote_lists_need_refresh(locked.snapshot.as_ref(), &snapshot);
        let version = self
            .commit(
                actor,
                "config.write",
                locked,
                snapshot,
                ApplyStoreMode::Bump { refresh_lists },
            )
            .await?;
        Ok((version, edited))
    }

    /// Applies a full snapshot pushed by the cluster master and adopts its
    /// `config_version` verbatim (no local bump).
    ///
    /// The master wins: local versions at or above the pushed one are replaced.
    ///
    /// Takes the same validate → apply → store path as [`Self::replace`] under
    /// the same serial apply lock, including re-applying the previous snapshot
    /// on a module failure. Remote filter-list refresh (GF2) is skipped here so
    /// cluster status and acks are not blocked on the network; the filtering
    /// scheduler refreshes lists later. The `mcp_rules` merge is deliberately
    /// not applied: the pushed snapshot is complete and is adopted as-is.
    pub async fn apply_synced_config(
        &self,
        snapshot: Value,
        version: i64,
    ) -> Result<i64, ControlApiError> {
        let locked = self.lock().await?;
        // A lost ack or a reconnect makes the master redeliver what the
        // sub-node already stored: a successful no-op. The version number alone
        // does not prove that, because a node that once stored its own write
        // holds different content under the master's number.
        if locked.version == Some(version) && locked.snapshot.as_ref() == Some(&redact(&snapshot)) {
            return Ok(version);
        }
        let applied = self
            .commit(
                &ConfigActor::local(),
                "cluster.config.apply",
                locked,
                snapshot,
                ApplyStoreMode::Adopt(version),
            )
            .await?;
        self.spawn_list_refresh();
        Ok(applied)
    }

    /// Fetches remote filter lists in the background without delaying the apply
    /// or serving. Offline-first apply paths (cluster sync, boot) need this: the
    /// scheduler's first run is one `update_interval` away, so a fresh sub-node
    /// would otherwise block nothing for a day.
    fn spawn_list_refresh(&self) {
        if let Some(engine) = self.modules.filtering_engine.clone() {
            tokio::spawn(async move {
                engine
                    .update_lists(dnscraft_filtering::ListSelection::All)
                    .await;
            });
        }
    }

    /// Applies an in-place mutation of the current snapshot under the config
    /// apply lock.
    ///
    /// `mutate` must return `Ok(false)` when it made no change; that stores no
    /// version and writes no audit entry. `Ok(true)` takes the same validate →
    /// apply → store → audit path as [`Self::replace`]. `if_match` is the raw
    /// `If-Match` header value.
    pub async fn mutate<F>(
        &self,
        actor: &ConfigActor,
        action: &str,
        if_match: Option<&str>,
        mutate: F,
    ) -> Result<Option<i64>, ControlApiError>
    where
        F: FnOnce(&mut Value) -> Result<bool, ControlApiError>,
    {
        let locked = self.lock().await?;
        check_if_match(if_match, locked.version)?;
        let mut snapshot = locked.snapshot.clone().unwrap_or_else(empty_snapshot);
        match mutate(&mut snapshot) {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(err) => {
                self.record(
                    actor,
                    action,
                    locked.version,
                    locked.snapshot.as_ref(),
                    None,
                    "error",
                    Some(err.code()),
                )
                .await;
                return Err(err);
            }
        }
        self.commit(
            actor,
            action,
            locked,
            snapshot,
            ApplyStoreMode::Bump {
                refresh_lists: false,
            },
        )
        .await
        .map(Some)
    }

    /// Runs a config mutation whose audit row is committed with the new
    /// config version in one SQLite transaction.
    ///
    /// The apply lock is held across read, mutation, validation, apply, store
    /// and audit, so a committed mutation always has exactly one audit row and
    /// a failed audit write rolls the config version back. `mutate` returns
    /// `Ok(None)` when it made no change (no version, no audit of its own
    /// content); then `fallback_after` is audited best-effort as a successful
    /// no-op. An error from `mutate` or from validate/apply is audited
    /// best-effort only, because nothing was committed.
    pub(crate) async fn mutate_audited<F>(
        &self,
        actor: &ConfigActor,
        action: &str,
        if_match: Option<&str>,
        fallback_after: Option<Value>,
        mutate: F,
    ) -> Result<Option<i64>, ControlApiError>
    where
        F: FnOnce(&mut Value) -> Result<Option<MutationAudit>, ControlApiError>,
    {
        let locked = self.lock().await?;
        check_if_match(if_match, locked.version)?;
        let mut snapshot = locked.snapshot.clone().unwrap_or_else(empty_snapshot);
        let audit = match mutate(&mut snapshot) {
            Ok(Some(audit)) => audit,
            Ok(None) => {
                self.record(
                    actor,
                    action,
                    locked.version,
                    None,
                    fallback_after.as_ref(),
                    "ok",
                    None,
                )
                .await;
                return Ok(None);
            }
            Err(err) => {
                self.record(
                    actor,
                    action,
                    locked.version,
                    None,
                    fallback_after.as_ref(),
                    "error",
                    Some(err.code()),
                )
                .await;
                return Err(err);
            }
        };
        // No remote-list refresh: these mutations (rules, pause, allows) leave
        // the list config untouched, so a refetch would only add latency.
        self.commit(
            actor,
            action,
            locked,
            snapshot,
            ApplyStoreMode::Audited(audit),
        )
        .await
        .map(Some)
    }

    /// Shared validate → apply → store → audit path of every write.
    ///
    /// Runs in its own task, which owns the apply lock: a caller that goes away
    /// (a disconnected HTTP client) cannot leave the engines changed without a
    /// stored version and audit row.
    async fn commit(
        &self,
        actor: &ConfigActor,
        action: &str,
        locked: Locked,
        snapshot: Value,
        mode: ApplyStoreMode,
    ) -> Result<i64, ControlApiError> {
        let (service, actor, action) = (self.clone(), actor.clone(), action.to_owned());
        tokio::spawn(async move {
            service
                .commit_locked(&actor, &action, locked, &snapshot, mode)
                .await
        })
        .await
        .map_err(task_error)?
    }

    async fn commit_locked(
        &self,
        actor: &ConfigActor,
        action: &str,
        locked: Locked,
        snapshot: &Value,
        mode: ApplyStoreMode,
    ) -> Result<i64, ControlApiError> {
        let Locked {
            guard: _guard,
            version: previous_version,
            snapshot: previous,
        } = locked;
        let audit = match &mode {
            ApplyStoreMode::Audited(audit) => Some(audit.clone()),
            _ => None,
        };
        let (before, after) = match &audit {
            Some(audit) => (audit.before.as_ref(), &audit.after),
            None => (previous.as_ref(), snapshot),
        };
        let stored = self
            .validate_apply_store(actor, action, snapshot, previous.as_ref(), mode)
            .await;
        match &stored {
            Ok(version) => {
                // An audited mutation stored its row with the version.
                if audit.is_none() {
                    self.record(
                        actor,
                        action,
                        Some(*version),
                        before,
                        Some(after),
                        "ok",
                        None,
                    )
                    .await;
                }
                tracing::info!(
                    version,
                    action,
                    actor_type = %actor.actor_type,
                    "config version applied"
                );
            }
            Err(err) => {
                self.record(
                    actor,
                    action,
                    previous_version,
                    before,
                    Some(after),
                    "error",
                    Some(err.code()),
                )
                .await;
            }
        }
        stored
    }

    /// Validates and applies `snapshot`, then stores it as a new version.
    ///
    /// Any failure after the first module was touched puts `previous` back and
    /// is returned unchanged.
    async fn validate_apply_store(
        &self,
        actor: &ConfigActor,
        action: &str,
        snapshot: &Value,
        previous: Option<&Value>,
        mode: ApplyStoreMode,
    ) -> Result<i64, ControlApiError> {
        if self.sub_node.load(Ordering::Relaxed) && !matches!(mode, ApplyStoreMode::Adopt(_)) {
            tracing::error!(action, "config write on a sub-node was not relayed");
            return Err(ControlApiError::Internal {
                message: "a sub-node must relay config writes to the master".to_owned(),
            });
        }
        self.validate_and_apply(snapshot, previous).await?;
        let refresh_lists = matches!(
            mode,
            ApplyStoreMode::Bump {
                refresh_lists: true
            }
        );
        match self
            .refresh_and_store(actor, action, snapshot, previous, mode, refresh_lists)
            .await
        {
            Ok(version) => {
                self.notify_change(version);
                Ok(version)
            }
            Err(error) => {
                self.restore(previous, usize::MAX).await;
                if refresh_lists {
                    // Cached bodies are keyed by list id, so a list whose source
                    // changed now holds the rejected one.
                    self.spawn_list_refresh();
                }
                Err(error)
            }
        }
    }

    /// The fallible steps after a successful apply.
    async fn refresh_and_store(
        &self,
        actor: &ConfigActor,
        action: &str,
        snapshot: &Value,
        previous: Option<&Value>,
        mode: ApplyStoreMode,
        refresh_lists: bool,
    ) -> Result<i64, ControlApiError> {
        if refresh_lists {
            self.refresh_filtering_lists(previous, snapshot).await?;
        }
        match mode {
            ApplyStoreMode::Bump { .. } => self.store.store(snapshot).await,
            ApplyStoreMode::Adopt(version) => self.store.store_at(snapshot, version).await,
            ApplyStoreMode::Audited(audit) => {
                let change = ConfigChangeRecord {
                    node_id: actor.audit_node_id(&self.node_id).to_owned(),
                    actor_id: actor.actor_id.clone(),
                    actor_type: actor.actor_type.clone(),
                    action: action.to_owned(),
                    config_version: None,
                    before: audit.before,
                    after: Some(audit.after),
                    result: "ok".to_owned(),
                    error_code: None,
                };
                self.store.store_with_audit(snapshot, change).await
            }
        }
    }

    /// Validates `snapshot` and applies it to every configured module.
    ///
    /// Nothing is persisted; this is the pre-commit half of
    /// [`Self::validate_apply_store`], also used before the transactional
    /// store-and-audit path.
    async fn validate_and_apply(
        &self,
        snapshot: &Value,
        previous: Option<&Value>,
    ) -> Result<(), ControlApiError> {
        self.check_snapshot(snapshot)?;
        self.apply_with_replay(snapshot, previous).await
    }

    /// The side-effect-free checks shared by apply and the dry run: cross-module
    /// references first, then each module's own section validation.
    fn check_snapshot(&self, snapshot: &Value) -> Result<(), ControlApiError> {
        validate_cross_module(snapshot)?;
        self.validate_modules(snapshot)
    }

    /// Dry run of [`Self::replace`]: the same merge and checks, but nothing is
    /// applied, stored or audited, and `config_version` does not move.
    ///
    /// Rejections are returned as data in [`Validation::errors`]; only store
    /// read failures are `Err`.
    pub(crate) async fn validate(
        &self,
        body: Value,
        if_match: Option<&str>,
    ) -> Result<Validation, ControlApiError> {
        let current = self.store.current().await?;
        let previous = match current {
            Some(version) => self.store.load(version).await?,
            None => None,
        };
        let mut errors = Vec::new();
        if let Err(err) = check_if_match(if_match, current) {
            errors.push(err);
        }
        let mut diff = diff_snapshots(None, None);
        match merge_mcp_rules(body, previous.as_ref()) {
            Ok(snapshot) => {
                if let Err(err) = self.check_snapshot(&snapshot) {
                    errors.push(err);
                }
                diff = diff_snapshots(previous.as_ref(), Some(&snapshot));
            }
            Err(err) => errors.push(err),
        }
        Ok(Validation {
            config_version: current,
            errors,
            diff,
        })
    }

    /// Restores a stored version through the same atomic apply path.
    ///
    /// The restored snapshot is stored as a **new** version, so history stays
    /// append-only. `if_match` is the raw `If-Match` header value.
    pub async fn rollback(
        &self,
        target: u64,
        actor: &ConfigActor,
        if_match: Option<&str>,
    ) -> Result<RollbackOutcome, ControlApiError> {
        let locked = self.lock().await?;
        check_if_match(if_match, locked.version)?;
        let Some(target_version) = i64::try_from(target).ok().filter(|v| *v > 0) else {
            return Err(ControlApiError::ConfigUnknownVersion { version: target });
        };
        let Some(snapshot) = self.store.load(target_version).await? else {
            return Err(ControlApiError::ConfigUnknownVersion { version: target });
        };
        let refresh_lists = remote_lists_need_refresh(locked.snapshot.as_ref(), &snapshot);
        let version = self
            .commit(
                actor,
                "config.rollback",
                locked,
                snapshot,
                ApplyStoreMode::Bump { refresh_lists },
            )
            .await?;
        Ok(RollbackOutcome {
            version,
            restored_from: target_version,
        })
    }

    /// Runs each configured module's section validation, in apply order.
    fn validate_modules(&self, snapshot: &Value) -> Result<(), ControlApiError> {
        if let (Some(module), Some(config)) = (&self.modules.filtering, snapshot.get("filtering")) {
            module.validate(config)?;
        }
        if let (Some(module), Some(config)) = (&self.modules.resolver, snapshot.get("resolver")) {
            module.validate(config)?;
        }
        if let (Some(module), Some(config)) = (&self.modules.clients, snapshot.get("clients")) {
            module.validate(config)?;
        }
        if let (Some(module), Some(config)) = (&self.modules.policy, snapshot.get("policy")) {
            module.validate(config)?;
        }
        if let (Some(module), Some(config)) = (&self.modules.listeners, snapshot.get("listeners")) {
            module.validate(config)?;
        }
        if let (Some(module), Some(config)) = (&self.modules.tls, snapshot.get("tls")) {
            module.validate(config)?;
        }
        Ok(())
    }

    /// Refreshes remote filter lists after a versioned apply (GF2). Bootstrap
    /// [`Self::seed_if_empty`], boot reconcile [`Self::apply_stored_current`],
    /// and [`Self::apply_synced_config`] skip this so startup and cluster sync
    /// stay offline-first.
    ///
    /// Only an error this write caused is returned: an unchanged list whose
    /// server is down keeps its last good body and must not block other edits.
    async fn refresh_filtering_lists(
        &self,
        previous: Option<&Value>,
        snapshot: &Value,
    ) -> Result<(), ControlApiError> {
        let Some(engine) = self.modules.filtering_engine.as_ref() else {
            return Ok(());
        };
        let Some(config) = engine.installed_config() else {
            return Ok(());
        };
        let max_changed = previous.and_then(|p| p.pointer("/filtering/max_list_size_mb"))
            != snapshot.pointer("/filtering/max_list_size_mb");
        refresh_filter_lists_after_config(engine, &config, |id, code| {
            (max_changed && code == LIST_TOO_LARGE)
                || filter_list_entry(previous, id) != filter_list_entry(Some(snapshot), id)
        })
        .await
    }

    /// Applies the snapshot; on failure replays `previous` up to the failed
    /// module and returns the original (failing module's) error.
    ///
    /// A TLS failure additionally reports which TLS sub-blocks changed
    /// (`acme`, `dyndns`, …) under `changed_sub_blocks`, while keeping the
    /// module's stable error code unchanged (control-api Q6).
    async fn apply_with_replay(
        &self,
        snapshot: &Value,
        previous: Option<&Value>,
    ) -> Result<(), ControlApiError> {
        let tls_diff = tls_changed_sub_blocks(previous, snapshot);
        if !tls_diff.is_empty() {
            tracing::debug!(changed = ?tls_diff, "tls sub-blocks changed");
        }
        let (failed, mut error) = match self.apply_all(snapshot, usize::MAX).await {
            Ok(()) => {
                self.apply_settings(snapshot).await;
                return Ok(());
            }
            Err(failure) => failure,
        };
        if APPLY_ORDER[failed] == "tls" {
            error = annotate_tls_failure(error, &tls_diff);
        }
        // A module error without its own stable code is reported as the
        // generic apply failure (GA22), so the client sees `config.apply`.
        if !matches!(error, ControlApiError::Module { .. }) {
            error = ControlApiError::ConfigApply {
                message: format!("module `{}` failed: {}", APPLY_ORDER[failed], error.code()),
            };
        }
        self.restore(previous, failed).await;
        Err(error)
    }

    /// Re-applies the stored snapshot after a caller changed an engine and then
    /// failed to store the change.
    pub(crate) async fn restore_stored(&self) {
        match self.lock().await {
            Ok(locked) => self.restore(locked.snapshot.as_ref(), usize::MAX).await,
            Err(error) => tracing::error!(%error, "reading the stored config snapshot failed"),
        }
    }

    /// Puts `previous` back after a failed write: modules `0..=last`, plus the
    /// settings outside the modules when the whole version had applied.
    async fn restore(&self, previous: Option<&Value>, last: usize) {
        let Some(previous) = previous else {
            return;
        };
        if let Err((_, error)) = self.apply_all(previous, last).await {
            tracing::error!(
                %error,
                "re-applying the previous config snapshot failed"
            );
        }
        if last == usize::MAX {
            self.apply_settings(previous).await;
        }
    }

    /// Pushes the `control_api_settings` that no module owns.
    async fn apply_settings(&self, snapshot: &Value) {
        self.apply_query_log_settings(snapshot);
        self.apply_oidc_settings(snapshot).await;
        self.apply_web_access_settings(snapshot);
    }

    /// Pushes `control_api_settings.query_log` into the live query log and the
    /// stdout debug gate. Runs only once every module of the version applied,
    /// so a failed version leaves both on their previous settings.
    fn apply_query_log_settings(&self, snapshot: &Value) {
        let settings = snapshot.pointer("/control_api_settings/query_log");
        if let Some(query_log) = self.modules.query_log.as_ref() {
            let retention_days = settings
                .and_then(|s| s.get("retention_days"))
                .and_then(Value::as_u64)
                .and_then(|days| u32::try_from(days).ok())
                .filter(|days| (1..=3650).contains(days));
            let ip_truncate = settings
                .and_then(|s| s.get("ip_truncate"))
                .and_then(Value::as_str)
                .and_then(|name| IpTruncate::parse(name).ok());
            query_log.apply_settings(retention_days, ip_truncate);
        }
        if let Some(gate) = self.modules.stdout_queries.as_ref() {
            let stdout_queries = settings
                .and_then(|s| s.get("stdout_queries"))
                .and_then(Value::as_bool);
            gate.apply(stdout_queries);
        }
    }

    /// Pushes `control_api_settings.web_access` into the listeners' web hand-off.
    fn apply_web_access_settings(&self, snapshot: &Value) {
        let Some(web) = self.modules.web.as_ref() else {
            return;
        };
        let cidrs = crate::system::web_access_cidr_strings(snapshot);
        match dnscraft_listeners::parse_public_cidrs(cidrs.iter().map(String::as_str)) {
            Ok(nets) => {
                web.set_public_cidrs(nets);
                web.set_public(crate::system::web_access_public(snapshot));
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "refusing public web access: allowed_cidrs did not parse"
                );
                web.set_public(false);
                web.set_public_cidrs(Vec::new());
            }
        }
    }

    /// Rebuilds the live OIDC relying party from `control_api_settings.oidc`.
    async fn apply_oidc_settings(&self, snapshot: &Value) {
        let Some(oidc) = self.modules.oidc.as_ref() else {
            return;
        };
        let settings = snapshot.pointer("/control_api_settings/oidc");
        if let Err(error) = oidc.apply(settings).await {
            tracing::error!(error = %error, "applying OIDC settings failed");
        }
    }

    /// Applies modules `0..=last` in the fixed order.
    ///
    /// Returns the failing module's index and error; unconfigured modules are
    /// skipped.
    async fn apply_all(
        &self,
        snapshot: &Value,
        last: usize,
    ) -> Result<(), (usize, ControlApiError)> {
        for (index, name) in APPLY_ORDER.iter().enumerate() {
            if index > last {
                break;
            }
            let Some(config) = snapshot.get(*name) else {
                continue;
            };
            let result = match *name {
                "filtering" => match &self.modules.filtering {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
                "resolver" => match &self.modules.resolver {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
                "clients" => match &self.modules.clients {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
                "policy" => match &self.modules.policy {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
                "listeners" => match &self.modules.listeners {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
                _ => match &self.modules.tls {
                    Some(module) => module.apply(config).await,
                    None => Ok(()),
                },
            };
            if let Err(err) = result {
                return Err((index, err));
            }
        }
        Ok(())
    }

    /// Appends an audit record; a failure to audit never masks the result of
    /// the operation itself (it is logged instead).
    #[allow(clippy::too_many_arguments)]
    async fn record(
        &self,
        actor: &ConfigActor,
        action: &str,
        config_version: Option<i64>,
        before: Option<&Value>,
        after: Option<&Value>,
        result: &str,
        error_code: Option<&str>,
    ) {
        let change = ConfigChangeRecord {
            node_id: actor.audit_node_id(&self.node_id).to_owned(),
            actor_id: actor.actor_id.clone(),
            actor_type: actor.actor_type.clone(),
            action: action.to_owned(),
            config_version,
            before: before.cloned(),
            after: after.cloned(),
            result: result.to_owned(),
            error_code: error_code.map(str::to_owned),
        };
        if let Err(err) = self.audit.record_config_change(change).await {
            tracing::error!(error = %err, "failed to write config audit record");
        }
    }
}

/// A spawned write that ended without an answer (it panicked).
pub(crate) fn task_error(error: tokio::task::JoinError) -> ControlApiError {
    ControlApiError::Internal {
        message: format!("config write task: {error}"),
    }
}

/// Whether a versioned write must refresh remote filter lists (GF2).
///
/// True on the first stored version (populate caches) and whenever
/// `filtering.lists` or `filtering.max_list_size_mb` changes. Pure set / custom
/// rule / MCP edits leave list bodies untouched, so a refetch would only add
/// latency under the apply lock.
fn remote_lists_need_refresh(previous: Option<&Value>, snapshot: &Value) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let prev_filtering = previous.get("filtering");
    let next_filtering = snapshot.get("filtering");
    let prev_lists = prev_filtering.and_then(|section| section.get("lists"));
    let next_lists = next_filtering.and_then(|section| section.get("lists"));
    let prev_max = prev_filtering.and_then(|section| section.get("max_list_size_mb"));
    let next_max = next_filtering.and_then(|section| section.get("max_list_size_mb"));
    prev_lists != next_lists || prev_max != next_max
}

/// The `filtering.lists` entry with `id`.
fn filter_list_entry<'a>(snapshot: Option<&'a Value>, id: &str) -> Option<&'a Value> {
    snapshot?
        .pointer("/filtering/lists")?
        .as_array()?
        .iter()
        .find(|list| list.get("id").and_then(Value::as_str) == Some(id))
}

fn tls_changed_sub_blocks(previous: Option<&Value>, next: &Value) -> Vec<&'static str> {
    let before = previous.and_then(|snapshot| snapshot.get("tls"));
    let after = next.get("tls");
    if before == after {
        return Vec::new();
    }
    let before = before.and_then(Value::as_object);
    let after = after.and_then(Value::as_object);

    // Top-level TLS fields, excluding the sub-blocks reported separately.
    let top_level = |map: Option<&Map<String, Value>>| {
        map.map(|map| {
            map.iter()
                .filter(|(key, _)| !TLS_SUB_BLOCKS.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Map<_, _>>()
        })
        .unwrap_or_default()
    };

    let mut changed = Vec::new();
    if top_level(before) != top_level(after) {
        changed.push("tls");
    }
    for block in TLS_SUB_BLOCKS {
        if before.and_then(|map| map.get(block)) != after.and_then(|map| map.get(block)) {
            changed.push(block);
        }
    }
    changed
}

/// Adds the changed TLS sub-blocks to a failed module error without changing
/// its stable code, so a partial-failure report stays machine-readable.
fn annotate_tls_failure(error: ControlApiError, changed: &[&'static str]) -> ControlApiError {
    match error {
        ControlApiError::Module { code, params } => {
            let mut map = params
                .as_ref()
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            map.insert("changed_sub_blocks".to_owned(), json!(changed));
            ControlApiError::Module {
                code,
                params: Some(Value::Object(map)),
            }
        }
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::config_validate::module_error;
    use crate::modules::{ApplyFiltering, ModuleFuture};
    use crate::storage::Db;
    use dnscraft_common::clock::ManualClock;

    #[tokio::test]
    async fn audited_mutation_rolls_back_when_the_audit_insert_fails() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        db.with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_ok_audit BEFORE INSERT ON audit_log
                 WHEN NEW.result = 'ok'
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
            )
            .map_err(crate::storage::db_err)
        })
        .await
        .unwrap();
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers::default(),
            "node-a",
        );
        let actor = ConfigActor::new("tok", "token");

        let err = service
            .mutate_audited(
                &actor,
                "mcp.add_rule",
                None,
                Some(json!({ "domain": "x.example.com" })),
                |snapshot| {
                    snapshot["filtering"]["marker"] = json!(true);
                    Ok(Some(MutationAudit {
                        before: None,
                        after: json!({
                            "domain": "x.example.com",
                            "config_version": Value::Null,
                        }),
                    }))
                },
            )
            .await
            .expect_err("the audit insert fails");

        assert_eq!(err.code(), "control_api.internal");
        assert_eq!(
            service.current().await.unwrap(),
            (None, None),
            "a failed audit insert rolls the config version back"
        );
        let rows = db.audit_list(10, 0).await.unwrap();
        assert_eq!(rows.len(), 1, "only the best-effort failure audit lands");
        assert_eq!(rows[0].action, "mcp.add_rule");
        assert_eq!(rows[0].result, "error");
        assert_eq!(rows[0].config_version, None);
    }

    #[tokio::test]
    async fn audited_mutation_commits_one_audit_row_with_the_version() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers::default(),
            "node-a",
        );
        let actor = ConfigActor::new("tok", "token");

        let version = service
            .mutate_audited(&actor, "mcp.add_rule", None, None, |snapshot| {
                snapshot["filtering"]["marker"] = json!(true);
                Ok(Some(MutationAudit {
                    before: None,
                    after: json!({
                        "domain": "x.example.com",
                        "config_version": Value::Null,
                    }),
                }))
            })
            .await
            .unwrap()
            .expect("a version");

        let rows = db.audit_list(10, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action, "mcp.add_rule");
        assert_eq!(rows[0].result, "ok");
        assert_eq!(rows[0].config_version, Some(version));
        let after: Value = serde_json::from_str(rows[0].after.as_deref().unwrap()).unwrap();
        assert_eq!(after["config_version"], version);
    }

    #[test]
    fn tls_diff_names_the_changed_sub_blocks() {
        let before = json!({"tls": {
            "public_domain": "a.example",
            "acme": {"enabled": true},
            "dyndns": {"enabled": false},
        }});
        let after = json!({"tls": {
            "public_domain": "b.example",
            "acme": {"enabled": true},
            "dyndns": {"enabled": true},
        }});
        assert_eq!(
            tls_changed_sub_blocks(Some(&before), &after),
            vec!["tls", "dyndns"]
        );
    }

    #[test]
    fn tls_diff_is_empty_for_an_unchanged_section() {
        let snapshot = json!({"tls": {"public_domain": "a.example", "acme": {}}});
        assert!(tls_changed_sub_blocks(Some(&snapshot), &snapshot).is_empty());
        assert!(tls_changed_sub_blocks(None, &json!({"tls": {}})).is_empty());
    }

    #[test]
    fn tls_failure_keeps_the_module_code_and_reports_blocks() {
        let error = annotate_tls_failure(
            ControlApiError::Module {
                code: "tls.acme.order",
                params: Some(json!({ "reason": "bad order" })),
            },
            &["acme"],
        );
        assert_eq!(error.code(), "tls.acme.order");
        assert_eq!(
            error,
            ControlApiError::Module {
                code: "tls.acme.order",
                params: Some(json!({
                    "reason": "bad order",
                    "changed_sub_blocks": ["acme"],
                })),
            }
        );
    }

    /// A valid full snapshot carrying a marker the fake applier inspects.
    fn synced_snapshot(marker: &str, fail: bool) -> Value {
        json!({
            "filtering": { "lists": [], "sets": [], "marker": marker, "fail": fail },
            "clients": {},
            "policy": {},
            "listeners": {},
            "tls": {},
        })
    }

    /// Filtering applier that records every applied section and fails when the
    /// section carries `"fail": true`.
    struct RecordingFiltering {
        applied: Arc<Mutex<Vec<Value>>>,
    }

    impl ApplyFiltering for RecordingFiltering {
        fn apply<'a>(&'a self, config: &'a Value) -> ModuleFuture<'a> {
            Box::pin(async move {
                self.applied.lock().unwrap().push(config.clone());
                if config.get("fail").and_then(Value::as_bool) == Some(true) {
                    return Err(module_error(
                        "filtering.config.invalid",
                        json!({ "reason": "injected" }),
                    ));
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn apply_synced_config_adopts_the_explicit_version() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers::default(),
            "node-b",
        );

        assert_eq!(
            service
                .apply_synced_config(synced_snapshot("v7", false), 7)
                .await
                .unwrap(),
            7
        );
        assert_eq!(service.current().await.unwrap().0, Some(7));

        // The next push continues from the master's version, not a local bump.
        assert_eq!(
            service
                .apply_synced_config(synced_snapshot("v8", false), 8)
                .await
                .unwrap(),
            8
        );
        assert_eq!(
            service.current().await.unwrap(),
            (Some(8), Some(synced_snapshot("v8", false)))
        );

        let rows = db.audit_list(10, 0).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].action, "cluster.config.apply");
        assert_eq!(rows[0].node_id, "node-b");
        assert_eq!(rows[0].config_version, Some(8));
        assert_eq!(rows[0].result, "ok");
    }

    #[tokio::test]
    async fn apply_synced_config_is_idempotent_for_an_already_stored_version() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers::default(),
            "node-b",
        );
        let snapshot = synced_snapshot("v7", false);

        assert_eq!(
            service
                .apply_synced_config(snapshot.clone(), 7)
                .await
                .unwrap(),
            7
        );
        // The master redelivers the same version after a lost ack: no PK
        // conflict, no second audit row, same current snapshot.
        assert_eq!(
            service
                .apply_synced_config(snapshot.clone(), 7)
                .await
                .unwrap(),
            7
        );
        assert_eq!(service.current().await.unwrap(), (Some(7), Some(snapshot)));
        assert_eq!(db.audit_list(10, 0).await.unwrap().len(), 1);
    }

    /// Filtering applier that fails without a module-specific code.
    struct UncodedFiltering;

    impl ApplyFiltering for UncodedFiltering {
        fn apply<'a>(&'a self, _config: &'a Value) -> ModuleFuture<'a> {
            Box::pin(async {
                Err(ControlApiError::Internal {
                    message: "disk full".to_owned(),
                })
            })
        }
    }

    #[tokio::test]
    async fn unmapped_module_failure_is_reported_as_config_apply() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers {
                filtering: Some(Arc::new(UncodedFiltering)),
                ..ModuleAppliers::default()
            },
            "node-b",
        );

        let err = service
            .apply_synced_config(synced_snapshot("new", false), 3)
            .await
            .expect_err("the injected module apply fails");
        assert_eq!(err.code(), "control_api.config.apply");
    }

    #[tokio::test]
    async fn apply_synced_config_rolls_back_to_the_previous_version_on_failure() {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers {
                filtering: Some(Arc::new(RecordingFiltering {
                    applied: Arc::clone(&applied),
                })),
                ..ModuleAppliers::default()
            },
            "node-b",
        );

        service
            .apply_synced_config(synced_snapshot("old", false), 5)
            .await
            .unwrap();
        applied.lock().unwrap().clear();

        let err = service
            .apply_synced_config(synced_snapshot("new", true), 6)
            .await
            .expect_err("the injected module apply fails");
        assert_eq!(err.code(), "filtering.config.invalid");

        // The sub-node stays on the previous version and snapshot.
        let (version, snapshot) = service.current().await.unwrap();
        assert_eq!(version, Some(5));
        assert_eq!(snapshot.unwrap()["filtering"]["marker"], "old");
        assert!(
            service.store.load(6).await.unwrap().is_none(),
            "the rejected version is never stored"
        );

        // The new snapshot was attempted, then the previous one was re-applied.
        {
            let applied = applied.lock().unwrap();
            assert_eq!(applied.len(), 2);
            assert_eq!(applied[0]["marker"], "new");
            assert_eq!(applied[1]["marker"], "old");
        }

        let rows = db.audit_list(10, 0).await.unwrap();
        assert_eq!(rows[0].action, "cluster.config.apply");
        assert_eq!(rows[0].result, "error");
        assert_eq!(
            rows[0].error_code.as_deref(),
            Some("filtering.config.invalid")
        );
        assert_eq!(rows[0].config_version, Some(5));
    }

    /// A service whose filtering applier records what it applied.
    async fn recording_service() -> (ConfigService, Db, Arc<Mutex<Vec<Value>>>) {
        let clock = Arc::new(ManualClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = Db::open_in_memory(clock).await.unwrap();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let service = ConfigService::new(
            ConfigStore::new(db.clone()),
            Audit::new(db.clone()),
            ModuleAppliers {
                filtering: Some(Arc::new(RecordingFiltering {
                    applied: Arc::clone(&applied),
                })),
                web: Some(Arc::default()),
                ..ModuleAppliers::default()
            },
            "node-b",
        );
        (service, db, applied)
    }

    #[tokio::test]
    async fn a_failed_store_puts_the_previous_config_back() {
        let (service, db, applied) = recording_service().await;
        let actor = ConfigActor::local();
        let web = service.modules.web.clone().unwrap();
        let with_web = |marker: &str, public: bool| {
            let mut snapshot = synced_snapshot(marker, false);
            snapshot["control_api_settings"] =
                json!({ "web_access": { "public_enabled": public, "allowed_cidrs": [] } });
            snapshot
        };
        service
            .replace(with_web("public", true), &actor, None)
            .await
            .unwrap();
        service
            .replace(with_web("current", false), &actor, None)
            .await
            .unwrap();
        db.with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_config BEFORE INSERT ON config_versions
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .map_err(crate::storage::db_err)
        })
        .await
        .unwrap();

        for action in ["replace", "rollback", "mutate", "mutate_audited", "synced"] {
            applied.lock().unwrap().clear();
            let edit = |snapshot: &mut Value| *snapshot = with_web("new", true);
            let result = match action {
                "replace" => service
                    .replace(with_web("new", true), &actor, None)
                    .await
                    .map(drop),
                "rollback" => service.rollback(1, &actor, None).await.map(drop),
                "mutate" => service
                    .mutate(&actor, action, None, |snapshot| {
                        edit(snapshot);
                        Ok(true)
                    })
                    .await
                    .map(drop),
                "mutate_audited" => service
                    .mutate_audited(&actor, action, None, None, |snapshot| {
                        edit(snapshot);
                        Ok(Some(MutationAudit {
                            before: None,
                            after: json!({}),
                        }))
                    })
                    .await
                    .map(drop),
                _ => service
                    .apply_synced_config(with_web("new", true), 9)
                    .await
                    .map(drop),
            };
            let error = result.expect_err(action);
            assert_eq!(error.code(), "control_api.internal", "{action}");
            {
                let applied = applied.lock().unwrap();
                assert_eq!(applied.len(), 2, "{action}: applied, then put back");
                assert_eq!(applied[1]["marker"], "current", "{action}");
            }
            assert!(!web.public(), "{action}: web access was put back");
            assert_eq!(service.current().await.unwrap().0, Some(2), "{action}");
            let rows = db.audit_list(1, 0).await.unwrap();
            assert_eq!(rows[0].result, "error", "{action} is audited");
        }
    }

    #[tokio::test]
    async fn a_master_push_replaces_what_a_forked_node_stored() {
        // The node stored versions 1 to 3 itself, then the master pushes an
        // older number, and the same number with other content.
        for pushed in [2, 3] {
            let (service, _db, applied) = recording_service().await;
            for marker in ["one", "two", "three"] {
                service
                    .replace(synced_snapshot(marker, false), &ConfigActor::local(), None)
                    .await
                    .unwrap();
            }
            let master = synced_snapshot("master", false);
            service
                .apply_synced_config(master.clone(), pushed)
                .await
                .unwrap();
            assert_eq!(
                service.current().await.unwrap(),
                (Some(pushed), Some(master.clone()))
            );
            assert_eq!(
                applied.lock().unwrap().last().unwrap()["marker"],
                "master",
                "the engines follow"
            );
            let before = applied.lock().unwrap().len();
            service.apply_synced_config(master, pushed).await.unwrap();
            assert_eq!(applied.lock().unwrap().len(), before, "a redelivery");
        }
    }

    #[tokio::test]
    async fn a_failed_adoption_keeps_the_local_versions() {
        let (service, db, _) = recording_service().await;
        for marker in ["one", "two"] {
            service
                .replace(synced_snapshot(marker, false), &ConfigActor::local(), None)
                .await
                .unwrap();
        }
        db.with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_config BEFORE INSERT ON config_versions
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .map_err(crate::storage::db_err)
        })
        .await
        .unwrap();
        service
            .apply_synced_config(synced_snapshot("master", false), 1)
            .await
            .unwrap_err();
        let (version, snapshot) = service.current().await.unwrap();
        assert_eq!(version, Some(2));
        assert_eq!(snapshot.unwrap()["filtering"]["marker"], "two");
    }

    #[tokio::test]
    async fn a_sub_node_stores_only_what_the_master_pushes() {
        let (service, _db, applied) = recording_service().await;
        let state = crate::AppState::new()
            .with_config_service(Arc::new(service.clone()))
            .with_cluster_role(dnscraft_cluster::Role::SubNode);
        let actor = ConfigActor::local();
        service
            .apply_synced_config(synced_snapshot("master", false), 1)
            .await
            .unwrap();

        let service = state.config_service().unwrap();
        let edit = |snapshot: &mut Value| {
            *snapshot = synced_snapshot("local", false);
            Ok(true)
        };
        for result in [
            service
                .replace(synced_snapshot("local", false), &actor, None)
                .await
                .map(drop),
            service.rollback(1, &actor, None).await.map(drop),
            service.mutate(&actor, "test", None, edit).await.map(drop),
        ] {
            assert_eq!(result.unwrap_err().code(), "control_api.internal");
        }
        assert_eq!(service.current().await.unwrap().0, Some(1));
        assert_eq!(applied.lock().unwrap().len(), 1, "no engine was touched");
    }
}
