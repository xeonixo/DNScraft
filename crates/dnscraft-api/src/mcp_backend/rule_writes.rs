//! Filtering-rule write tools: custom rules, exception proposals,
//! temporary allows, pause/resume and blocked-service toggles.

use dnscraft_filtering::{TempAllow, Verdict};
use dnscraft_mcp::backend::BackendError;
use dnscraft_mcp::dto::{
    AddRuleParams, AddRuleResult, CancelTempAllowParams, CancelTempAllowResult, PauseParams,
    PauseResult, RemoveRuleParams, RemoveRuleResult, ResumeResult, SetBlockedServiceParams,
    SetBlockedServiceResult, TempAllowParams, TempAllowResult,
};
use serde_json::{Value, json};

use crate::config_apply::{ConfigActor, MutationAudit};

use super::ControlMcpBackend;
use super::rules::find_stored_rule;
use super::shared::{backend_error, duration_secs, json_str, rfc3339, stored_time};
use super::snapshot::{
    PROPOSAL_LIFETIME, add_proposal_to_snapshot, add_rule_to_snapshot, canonical_allow_domain,
    duration_error, engine_error, find_proposal, mcp_error, parse_set, prepare_add, prepare_remove,
    protected_for, reject_protected, remove_rule_from_snapshot, resolve_set_for_write, set_mut,
    unknown_set,
};

pub(super) async fn allow_temporarily(
    backend: &ControlMcpBackend,
    params: TempAllowParams,
) -> Result<TempAllowResult, BackendError> {
    let filter = backend.filter_engine()?;
    if let Some(error) = duration_error(
        params.duration.seconds(),
        backend.inner.mcp_config.max_temporary_allow_duration,
    ) {
        return Err(backend_error(error));
    }
    let domain = canonical_allow_domain(&params.domain).map_err(backend_error)?;

    // Hold the config apply lock across the snapshot read, the protected
    // check and the engine mutation, so a concurrent config replace cannot
    // swap the snapshot between the check and the allow (TOCTOU).
    let service = backend.inner.config.as_ref();
    let _guard = match service {
        Some(service) => Some(service.apply_guard().await),
        None => None,
    };
    let snapshot = match service {
        Some(service) => {
            service
                .current()
                .await
                .map_err(|e| BackendError::Internal {
                    message: e.code().to_owned(),
                })?
                .1
        }
        None => None,
    };
    let set = resolve_set_for_write(snapshot.as_ref(), params.filter_set_id.as_deref())
        .map_err(backend_error)?;
    let protected = backend.protected(snapshot.as_ref())?;
    reject_protected(&protected, domain.as_str(), params.include_subdomains)
        .map_err(backend_error)?;

    let now = backend.inner.clock.now();
    let until = now + duration_secs(params.duration);
    let rule = TempAllow {
        domain: domain.clone(),
        include_subdomains: params.include_subdomains,
        until,
        created_at: now,
    };
    filter
        .allow_temporarily(&set, rule)
        .map_err(|err| backend_error(engine_error(err, set.as_str())))?;

    // Confirm the overlay is visible to match_name before reporting success.
    let verified = filter
        .match_name(&set, &domain, 1, backend.inner.clock.now())
        .map_err(|err| backend_error(engine_error(err, set.as_str())))?;
    if matches!(verified, Verdict::Blocked(_)) {
        return Err(backend_error(mcp_error(
            "control_api.internal",
            json!({
                "reason": "temporary_allow_not_effective",
                "domain": domain.as_str(),
                "filter_set_id": set.as_str(),
            }),
        )));
    }

    backend.inner.broadcast_runtime_command(
        "temporary_allow",
        &json!({
            "filter_set_id": set.as_str(),
            "domain": domain.as_str(),
            "include_subdomains": params.include_subdomains,
            "expires_at": rfc3339(until),
        }),
    );
    Ok(TempAllowResult {
        created_at: rfc3339(now),
        expires_at: rfc3339(until),
        filter_set_id: set.as_str().to_owned(),
    })
}

pub(super) async fn add_custom_rule(
    backend: &ControlMcpBackend,
    params: AddRuleParams,
) -> Result<AddRuleResult, BackendError> {
    let service = backend.config_service()?;
    let actor = ConfigActor::new(params.token_id.clone(), "token");
    let failure_after = json!({
        "domain": params.domain.clone(),
        "include_subdomains": params.include_subdomains,
        "filter_set_id": params.filter_set_id.clone(),
        "reason": params.reason.clone(),
    });

    // Everything before the mutation is validated up front so its failure
    // can be audited; the mutation closure then only depends on the locked
    // snapshot (protected coverage + cap).
    let (set, domain, rule_text, lifetime) =
        match prepare_add(&params, backend.inner.mcp_config.max_block_rule_lifetime) {
            Ok(prepared) => prepared,
            Err(err) => {
                service
                    .record_action(
                        &actor,
                        "mcp.add_rule",
                        None,
                        Some(&failure_after),
                        Some(err.code()),
                    )
                    .await;
                return Err(backend_error(err));
            }
        };
    let now = backend.inner.clock.now();
    let expires_at = now + lifetime;
    let created_secs = dnscraft_common::clock::unix_seconds(now);
    let expires_secs = dnscraft_common::clock::unix_seconds(expires_at);
    let rule_id = crate::query_log::new_id().map_err(backend_error)?;
    let cap = backend.inner.mcp_config.max_custom_rules_per_set as usize;
    let include = params.include_subdomains;
    let token_id = params.token_id.clone();
    let reason = params.reason.clone();
    let issuer = backend.inner.oidc_issuer.clone();
    let extra = backend.inner.mcp_config.protected_domains.clone();
    let rule_id_for_audit = rule_id.clone();
    let rule_text_for_audit = rule_text.clone();
    let set_str = set.as_str().to_owned();
    let set_for_audit = set_str.clone();
    let domain_for_audit = domain.as_str().to_owned();
    let created_for_audit = rfc3339(now);
    let expires_for_audit = rfc3339(expires_at);

    let version = service
        .mutate_audited(
            &actor,
            "mcp.add_rule",
            None,
            Some(failure_after),
            move |snapshot| {
                let protected = protected_for(Some(snapshot), issuer.as_deref(), extra)?;
                reject_protected(&protected, domain.as_str(), include)?;
                add_rule_to_snapshot(
                    snapshot,
                    &set,
                    &domain,
                    include,
                    &rule_id_for_audit,
                    created_secs,
                    expires_secs,
                    &token_id,
                    cap,
                    now,
                )?;
                Ok(Some(MutationAudit {
                    before: None,
                    after: json!({
                        "domain": domain_for_audit,
                        "include_subdomains": include,
                        "filter_set_id": set_for_audit,
                        "reason": reason,
                        "rule_text": rule_text_for_audit,
                        "rule_id": rule_id_for_audit,
                        "created_at": created_for_audit,
                        "expires_at": expires_for_audit,
                        "config_version": Value::Null,
                    }),
                }))
            },
        )
        .await
        .map_err(backend_error)?;
    let version = version
        .and_then(|version| u64::try_from(version).ok())
        .ok_or_else(|| BackendError::Internal {
            message: "custom-rule mutation stored no config version".into(),
        })?;
    Ok(AddRuleResult {
        rule_id,
        rule_text,
        filter_set_id: set_str,
        created_at: rfc3339(now),
        expires_at: rfc3339(expires_at),
        config_version: Some(version),
    })
}

pub(super) async fn propose_exception(
    backend: &ControlMcpBackend,
    params: dnscraft_mcp::dto::ProposeExceptionParams,
) -> Result<dnscraft_mcp::dto::ProposeExceptionResult, BackendError> {
    let service = backend.config_service()?;
    let actor = ConfigActor::new(params.token_id.clone(), "token");
    let failure_after = json!({
        "domain": params.domain.clone(),
        "include_subdomains": params.include_subdomains,
        "filter_set_id": params.filter_set_id.clone(),
        "reason": params.reason.clone(),
    });
    let prepared = parse_set(params.filter_set_id.as_deref())
        .and_then(|set| canonical_allow_domain(&params.domain).map(|domain| (set, domain)));
    let (set, domain) = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            service
                .record_action(
                    &actor,
                    "mcp.propose_exception",
                    None,
                    Some(&failure_after),
                    Some(err.code()),
                )
                .await;
            return Err(backend_error(err));
        }
    };
    let now = backend.inner.clock.now();
    let expires_at = now + PROPOSAL_LIFETIME;
    let created_secs = dnscraft_common::clock::unix_seconds(now);
    let expires_secs = dnscraft_common::clock::unix_seconds(expires_at);
    let proposal_id = crate::query_log::new_id().map_err(backend_error)?;
    let include = params.include_subdomains;
    let issuer = backend.inner.oidc_issuer.clone();
    let extra = backend.inner.mcp_config.protected_domains.clone();
    let (set_for_mutation, domain_for_mutation) = (set.clone(), domain.clone());
    let (id_for_mutation, reason, token_id) = (
        proposal_id.clone(),
        params.reason.clone(),
        params.token_id.clone(),
    );
    let after = json!({
        "proposal_id": proposal_id,
        "domain": domain.as_str(),
        "include_subdomains": include,
        "filter_set_id": set.as_str(),
        "reason": params.reason,
        "created_at": rfc3339(now),
        "expires_at": rfc3339(expires_at),
    });

    let version = service
        .mutate_audited(
            &actor,
            "mcp.propose_exception",
            None,
            Some(failure_after),
            move |snapshot| {
                let protected = protected_for(Some(snapshot), issuer.as_deref(), extra)?;
                reject_protected(&protected, domain_for_mutation.as_str(), include)?;
                let added = add_proposal_to_snapshot(
                    snapshot,
                    &set_for_mutation,
                    &domain_for_mutation,
                    include,
                    &reason,
                    &id_for_mutation,
                    created_secs,
                    expires_secs,
                    &token_id,
                    now,
                )?;
                Ok(added.then_some(MutationAudit {
                    before: None,
                    after,
                }))
            },
        )
        .await
        .map_err(backend_error)?;
    if version.is_some() {
        return Ok(dnscraft_mcp::dto::ProposeExceptionResult {
            proposal_id,
            filter_set_id: set.as_str().to_owned(),
            created_at: rfc3339(now),
            expires_at: rfc3339(expires_at),
        });
    }
    // The same name was already pending: report that proposal.
    let existing = backend
        .current_snapshot()
        .await?
        .and_then(|snapshot| find_proposal(&snapshot, &set, &domain, include, now))
        .ok_or_else(|| BackendError::Internal {
            message: "pending proposal vanished".into(),
        })?;
    let time = |key: &str| {
        existing
            .get(key)
            .and_then(stored_time)
            .map(rfc3339)
            .unwrap_or_default()
    };
    Ok(dnscraft_mcp::dto::ProposeExceptionResult {
        proposal_id: json_str(&existing, "id"),
        filter_set_id: set.as_str().to_owned(),
        created_at: time("created_at"),
        expires_at: time("expires_at"),
    })
}

pub(super) async fn remove_custom_rule(
    backend: &ControlMcpBackend,
    params: RemoveRuleParams,
) -> Result<RemoveRuleResult, BackendError> {
    let service = backend.config_service()?;
    let actor = ConfigActor::new(params.token_id.clone(), "token");
    let failure_after = json!({
        "domain": params.domain.clone(),
        "filter_set_id": params.filter_set_id.clone(),
        "removed": false,
        "config_version": Value::Null,
    });
    let (set, domain) = match prepare_remove(&params) {
        Ok(prepared) => prepared,
        Err(err) => {
            service
                .record_action(
                    &actor,
                    "mcp.remove_rule",
                    None,
                    Some(&failure_after),
                    Some(err.code()),
                )
                .await;
            return Err(backend_error(err));
        }
    };
    let set_str = set.as_str().to_owned();
    let issuer = backend.inner.oidc_issuer.clone();
    let extra = backend.inner.mcp_config.protected_domains.clone();
    let version = service
        .mutate_audited(
            &actor,
            "mcp.remove_rule",
            None,
            Some(failure_after),
            move |snapshot| {
                let protected = protected_for(Some(snapshot), issuer.as_deref(), extra)?;
                let stored = find_stored_rule(snapshot, &set, &domain)?;
                let before = stored.map(|rule| {
                    json!({
                        "domain": rule
                            .get("domain")
                            .and_then(Value::as_str)
                            .unwrap_or(domain.as_str()),
                        "include_subdomains": rule
                            .get("include_subdomains")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        "filter_set_id": set.as_str(),
                        "rule_id": rule.get("id").and_then(Value::as_str).unwrap_or_default(),
                    })
                });
                let removed = remove_rule_from_snapshot(snapshot, &set, &domain, &protected)?;
                if !removed {
                    return Ok(None);
                }
                let rule_id = before
                    .as_ref()
                    .and_then(|before| before.get("rule_id"))
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok(Some(MutationAudit {
                    before,
                    after: json!({
                        "domain": domain.as_str(),
                        "filter_set_id": set.as_str(),
                        "removed": true,
                        "rule_id": rule_id,
                        "config_version": Value::Null,
                    }),
                }))
            },
        )
        .await
        .map_err(backend_error)?;
    let removed = version.is_some();
    let config_version = version
        .map(|version| {
            u64::try_from(version).map_err(|_| BackendError::Internal {
                message: "negative config version".into(),
            })
        })
        .transpose()?;
    Ok(RemoveRuleResult {
        removed,
        filter_set_id: set_str,
        config_version,
    })
}

pub(super) async fn pause_filter_set(
    backend: &ControlMcpBackend,
    params: PauseParams,
) -> Result<PauseResult, BackendError> {
    if let Some(error) = duration_error(
        params.duration.seconds(),
        backend.inner.mcp_config.max_pause_duration,
    ) {
        return Err(backend_error(error));
    }
    let set = parse_set(params.filter_set_id.as_deref()).map_err(backend_error)?;
    let until = backend.inner.clock.now() + duration_secs(params.duration);
    backend
        .filter_engine()?
        .set_paused_until(&set, Some(until))
        .map_err(|err| backend_error(engine_error(err, set.as_str())))?;
    backend.inner.broadcast_runtime_command(
        "pause",
        &json!({
            "filter_set_id": set.as_str(),
            "expires_at": rfc3339(until),
        }),
    );
    Ok(PauseResult {
        filter_set_id: set.as_str().to_owned(),
        paused_until: rfc3339(until),
    })
}

pub(super) async fn resume_filter_set(
    backend: &ControlMcpBackend,
    filter_set_id: Option<&str>,
) -> Result<ResumeResult, BackendError> {
    let set = parse_set(filter_set_id).map_err(backend_error)?;
    let filter = backend.filter_engine()?;
    let was = filter.paused_until(&set).map(rfc3339);
    filter
        .set_paused_until(&set, None)
        .map_err(|err| backend_error(engine_error(err, set.as_str())))?;
    backend
        .inner
        .broadcast_runtime_command("resume", &json!({ "filter_set_id": set.as_str() }));
    Ok(ResumeResult {
        filter_set_id: set.as_str().to_owned(),
        resumed: was.is_some(),
        was_paused_until: was,
    })
}

pub(super) async fn cancel_temporary_allow(
    backend: &ControlMcpBackend,
    params: CancelTempAllowParams,
) -> Result<CancelTempAllowResult, BackendError> {
    let filter = backend.filter_engine()?;
    let domain = canonical_allow_domain(&params.domain).map_err(backend_error)?;
    let snapshot = backend.current_snapshot().await?;
    let set = resolve_set_for_write(snapshot.as_ref(), params.filter_set_id.as_deref())
        .map_err(backend_error)?;
    let removed = filter
        .remove_temporary_allow(&set, &domain)
        .map_err(|err| backend_error(engine_error(err, set.as_str())))?;
    backend.inner.broadcast_runtime_command(
        "remove_temporary_allow",
        &json!({
            "filter_set_id": set.as_str(),
            "domain": domain.as_str(),
        }),
    );
    Ok(CancelTempAllowResult {
        removed,
        filter_set_id: set.as_str().to_owned(),
    })
}

pub(super) async fn set_blocked_service(
    backend: &ControlMcpBackend,
    params: SetBlockedServiceParams,
) -> Result<SetBlockedServiceResult, BackendError> {
    let service = backend.config_service()?;
    // Same check as PUT /api/v1/filtering/services/{id}: only catalog ids.
    let catalog = backend
        .inner
        .service_catalog
        .as_ref()
        .and_then(|provider| provider.catalog())
        .ok_or_else(|| BackendError::Coded {
            code: "filtering.catalog.unavailable".into(),
            params: None,
        })?;
    if catalog.get(&params.service_id).is_none() {
        return Err(BackendError::Coded {
            code: "filtering.service.unknown".into(),
            params: None,
        });
    }
    let snapshot = backend.current_snapshot().await?;
    let set = resolve_set_for_write(snapshot.as_ref(), params.filter_set_id.as_deref())
        .map_err(backend_error)?;
    let set_id = set.as_str().to_owned();
    let set_for_mut = set_id.clone();
    let service_id = params.service_id.clone();
    let enabled = params.enabled;
    let actor = ConfigActor::new(params.token_id.clone(), "token");
    let version = service
        .mutate(&actor, "mcp.set_blocked_service", None, move |snapshot| {
            let set = set_mut(snapshot, &set_for_mut).ok_or_else(|| unknown_set(&set_for_mut))?;
            let list = set
                .as_object_mut()
                .ok_or_else(|| {
                    mcp_error(
                        "filtering.config.invalid",
                        json!({ "reason": "set not object" }),
                    )
                })?
                .entry("services")
                .or_insert_with(|| json!([]));
            let list = list.as_array_mut().ok_or_else(|| {
                mcp_error(
                    "filtering.config.invalid",
                    json!({ "reason": "services not array" }),
                )
            })?;
            list.retain(|id| id.as_str() != Some(service_id.as_str()));
            if enabled {
                list.push(json!(service_id));
            }
            Ok(true)
        })
        .await
        .map_err(backend_error)?;
    Ok(SetBlockedServiceResult {
        service_id: params.service_id,
        filter_set_id: set_id,
        enabled: params.enabled,
        config_version: version.map(|v| v as u64),
    })
}
