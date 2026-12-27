# API Reference (Explorer)

Every API function DNScraft exposes, in one place. Covers the two surfaces the
control plane offers: the **REST control API** (`/api/v1`, implemented in
`crates/dnscraft-api`) and the **MCP tool API** (39 tools implemented in
`crates/dnscraft-mcp`, mounted under `/mcp/v1` when
`[control_api.mcp] enabled = true`).

Source of truth is the code, not this file: route assembly lives in
[`crates/dnscraft-api/src/api/router.rs`](../crates/dnscraft-api/src/api/router.rs)
and RBAC in
[`crates/dnscraft-api/src/api/auth/roles.rs`](../crates/dnscraft-api/src/api/auth/roles.rs);
MCP tools are registered in
[`crates/dnscraft-mcp/src/tools/`](../crates/dnscraft-mcp/src/tools/). The formal
specs are [`SPEC-control-api.md`](SPEC-control-api.md) and
[`SPEC-mcp.md`](SPEC-mcp.md).

## Conventions

- All REST routes are under `/api/v1`; `/healthz` and `/readyz` sit at the root.
- Responses are JSON. Success envelope `{ "data": … }`, error envelope
  `{ "error": { "code": "area.reason", "params": … } }`. Error codes are
  locale-neutral.
- Timestamps are UTC RFC 3339. IDs are strings (UUIDs canonical RFC 4122).
- Pagination: `limit` (default 50, max 500) + `offset`, with `next_offset` /
  `has_more` in the response.
- Concurrency control on mutating config: optional `If-Match: <version>` header;
  mismatch returns `409 control_api.config.version`.
- Body limit: 1 MiB (`413 control_api.payload_too_large`).
- Rate limits (per source IP and per principal): reads `100/s` burst `200`,
  writes `20/s` burst `40`, auth `10/s` burst `20`; exceeded →
  `429 control_api.rate_limited`.

## Roles

Bearer tokens carry one of four fixed scopes; cookie sessions map to
`viewer`/`admin`.

| Scope | Family | Grants |
|---|---|---|
| `viewer` | `/api/v1` | operational reads only (query-log, stats) |
| `admin` | `/api/v1` | all reads + writes |
| `mcp:read` | `/mcp/v1` | read tools |
| `mcp:write` | `/mcp/v1` | read + write tools |

A scope used on the wrong family → `403 control_api.auth.invalid_scope`; a role
missing the permission → `403 control_api.auth.insufficient_scope`; missing /
invalid credential → `401 control_api.auth.unauthenticated`.

**Configuration-family reads are admin-only.** `/config`, `/policy`, `/clients`,
`/cluster`, `/filter-sets`, `/filter-lists`, `/listeners` and `/tls` require `admin` even for
`GET`, because they expose network topology, filter rules and TLS settings.
**Exception:** `GET /api/v1/domain-zones` and `GET …/domain-zones/{zone_id}/records`
are viewer-readable (public Split-DNS side; no config secrets). `GET /api/v1/tls/status`, `POST /api/v1/policy/test-query` and `POST /api/v1/filtering/explain-block` are viewer-readable too.

## REST endpoints — implemented

### Liveness / readiness (public)

| Method | Path | Summary |
|---|---|---|
| GET | `/healthz` | Liveness only. `{ "ok": true }` |
| GET | `/readyz` | Readiness aggregates module state. `503 control_api.not_ready` with the failing `modules` when not ready. |

### Metrics (viewer/admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/metrics` | Prometheus text exposition of process counters (`dnscraft_up`, resolver, filter, listener, query-log dropped). Missing engines omit their families. `401` without a viewer/admin session or bearer token. |

### Status (public)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/status` | Build `version`, `ready` and `modules_not_ready` (names), TLS mode (`self_signed`/`acme`/`manual`), leaf fingerprint, and `warnings` (`control_api.tls.self_signed` while self-signed). TLS fields omitted in reverse-proxy mode. |

### Config (admin)

The snapshot section `control_api_settings` holds runtime keys written through
`PUT /api/v1/config` (validated; unknown keys → `control_api.config.invalid`):
`update_check` (bool), `web_access` (`public_enabled`, optional `allowed_cidrs`),
`backups` (`enabled`, `retention_count`),
`query_log` (`retention_days` 1..=3650, `ip_truncate`, `stdout_queries` bool),
`mcp` (boolean `enabled`, `write_tools_enabled`, `legacy_session_mode`; applied
over the TOML at startup, restart required) and `oidc` (`admin_group`,
`groups_claim`, `token_skew_seconds` 5..=300).
Secrets, accounts and bind settings are never in the snapshot.
`notifications` is the webhook section described below.

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/config` | Current `version` + stored snapshot (secrets redacted). |
| PUT | `/api/v1/config` | Validate + atomic replace of the whole config. `mcp_rules` are carried over when omitted, `[]` deletes them, an unknown field is `control_api.config.invalid`. Returns the new `version`. |
| POST | `/api/v1/config/validate` | Dry run of `PUT /config`: returns `valid`, `errors`, `diff`; HTTP 200 even when invalid. No version bump, no audit row. |
| GET | `/api/v1/config/versions` | Previous versions, newest first, paginated (`created_at` is RFC 3339). |
| POST | `/api/v1/config/versions/{version}/rollback` | Restore a stored version. `control_api.config.unknown_version` if absent. |

### Policy (admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/policy/views` | List views. |
| GET / PUT / POST / DELETE | `/api/v1/policy/views/{id}` | Read / create-or-replace / delete one view. A view carries `subnets`, `nodes` (empty = every node; the default view must be empty) and `profile`. Deleting a view that a Client ID is pinned to: `policy.config.invalid` with `params` `{ "reason": "view_in_use", "view": "<id>", "client_ids": ["…"] }`; clear the pins first. |
| GET | `/api/v1/policy/records` | Local records: one global name space. Each entry has `name`, `type` (A, AAAA, CNAME, TXT, SRV, MX, PTR), `ttl`, `rdata`, optional `comment`/`tags`, and per-view `overrides`. `rdata` and most overrides are one presentation string or a list (e.g. `192.0.2.10` or `["192.0.2.10", "192.0.2.11"]`). Compact overrides: `""` = NODATA, `"@public"` = public resolution; a missing key inherits `rdata`. CNAME hairpin overrides use structured `{ "mode": "addresses", "a": [...], "aaaa": [...] }` (clients must tolerate unknown override objects). Several local values are one RRset for address, TXT, MX and SRV. Several CNAME targets rotate, one per answer, and stay local — a public provider stores one CNAME. |
| PUT / POST | `/api/v1/policy/records` | Create or replace `{ "name", "type", "ttl"?, "rdata", "overrides"?, "comment"?, "tags"? }`. Override values accept compact strings/lists or structured `{ "mode": "data"|"public"|"no_answer"|"addresses", … }`. `addresses` only on CNAME with ≥1 IP; unknown view ids → `policy.config.invalid`. One entry per name and type; empty string overrides mean NODATA for that view. |
| DELETE | `/api/v1/policy/records` | Remove the record with body `{ "name", "type" }`. `control_api.not_found` if absent. |
| GET | `/api/v1/policy/client-ids` | DoH/DoT Client-ID registry. Returns `{ "client_ids": [ { "id", "label", "device", "view" } ] }` in stored order; bare-string entries show `label`, `device` and `view` as `null`. Admission only; a `view` pin is the only way a Client ID selects a view (see below). |
| POST | `/api/v1/policy/client-ids` | Register `{ "id", "label"?, "device"?, "view"? }` (`id` matches `[a-z0-9-]{1,63}`; `view` is an existing view id). Returns `{ "version", "client_id": "<id>" }`. Duplicate id: `policy.config.invalid`. Duplicate or malformed label/device: `policy.config.invalid` with `params.field` set to `label` or `device`. Unknown view: `policy.config.invalid` with `params.field = "view"`. |
| PUT | `/api/v1/policy/client-ids/{id}` | Update `{ "label"?, "device"?, "view"? }`: absent fields are unchanged, `null` clears, blank after trimming clears. `view` must name an existing view (`params.field = "view"` otherwise). The id never changes. Returns `{ "version", "client_id": { "id", "label", "device", "view" } }`. Unknown id: `control_api.not_found`. Unknown keys (including `id`): `policy.config.invalid`. |
| DELETE | `/api/v1/policy/client-ids/{id}` | Revoke a Client ID. `control_api.not_found` if absent. |

Client-ID view pin: `view` is the Netzbereich a Client ID is pinned to. The pin
applies only when the source IP matches no subnet (a subnet always wins) and the
view is valid on the request's node; otherwise the default view applies. Stored as
`"view": "<view id>"` in the entry object.

Client-ID rules: `label` is trimmed, 1 to 64 characters, no control characters,
unique case-insensitively among Client IDs (`policy.config.invalid`,
`params.field = "label"`). `device` is a free-text reference to a client-directory
entry, trimmed, at most 128 characters, no control characters. A blank label or
device is stored as absent. An entry without label, device or view is stored as the bare
string `"<id>"`, so snapshots written before labels existed stay unchanged.
| GET / PUT / POST / DELETE | `/api/v1/policy/profiles/{id}` | Profile CRUD. `policy.config.unknown_filter_set` on bad references. |
| GET / PUT / POST / DELETE | `/api/v1/policy/pause` | Global/per-profile pause state (singleton). |

### Clients (admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/clients/manual` | Manual IP/CIDR/domain entries. |
| POST / PUT / DELETE | `/api/v1/clients/manual` | Add / create-or-replace / delete (body `{ "name": … }`) a manual entry. |
| GET | `/api/v1/clients` | Manual entries + the synced directory (`id`, `name`, `dns_label`, `local_domain`, `source`, `ips`, `macs`, `vlan`, `online`, `last_seen`). `last_seen` is an RFC 3339 UTC string from UniFi when known; manuals may omit it. Wired via the binary's `EngineDirectory` adapter. |
| POST | `/api/v1/clients/sync` | Trigger a UniFi sync on the profile `sync_owner` for this node; returns `generation`, `rebuilt`, `client_count`, `ip_conflicts`. `clients.sync.not_configured` without an adapter; `clients.sync.not_owner` when this node is bound but not the owner. |
| GET | `/api/v1/clients/unifi` | UniFi profiles, bindings, and per-profile `has_api_key` (never the key). |
| PUT | `/api/v1/clients/unifi-profiles/{id}/api-key` | Write-only API key body `{ "api_key": "…" \| null }` (omit field = keep, `null` = clear). |

### Filtering (admin)

| Method | Path | Summary |
|---|---|---|
| GET / POST / PUT / DELETE | `/api/v1/filter-sets` | Filter-set CRUD (`id`, `name`, `lists`, `custom_rules`, `services`, `block_mode`, `mcp_rules`). Pauses are runtime state, not a field here. |
| GET / POST / PUT / DELETE | `/api/v1/filter-lists` | Filter-list CRUD (URL list sources). A local `file` source must be a relative path without `..`; otherwise the list route returns `filter_store.invalid_source`. `GET` adds a `status` object per list when the filter engine is attached and has status for that id: `rules_parsed`, `rules_skipped`, `unique_contribution`, `last_success`, `last_attempt` (RFC 3339 or null), `error_code`, `http_status`. Lists without status (disabled, never fetched) have no `status` key. |

### Listeners (admin)

| Method | Path | Summary |
|---|---|---|
| GET / POST / PUT / DELETE | `/api/v1/listeners` | Listener CRUD (`id`, `protocol`, `address`, `exposure`, `h3`, optional `nodes[]`). Empty `nodes` = every cluster node. Forwards `listeners.config.*`. |

### TLS (admin)

| Method | Path | Summary |
|---|---|---|
| GET / PUT / POST / DELETE | `/api/v1/tls` | TLS config singleton (`public_domain`, `extra_sans`, `key_type`, `renew_before`, `expiry_warn`, `acme`, `cloudflare`, `dyndns`). The Cloudflare API token is not part of this body; set it with `PUT /api/v1/tls/cloudflare-token`. |
| GET | `/api/v1/tls/status` | Viewer or admin. Operational TLS state: mode, expiry, fingerprint. |
| PUT | `/api/v1/tls/cloudflare-token` | Admin only. Write-only Cloudflare API token. Never returned. |
| GET / PUT | `/api/v1/tls/certificate` | Admin only. Read the certificate as a fullchain PEM envelope / upload a manual certificate. |
| POST | `/api/v1/tls/renew`, `/revoke`, `/rotate`, `/preflight`, `/dyndns` | Admin only. Engine actions. `revoke` requires a reason. Each is audited. |
| GET | `/api/v1/tls/records`, `/account`, `/order`, `/audit` | Admin only. Read-only engine reports: records, ACME account, order, TLS audit. |

### Domain-Zonen (viewer reads; admin writes)

Split-DNS Namen public side: attached Cloudflare zones and their DNS records
(UI: `/names` → Öffentlich + «Öffentliche Zonen anbinden»). Uses the shared TLS
Cloudflare token (`PUT /api/v1/tls/cloudflare-token`); the token is never
returned. Without a TLS engine → `control_api.not_ready`. Record mutations hold
the same Cloudflare `write_guard` as ACME/DynDNS. Attach/detach updates
`dns_provider.zones` only — never creates or deletes a Cloudflare zone.
DNScraft proxies Zone DNS:Edit; Cloudflare stays authoritative
([SPEC.md](SPEC.md) Non-goals).

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/domain-zones` | Attached zones (`public_domain` + `dns_provider.zones`) plus `has_cloudflare_token`. Optional `?discover=1` (admin only) adds `discoverable` from Cloudflare `list_zones`. Discover without a token → `tls.secret.missing` (UI CTA to `/tls`). Insufficient scope on `?discover=1` → `control_api.auth.insufficient_scope`. |
| GET | `/api/v1/domain-zones/{zone_id}/records` | Paginated records for an attached zone. Query: `page` (default 1), `per_page` (default 50, max 100), `name_substr`. Missing token → `tls.secret.missing`; unknown/unattached `zone_id` → `control_api.not_found`; Cloudflare failures → `tls.cloudflare.*`. |
| POST | `/api/v1/domain-zones/{zone_id}/records` | Create a DNS record (admin). Body: `name`, `type` (`A`/`AAAA`/`CNAME`/`TXT`/`MX`/`SRV`), `content`, optional `ttl` (1=auto or 60–86400), `proxied`, and for MX/SRV `priority` / `weight` / `port`. Invalid body → `control_api.config.invalid`. |
| PUT | `/api/v1/domain-zones/{zone_id}/records` | Update a DNS record by `id` (admin). Same fields as create plus required `id`. |
| DELETE | `/api/v1/domain-zones/{zone_id}/records` | Delete a DNS record (admin). Body: `{ "id": "…" }`. Does not delete the Cloudflare zone. |
| POST | `/api/v1/domain-zones/attach` | Attach an apex into `dns_provider.zones` (admin). Body: `{ "name": "example.org", "zone_id"? }`. Resolves `zone_id` via Cloudflare when omitted. Does not create a Cloudflare zone. Bad apex / provider → `tls.config.invalid` / `tls.cloudflare.zone`. |
| DELETE | `/api/v1/domain-zones/attach/{apex}` | Detach an apex from `dns_provider.zones` (admin). Does **not** delete the Cloudflare zone. Cannot detach `public_domain` (`tls.config.invalid` or `control_api.not_found`). |

Attached zone object: `id?`, `name`, `status?`, `name_servers`, `source`
(`public_domain` \| `dns_provider`). Record object: `id`, `name`, `record_type`,
`content`, `ttl`, `proxied`. Records list response also echoes `page`, `per_page`,
`total_count`, `total_pages`.

### Query log (viewer/admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/query-log` | Filtered, ordered, paginated search. |
| GET | `/api/v1/query-log/{id}` | One record with the full decision record ("why blocked?"). |
| GET | `/api/v1/query-log/export.ndjson` | NDJSON stream of the current filter. |
| GET | `/api/v1/query-log/export.csv` | CSV export of the current filter. |

Query-log query parameters: `from`, `to`, `node_id`, `subnet`, `client_id`,
`client_name_substr`, `device_id`, `domain`, `domain_substr`, `protocol`,
`query_type`, `view_id`, `profile_id`, `status` (`allowed`/`blocked`/
`dnssec_bogus`/`servfail`/`cache`), `only_blocked`, `only_with_clients`,
`order_by`, `order`, `limit`, `offset`. Malformed values →
`control_api.query_log.invalid`. List envelope: `{ queries, has_more,
next_offset, total, timed_out, query_log_dropped, query_log_stream_dropped }`.
`total` is capped at 10,000 and is `null` when its short count
budget ran out. A search that hits its 8 s deadline returns the rows found so far with
`timed_out: true`, `has_more: false` and `next_offset: null`; `timed_out` is
`false` otherwise. At most three list/export reads run at once; a request
that cannot get a slot in time gets an empty page with `timed_out: true`.
Stored records include an explicit `status` field.

Record `client` object (`null` when no client applies): `{ "id", "display_name",
"source", "macs", "vlan_id", "vlan_name", "local_domain" }`, always this field set.
`source` is `"manual"` or `"unifi"` for a directory client, or `"client_id"` when the
name comes from a registered Client-ID label: `id` is the Client ID, `macs` is `[]`
and `vlan_id`, `vlan_name`, `local_domain` are `null`. The stored `client_name`
column (used by `client_name_substr` and `order_by=client`) holds the same display
name. Name precedence: directory client matched by source IP → label of the
registered Client ID on the request → none. `POST /api/v1/policy/test-query` returns
the label in `decision.client` (the dry run has no directory lookup).

### Stats (viewer/admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/stats/overview` | Dashboard aggregate: totals, `by_*` breakdowns, `active_clients`, `query_log_dropped`, `query_log_stream_dropped`, `filter_hits`, `response_time_ms: { p50, p95 }` (ms from raw timings; `null` in rollup mode). `source` is `raw` or `rollup`. |
| GET | `/api/v1/stats/top_clients` | Top clients by queries/blocked. |
| GET | `/api/v1/stats/top_domains` | Top domains. |
| GET | `/api/v1/stats/top_blocked_domains` | Top domains by blocked count. |
| GET | `/api/v1/stats/timeseries` | Buckets `{ bucket_start, total, blocked }` for `bucket=hour\|day`. |
| GET | `/api/v1/stats/cache` | Cache hit ratio. |
| GET | `/api/v1/stats/domains/{name}?days=7\|30` | One domain over the raw query log: `counts`, `first_seen`/`last_seen` (retention bounded), `daily`, `top_clients` (max 10), `last_decision`. `control_api.not_found` when unseen, `control_api.stats.invalid_domain` for a bad name or `days`. |
| GET | `/api/v1/filtering/pause` | Runtime pause state for a filter set (`filter_set_id`); `{ filter_set_id, paused_until }`. |
| GET | `/api/v1/web-access` | Admin. `{ "public_enabled", "allowed_cidrs" }`. `allowed_cidrs` is a string array; empty or absent means public sources are not further restricted. |
| PUT | `/api/v1/web-access` | Admin. `{ "public_enabled", "allowed_cidrs"? }`. Enabling refuses while bootstrap auth remains (`control_api.web_access.bootstrap_auth`). A non-empty `allowed_cidrs` admits a public source only when its address is inside one CIDR; private sources stay allowed. Invalid CIDR → `control_api.config.invalid`. Applied live. |

Stats query parameters: `from`, `to`, `node_id`, `profile_id` (exact filters), `limit`, `by`, `bucket` (timeseries only).

### Resolver (viewer/admin read, admin write)

| Method | Path | Role | Summary |
|---|---|---|---|
| GET | `/api/v1/resolver/upstreams` | viewer/admin | Passive upstream health (`up`/`degraded`/`down`/`unknown`) over a 5 min window. |
| POST | `/api/v1/resolver/cache/flush` | admin | Flush the whole cache (`{}`) or one domain and its subtree (`{"domain": "…"}`). Audited; returns `evicted`. |

### Query log live stream (viewer/admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/query-log/stream` | Server-Sent Events, live only (no replay). Same filter parameters as the list; `limit`, `offset` and `order` are ignored. `event: row` carries the stored record; `event: lagged` with `{"dropped": n}` when the subscriber fell behind a 512-event queue; `: ping` every 15 s; closes after 30 min without a row. Limits: 4 streams per principal and 32 per node, else `control_api.query_log.stream_limit` (429). Rows are node-local. |

### Filtering services (viewer/admin read, admin write)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/filtering/services?locale=en` | Blocked-services catalog with `enabled` per filter set. `available: false` when no catalog is loaded. Icons are not returned (no sanitizer yet). |
| PUT | `/api/v1/filtering/services/{service_id}` | Body `{ "filter_set_id", "enabled" }`; edits the set's `services` list as a versioned config write. Errors: `filtering.catalog.unavailable`, `filtering.service.unknown`, `filtering.service.invalid`, 404 for an unknown set. |
| POST | `/api/v1/filtering/temporary-allows` | Admin. Body `{ "domain", "include_subdomains", "duration": "PT5M"\|"PT15M"\|"PT1H", "filter_set_id", "reason"? }`. |
| DELETE | `/api/v1/filtering/temporary-allows` | Admin. `domain` and optional `filter_set_id` from the JSON body or the query string (body wins). `{ "removed": true, "domain", "filter_set_id" }`. Nothing removed → `control_api.not_found`. Missing `domain` → `mcp.invalid_input`. |
| POST | `/api/v1/filtering/explain-block` | Viewer or admin. Dry run: why a domain is blocked for a profile. No live query. |
| POST | `/api/v1/policy/test-query` | Viewer or admin. Dry run of a DNS query through the policy engine as a client. Not logged, not cached. |
| GET | `/api/v1/filtering/mcp-rules` | Viewer or admin. MCP-managed rules, active temporary allows and active pauses. |
| POST / DELETE | `/api/v1/filtering/custom-rules` | Admin only. Add or remove a custom rule. |
| GET | `/api/v1/filtering/mcp-proposals` | Viewer or admin. Live exception proposals of every filter set. |
| POST | `/api/v1/filtering/mcp-proposals/{id}/confirm` | Admin only. Owner confirms a proposed exception. |
| POST | `/api/v1/filtering/mcp-proposals/{id}/reject` | Admin only. Owner rejects a proposed exception. |
| POST | `/api/v1/filtering/pause` | Admin only. Pause a filter set. GET of the same path is in the Stats table. |
| POST | `/api/v1/filtering/resume` | Admin only. Resume a paused filter set. |

### Notifications (viewer/admin read, admin write)

Webhook channels only (v1). The `notifications` config section holds
`allowed_hosts` (empty rejects every host), `allow_private_destinations`
(default false) and `channels[]` (`id`, `type: webhook`, `enabled`, HTTPS `url`,
`events` from the catalog). The full channel URL is a secret (it may embed a token):
it is write-only, kept outside the config snapshot, and the snapshot holds only
`host`. A `url` string on PUT sets it; omitting `url` keeps the stored one for an
existing channel. `secret` (bearer token) is write-only too: a string sets it,
`null` clears it, an omitted key keeps it. Responses never contain the URL,
query, userinfo or secret.

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/notifications` | Channels with `has_secret`, `allowed_hosts`, `event_catalog`. |
| PUT | `/api/v1/notifications` | Replaces the channel set (versioned config write). Hosts outside `allowed_hosts` → 422 `control_api.notifications.host_not_allowed`. |
| POST | `/api/v1/notifications/test` | `{ "channel_id" }`: one delivery, audited without URL or secret. 422 `egress_denied` for private destinations, 502 `delivery`, 404 `unknown_channel`. |

Automatic dispatch (`dispatch_alerts`, called periodically by the binary): every
active alert from `GET /api/v1/alerts` is sent to each enabled channel subscribed to
its id (the event catalog is the alert id list). Each channel and alert pair is
attempted at most once per hour; a cleared alert leaves the ledger, so its
recurrence is sent again. Failures are logged and count as attempts. The same
egress guard applies.

Egress: HTTPS only, every resolved address checked (loopback, private, link-local,
multicast, CGNAT, ULA and IPv4-mapped denied), connection pinned to the checked
address, no redirects, 5 s connect and 10 s total timeout.

### System (viewer/admin, admin where noted)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/update/check` | Opt-in release check. Off (`control_api_settings.update_check`, default false) → `enabled: false` with no outbound call. On → `latest`, `update_available`, `release_url` from GitHub, cached 24 h (1 h after a failure). Unreachable → `latest: null` and `error.code` `control_api.update.unreachable`. |
| GET | `/api/v1/backups` | Admin. Backup settings, directory, `files`, `last_run`, `next_run`. 404 when no backup directory is configured. |
| PUT | `/api/v1/backups/settings` | Admin. `{ "enabled", "retention_count" }` (1..=365), versioned config write. Invalid → `control_api.backups.invalid`. |
| GET | `/api/v1/web-bans` | Admin only. Sources currently banned, soonest expiry first. Mounted only when the web-ban module is wired. |
| DELETE | `/api/v1/web-bans/{ip}` | Admin only. Lift the ban for one IP. |

Backups copy the database with `VACUUM INTO` into the backup directory (created
`0700`, files `0600`), keeping the newest `retention_count`. A copy is written as
`*.partial` and renamed when complete, so an aborted run neither stays on disk nor
counts as a backup. It covers `dnscraft.db` only; for a full restore see
[deploy/README.md](../deploy/README.md#backup-and-restore). The copy keeps
credential hashes (so a restore can sign in) and drops the `sessions` rows. The
"secrets excluded" rule applies to config exports, not to on-host backups. The
binary must call `run_backup_if_due` periodically; it runs at most once per 24 h.

### Alerts (viewer/admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/alerts` | Active alerts: `active_count` and `items` (`id`, `severity`, `module`, `params`, `target_route`). Sources: readiness (`system.not_ready`), listener bind failures, resolver upstreams/priming, TLS (revoked/expired/expiring, DynDNS stale, self-signed, store corrupt, engine error, DNS conflicts, missing Cloudflare token), filter-list update failures, cluster (master unreachable, node offline/disconnected, sync degraded, lag, apply failed, heartbeat warnings), UniFi sync/IP conflicts, query-log drops, backup failure, and cached update-check unreachable. |

### Cluster (admin; mounted only when `role` is `master` or `sub_node`)

Protocol v2 Prefer-QUIC → HTTP/2 fallback, optional zstd, reverse RPC. See
[SPEC-cluster.md](SPEC-cluster.md) and [ADR-0008](adr/0008-cluster-transport-v2.md).
`GET /api/v1/status` may include `cluster.protocol_version`, `cluster.active_transport`
(`quic` / `h2` / `none`), and `cluster.fallback_reason`.

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/cluster/nodes` | Local node + registry peers (`node_id`, fingerprint, lag, `active_transport`, …). |
| POST | `/api/v1/cluster/join-tokens` | Mint one-time join token for `node_id` (master). Plaintext shown once. |
| PUT | `/api/v1/cluster/nodes/{node_id}` | Display name / hostname metadata. |
| DELETE | `/api/v1/cluster/nodes/{node_id}` | Revoke; `?remove=true` deletes an already-revoked id. |
| GET | `/api/v1/cluster/writes/{request_id}` | Offline write queue entry state. |
| GET / PUT | `/api/v1/cluster/settings` | Node-local transport / compression / reverse-RPC prefs (not in fleet config snapshot). |
| POST | `/api/v1/cluster/nodes/{node_id}/rpc` | Master → connected sub reverse RPC (`node.status`, `node.diagnostics`, `config.reapply`, `runtime.exec`). |

### Auth

| Method | Path | Role | Summary |
|---|---|---|---|
| POST | `/api/v1/auth/tokens` | admin | Create a bearer token (`viewer`/`admin`/`mcp:read`/`mcp:write`); plaintext shown once, hash stored. |
| GET | `/api/v1/auth/tokens` | admin | List tokens (`id`, `name`, `scope`, `actor_id`, RFC 3339 `created_at`/`expires_at`); never the plaintext. |
| DELETE | `/api/v1/auth/tokens/{id}` | admin | Revoke a token; `control_api.auth.unknown_token` (404) if absent. Audited. |
| GET | `/api/v1/auth/bootstrap` | public | `{ needs_setup, local_login, oidc }`. `needs_setup` is true only when local login is enabled no local account exists yet and OIDC is not active (first-run `/setup`). |
| POST | `/api/v1/auth/local/login` | public | Break-glass login with a provisioned local account. `control_api.auth.locked` on lockout, per account and per source IP. |
| POST | `/api/v1/auth/local/bootstrap` | public | One-shot first local admin when the store is empty. Body `{ username, password }` (password ≥ 8). Returns a cookie session like login. `409 control_api.auth.bootstrap_taken` once any account exists or while OIDC is active; unavailable on cluster sub-nodes. Audited as `auth.local.bootstrap`. |
| POST | `/api/v1/auth/logout` | public | Ends the cookie session. Audited. |
| GET | `/api/v1/auth/me` | viewer/admin | Current principal: `role`, `actor_id`, `actor_type`, `csrf_token` (cookie sessions). |
| GET | `/api/v1/auth/sessions` | viewer/admin | Live sessions: own by default, `scope=all` for admins. Rows carry `id` (not the cookie), `client_label`, truncated `ip`, `created_at`, `last_seen`, `expires_at`, `current`. |
| DELETE | `/api/v1/auth/sessions/{id}` | viewer/admin (own), admin (any) | Revoke a session. `control_api.auth.session_current` (409) for the current one, `control_api.auth.unknown_session` (404) for an unseen or foreign id. Audited. |
| GET | `/api/v1/auth/oidc/status` | public (admin sees more) | `{ enabled }` for the login page; admins also get issuer/client_id/groups/`has_client_secret` (never the secret). |
| GET | `/api/v1/auth/oidc/authorize-url` | public | PKCE S256 + nonce authorization URL. Optional `return_to` (same-origin path). Requests `openid profile email` for Authentik group claims. |
| GET | `/api/v1/auth/oidc/callback` | public | Code exchange → session cookie → `302` to SPA `return_to` (default `/dashboard`). Failures redirect to `/login?oidc=error`. |
| PUT | `/api/v1/auth/oidc/client-secret` | admin | Write-only client secret (`null` clears). Stored in kv; live OIDC state rebuilds without restart. |

### Audit (admin)

| Method | Path | Summary |
|---|---|---|
| GET | `/api/v1/audit` | Newest first, `limit`/`offset`; secrets masked; `time` is RFC 3339. |

## REST endpoints — planned, not yet mounted

These are in the spec but not in `router.rs` yet; do not call them.

| Method | Path | Role |
|---|---|---|
No planned REST endpoints remain outside the MCP phase below.

The MCP-phase REST endpoints are mounted. Shapes for explain-block, test-query,
custom rules, mcp-rules, pause and resume are in `SPEC-control-api.md` § MCP-phase
endpoints. `DELETE /api/v1/filtering/temporary-allows` is in the filtering table
above. Sessions are under Auth; domain stats under Stats.

## MCP tools

The `dnscraft-mcp` crate implements all 39 tools (25 read, 14 write) and exposes a
stateless `service()` mounted by `control-api` under `/mcp/v1` when
`[control_api.mcp] enabled = true`. OAuth sign-in and server
instructions/prompts/resources are part of the v2 surface. Tools use the same
tokens/roles/audit family as the REST API; write tools are additionally gated by
`write_tools_enabled` (default off).

v2 adds inventory reads (`classify_domain`, `list_alerts`, filter/policy/zone
lists, `resolve_client`, stats extras), writes (`cancel_temporary_allow`,
`flush_cache`, `set_blocked_service`, zone record CRUD), static prompts/resources,
and server instructions. See [`crates/dnscraft-mcp/README.md`](../crates/dnscraft-mcp/README.md) for the full alphabetical catalog (39 tools).

### Read tools (`mcp:read` or `mcp:write`)

| Tool | Summary |
|---|---|
| `get_status` | Node status: resolver health, listener bindings, TLS certificate status, filter-list update times, uptime. |
| `search_query_log` | Search the query log with filters (client, domain, verdict, time range). |
| `get_query` | One query-log entry by ID with the full decision record (why blocked, which rule, DNSSEC status, timings). |
| `explain_block` | Why a domain is currently blocked for a profile — the matching rule, its source list and priority. No live query. |
| `test_query` | Dry-run a DNS query through the policy engine as a specific client; returns what the answer would be, without polluting the log or cache. |
| `get_stats` | Aggregated statistics for a period. |
| `list_clients` | Known clients with names, IPs, VLANs and source (UniFi/manual). |
| `list_mcp_rules` | MCP-managed rules, active temporary allows, or active pauses for a filter set. |
| *(workflow)* | `diagnose`, `network_health`, `list_mcp_proposals`. |
| *(v2)* | `classify_domain`, `list_alerts`, `list_filter_*`, `list_policy_*`, `list_domain_zones`, `list_zone_records`, `list_listeners`, `list_resolver_upstreams`, `list_blocked_services`, `get_domain_stats`, `get_stats_timeseries`, `resolve_client`. |

### Write tools (`mcp:write` + `write_tools_enabled`)

| Tool | Summary |
|---|---|
| `allow_temporarily` | Temporarily allow a blocked domain (`PT5M`/`PT15M`/`PT1H`); call `classify_domain` first; tracking domains need `acknowledge_tracking`. |
| `add_rule` | Add a custom block rule built from structured input (no raw AdGuard syntax). |
| `propose_exception` | Propose a permanent exception; owner confirms in the web UI; classify + tracking rules like `allow_temporarily`. |
| `remove_rule` | Remove an MCP-created rule (exact domain match). |
| `pause_filter_set` | Pause filtering for a set for a fixed duration. |
| `resume_filter_set` | Resume a paused set (no-op if not paused). |
| *(v2)* | `cancel_temporary_allow`, `flush_cache`, `set_blocked_service`, `create_zone_record`, `update_zone_record`, `delete_zone_record`, `upsert_policy_record`, `delete_policy_record`. |

All write tools are destructive and require client confirmation; every call is
audited. Input domains are validated (no wildcards, IPs, or single-label names)
and protected domains are never blockable/allowable.
