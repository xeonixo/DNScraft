# Deploying DNScraft (Docker)

Container delivery for the [`dnscraft`](../crates/dnscraft/) binary.

- Sample configs: [`dnscraft.docker.toml`](dnscraft.docker.toml) (image and compose default) and [`dnscraft.example.toml`](dnscraft.example.toml) (local loopback dev).
- Project overview and non-Docker quick start: [root README](../README.md).
- Binary behaviour (control API, MCP, cluster): [`crates/dnscraft/README.md`](../crates/dnscraft/README.md).

> **Note:** the container sample binds `0.0.0.0` and therefore sets `control_api.allow_wildcard_bind = true`. Without that flag the control API only accepts loopback, private or ULA addresses. Never enable it on a host with a public interface; publish the port deliberately (compose maps it to loopback).

## Quick start (compose)

From the repository root:

```bash
docker compose up --build
curl -fsS http://127.0.0.1:80/healthz
dig @127.0.0.1 -p 5300 example.com A +short
```

Data persists in the `dnscraft-data` volume (mounted at `data_dir = /var/lib/dnscraft`). SQLite files live under `data_dir/db/` (`dnscraft.db`, `cluster.db`) so that directory alone can be bind-mounted onto another disk.

## Images

| File | Runtime | Notes |
|------|---------|-------|
| [`Dockerfile`](../Dockerfile) | Debian bookworm-slim (glibc), runs as uid `10001` | **Default.** Embeds the web UI (`--features web-ui`). Includes `curl` for the `HEALTHCHECK`. |
| [`Dockerfile.musl`](../Dockerfile.musl) | `scratch` + static musl binary, runs as root | Experimental. No shell, no `curl`, no `HEALTHCHECK`, no web UI. Use orchestrator probes. |

Base images are pinned by digest in both Dockerfiles. GitHub Actions in `release.yml` are pinned to commit SHAs; `ci.yml` pins most actions the same way but runs `dtolnay/rust-toolchain` at `@stable` and `@nightly`.

### Releases

Pushing a tag `vX.Y.Z` runs [`release.yml`](../.github/workflows/release.yml). The tag must equal the `dnscraft` crate version, or the workflow fails. It builds the glibc image for `linux/amd64` and `linux/arm64` on native runners in parallel, pushes it to `ghcr.io/xeonixo/dnscraft` as `X.Y.Z` and `X.Y` (plus `latest` for stable releases), and creates a GitHub Release whose notes list commits since the previous tag (plus the `docker pull` line). Tags containing a `-` (for example `v0.2.0-rc.1`) become pre-releases and do not move `latest` or `X.Y`. Each image carries OCI labels (`org.opencontainers.image.version`, `source`, `revision`, `created`) so update UIs can show `0.4.1 → 0.4.2` instead of digests.

```bash
# bump version in crates/*/Cargo.toml, commit, then:
git tag v0.1.0 && git push origin v0.1.0
docker pull ghcr.io/xeonixo/dnscraft:0.1.0
```

### Why glibc is the default

The workspace targets glibc Linux in CI. The musl static build needs the Alpine toolchain in `Dockerfile.musl` and is not wired into CI yet. `rusqlite` uses the bundled SQLite amalgamation, and `ring` links on both glibc and musl when built in the musl builder stage.

## Build

Single platform:

```bash
docker build -t dnscraft:local -f Dockerfile .
docker build -t dnscraft:musl -f Dockerfile.musl .
```

Multi-arch needs [Docker Buildx](https://docs.docker.com/build/building/multi-platform/). A multi-platform build cannot be loaded into the local daemon, so push to a registry:

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -f Dockerfile \
  -t ghcr.io/<owner>/dnscraft:latest \
  --push \
  .
```

`Dockerfile.musl` maps `TARGETARCH` to `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` and installs the target with `rustup` in the build stage. Use the same `buildx --push` form for it.

## Run without compose

```bash
docker build -t dnscraft:local .
docker run --rm \
  -p 5300:5300/udp -p 5300:5300/tcp -p 127.0.0.1:80:80/tcp \
  -v dnscraft-data:/var/lib/dnscraft \
  -v "$PWD/deploy/dnscraft.docker.toml:/etc/dnscraft/config.toml:ro" \
  dnscraft:local
```

Musl image (config path is `/config/config.toml`):

```bash
docker build -t dnscraft:musl -f Dockerfile.musl .
docker run --rm -v "$PWD/deploy/dnscraft.docker.toml:/config/config.toml:ro" \
  -v dnscraft-data:/var/lib/dnscraft -p 5300:5300/udp -p 5300:5300/tcp \
  dnscraft:musl
```

## Secrets (never in the image)

Supply secrets at runtime through environment variables or `*_FILE` paths (Docker secrets or mounted PEM files). The binary rejects conflicting duplicate sources.

| Variable | Purpose |
|----------|---------|
| `DNSCRAFT_TLS_CERT` / `DNSCRAFT_TLS_CERT_FILE` | PEM chain for DoT/DoH/DoQ listeners |
| `DNSCRAFT_TLS_KEY` / `DNSCRAFT_TLS_KEY_FILE` | PEM private key |
| `DNSCRAFT_OIDC_CLIENT_SECRET` / `*_FILE` | OIDC client secret (control-api auth) |
| `DNSCRAFT_ADMIN_PASSWORD_FILE` | Seeds the local `break-glass` admin on a fresh install (only while no local account exists). Also the way in when OIDC is broken |
| `DNSCRAFT_UNIFI_API_KEY` / `*_FILE` | UniFi integration |
| `DNSCRAFT_CLOUDFLARE_API_TOKEN` / `*_FILE` | ACME DNS-01 (see `dnscraft-tls`) |
| `DNSCRAFT_CLUSTER_JOIN_TOKEN` / `*_FILE` | Sub-node enrollment |
| `DNSCRAFT_CLUSTER_MASTER_CERT_FILE` | Pinned master certificate (PEM) |

Operator-provided TLS material is loaded from the variables above. When `[tls]` ACME is configured, the engine manages certificates itself.

## Ports

Docker sample (`dnscraft.docker.toml`). It configures 5300 and 80 only; 443 is an option you add yourself:

| Port | Protocol | Service |
|------|----------|---------|
| 5300 | UDP, TCP | Plain DNS listeners on `0.0.0.0:5300` |
| 80 | TCP | Control API, plain HTTP (`tls = false`): `/healthz`, `/readyz`, REST, optional MCP |
| 443 | TCP (and UDP for HTTP/3) | Public encrypted DNS, e.g. DoH; also the shared web UI/API port if `shared_doh_listener` is set |

Compose publishes `5300/udp`, `5300/tcp` and the control API as `127.0.0.1:80` only. It does not publish 443; the image's `EXPOSE` line lists `443/tcp`, but `EXPOSE` publishes nothing. Publish 443 and every other listener port you enable, such as DoT on 853 or DoQ on UDP, deliberately in your own override.

Local dev without Docker uses [`dnscraft.example.toml`](dnscraft.example.toml): DNS on `127.0.0.1:5300` and no `[control_api]` section, so binary defaults apply. Those defaults are `bind = 127.0.0.1`, `port = 443` and `tls = true` (self-signed bootstrap certificate). To serve plain HTTP on 8080, add a `[control_api]` block with `port = 8080` and `tls = false`.

Public encrypted listeners (`192.0.2.1`, `example.com`) stay commented in `dnscraft.example.toml`. Enable them only with real certificates and domains you control.

### Source classification & proxies

Do53 / DoT / DoQ classify a client from the **TCP/UDP peer**. DoH uses the same peer unless the peer is listed in `control_api.trusted_proxies` and sends `X-Forwarded-For`; then admission, web UI access (including `allowed_cidrs`), bans, query-log enrichment, and policy see the forwarded client IP (right-to-left trusted-hop walk, same as the control API). The TCP peer is still recorded as `peer_ip` on the query-log row when it differs.

Without trusted proxies, Docker's userland proxy, NAT, and reverse proxies replace the real client address with the proxy's, so every DoH client can look private. In that case:

- an open DoH listener accepts queries without a Client ID,
- the web UI is reachable from outside, and
- no source is banned.

The control API warns at startup when it shares a DoH listener and `trusted_proxies` is empty. Prefer setting `trusted_proxies` and forwarding `X-Forwarded-For` / `X-Forwarded-Proto` from Nginx (or similar). Alternatives that preserve peer IPs: host networking (`network_mode: host`) or iptables-based publishing (the default `docker-proxy` path does not). Put the web UI behind TLS and authentication either way.

## Backup and restore

The built-in daily backup (off by default, Web UI settings) writes `backups/dnscraft-backup-<unix time>.sqlite` in the data directory. It holds `dnscraft.db` only, and it sits on the same disk. Copy it to **another machine**, together with the files the backup does not contain:

| Path below `data_dir` | Contents | Without it |
|---|---|---|
| `db/dnscraft.db` | Config, accounts, API tokens, audit log, query log | Start from scratch (this is what the backup replaces) |
| `db/cluster.db` | Registered nodes (master) | Every sub-node must join again |
| `data/cluster/ca.pem`, `data/cluster/ca.key` | Cluster CA (master) | Every sub-node must join again |
| `tls/` | Certificate, key, ACME account | A new certificate is ordered, or upload yours again |

Also keep the TOML config and the secret files. `ca.key` and `tls/` contain private keys: store the copy accordingly. The `data/cluster/` paths are the defaults of `[cluster.tls]`.

Copy the live `db/*.db` files only while DNScraft is stopped. A finished file in `backups/` can be copied at any time.

**Restore a master**

1. Stop DNScraft (`docker compose stop`).
2. In `db/`, delete `dnscraft.db`, `dnscraft.db-wal` and `dnscraft.db-shm`. A leftover `-wal` file would be applied to the wrong database.
3. Copy the backup to `db/dnscraft.db`. Put `db/cluster.db` (delete its `-wal`/`-shm` too), `data/cluster/` and `tls/` back if you have them.
4. The files must belong to uid `10001` in the default image; keys need mode `0600`.
5. Start DNScraft and sign in. Existing sessions are gone, passwords and API tokens still work.

**Without `cluster.db` or the CA**, the master creates a new CA if both `ca.pem` and `ca.key` are missing. On each sub-node delete `ca.pem`, `node.pem` and `node.key` in `data/cluster/`, then join it again with a new token. If only one of the two CA files is there, the master refuses to start and names the missing one.

**Promoting a sub-node** to master needs `db/cluster.db`, `ca.pem` and `ca.key` from the old master. A sub-node has only `ca.pem`, so `role = "master"` alone does not start.

**Updating:** update one node at a time and copy the databases first. After a schema change the start can take many minutes on a slow disk; DNS on that node is down until it finishes, and stopping the container starts it over.

## Production checklist

- [ ] **TLS and auth before publishing 443.** Configure `DNSCRAFT_TLS_*` or `[tls]` ACME, and do not expose the control API as plain HTTP.
- [ ] **Public web access stays off.** It is off by default. Enable it only on purpose, through the web-access setting (`/api/v1/web-access`, stored as `control_api_settings.web_access.public_enabled`). Optional `allowed_cidrs` limits which public addresses may reach it; private addresses stay allowed either way. The API still does not open its own public socket.
- [ ] **Break-glass admin.** Set `DNSCRAFT_ADMIN_PASSWORD_FILE` for the first boot to seed the `break-glass` admin. Create your normal accounts, then remove the variable and file. Existing accounts are never overwritten. While OIDC is active, `/setup` does not offer to create the first admin. If OIDC breaks on an install without local accounts, set the variable, restart and log in as `break-glass`.
- [ ] **Reverse proxy.** Set `control_api.trusted_proxies` to the proxy's address (as seen by the node). The proxy must send `X-Forwarded-For` and `X-Forwarded-Proto`. Both the control API and DoH honour those headers only from trusted proxies, so query-log names and DoH admission follow the real client.
- [ ] **Public DoH.** Public DoH listeners need Client IDs (`<id>.dns.<domain>` or `/dns-query/<id>`). Do not run an open DoH listener on a public address.
- [ ] **HTTP/3.** For DoH over HTTP/3, publish UDP 443 as well (`443:443/udp`). Compose currently publishes neither TCP nor UDP 443.
- [ ] **Cluster (multi-node).** The master's cluster listener defaults to **TCP+UDP port 443**; `bind` has no default and must be loopback, private or ULA. When that address is already used by a DoH listener (or `cluster.listen.share_with_listener` names one), cluster **colocates** on the same socket: SNI selects cluster CA mTLS vs ACME DoH, then `/cluster/v1/*` vs `/dns-query`. Sub-nodes dial `master_url` on that host (typically `https://<private-ip>` / `:443`) — TCP always, UDP preferred for Prefer-QUIC; no inbound ports on sub-nodes. Do **not** keep a separate `:8443` when colocating. Transport mode, compression and reverse RPC are in the Web UI (`/cluster`) or `GET/PUT /api/v1/cluster/settings`. If UDP is blocked, the sub-node falls back to HTTP/2 automatically.
- [ ] **Volumes and permissions.** The image runs as uid `10001` and owns `/var/lib/dnscraft`. Named volumes inherit this ownership. For a bind mount, make the host directory writable by uid `10001`. The musl image runs as root.
- [ ] **Health checks.** Confirm `/healthz` and `/readyz` return 200 after startup. Use the in-container `HEALTHCHECK` (glibc) or an external probe (musl).

## Health checks

- **Glibc image:** `HEALTHCHECK` in `Dockerfile` and compose calls `http://127.0.0.1:80/healthz` from inside the container. Publish `127.0.0.1:80:80` for host access.
- **Musl/scratch:** no in-image health check. Use compose or Kubernetes HTTP probes against a published control-API port, or run the glibc image.
