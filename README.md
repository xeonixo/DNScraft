![DNScraft dashboard and query log. A DNS server that asks the root servers itself, with no Google or Cloudflare in between.](docs/images/hero.webp)

# DNScraft

DNScraft is a DNS server for your home network. It resolves names itself,
starting at the root servers, so no public resolver sees everything you look up.
On the way it blocks ads and trackers with the filter lists you may know from
AdGuard Home, and shows you which device asked for what.

It is written in Rust, runs in Docker and has its own web interface in English
and German.

[Try it](#try-it) · [Features](#features) · [Deploy it](deploy/README.md) · [API](docs/API-REFERENCE.md) · [Releases](https://github.com/xeonixo/DNScraft/releases)

## Straight from the root

![A lookup of debian.org: DNScraft asks the root servers, then the org servers, then the debian.org servers.](docs/images/root.webp)

Most home setups forward every lookup to one public resolver. DNScraft walks the
delegation chain instead. Each server is asked only for the part it needs to know
([QNAME minimisation](https://www.rfc-editor.org/rfc/rfc9156)), so the root
servers see `org`, not `debian.org`. Signed domains are verified with DNSSEC from
the built-in root keys down.

Two limits worth knowing: queries from DNScraft to those servers are plain DNS, as
is usual for recursive resolvers, so your internet provider can still read them.
And if you want a private zone answered elsewhere, such as an office over VPN, you
can forward just that zone.

## What it looks like

| | |
|---|---|
| ![Query log with time, domain, device and result](docs/images/queries.webp) | ![Decision steps of a blocked query, ending at a tracker behind a CNAME](docs/images/why.webp) |
| Find any query by domain, device, protocol or result | See the rule and list behind a block, and allow the name from there |
| ![Client ID page on a phone, next to DoH, DoT, DoQ and Apple profile](docs/images/secure.webp) | ![Dashboard and query log on two phones](docs/images/mobile.webp) |
| Keep using DNScraft on mobile data, over an encrypted connection | Pause filtering or check a block from your phone |

The screenshots show demo data.

## Features

**Resolving**
- Full recursion with DNSSEC validation and a cache
- Forward zones for private domains

**Filtering**
- AdGuard DNS and hosts list syntax, custom rules, temporary allows
- One-click blocking of whole services, SafeSearch and schedules
- Trackers hidden behind a CNAME are found and blocked

**Your network**
- Different answers and filters per subnet, for example for guests or IoT devices
- Local names, with split DNS next to your public Cloudflare records
- Device names from UniFi or entered by hand

**Encrypted DNS**
- DNS over HTTPS (HTTP/1.1, HTTP/2, HTTP/3), over TLS and over QUIC
- From the internet, only devices with a registered Client ID get an answer
- Apple configuration profiles, and a hostname for Private DNS on Android
- Certificates through ACME DNS-01 with Cloudflare, plus DynDNS

**Running it**
- Single sign-on with OIDC, a local fallback account, API tokens and an audit log
- Several nodes: one master holds the configuration, sub-nodes keep answering
- REST API for everything the web interface does
- Optional [MCP server](crates/dnscraft-mcp/README.md), so an assistant such as Claude can search the log or explain a block

## Try it

The image runs on `amd64` and `arm64` and includes the web interface.

```bash
docker run --rm --name dnscraft \
  -p 5300:5300/udp -p 5300:5300/tcp \
  -p 127.0.0.1:80:80/tcp \
  -v dnscraft-data:/var/lib/dnscraft \
  ghcr.io/xeonixo/dnscraft:latest
```

Ask it something, then open <http://127.0.0.1> and create the first account:

```bash
dig @127.0.0.1 -p 5300 example.com A +short
```

> [!IMPORTANT]
> This is a trial setup. DNS listens on port 5300 on all interfaces of the host,
> and the web interface uses plain HTTP, reachable from the host only. Devices
> expect DNS on port 53, so publish it as `-p 53:5300/udp -p 53:5300/tcp` when you
> are ready to switch. Read [`deploy/README.md`](deploy/README.md) first: it covers
> TLS, secrets, proxies and backups.

To build the image yourself, clone the repository and run `docker compose up --build`.

### From source

Needs Rust 1.89 or newer.

The sample config serves DNS on `127.0.0.1:5300`. It leaves the API on port 443,
which a normal user may not open, so move it to 8443 in a copy:

```bash
cp deploy/dnscraft.example.toml dnscraft.local.toml
printf '\n[control_api]\nport = 8443\n' >> dnscraft.local.toml
cargo run -p dnscraft -- dnscraft.local.toml
```

In a second terminal:

```bash
dig @127.0.0.1 -p 5300 example.com A +short
curl -kfsS https://127.0.0.1:8443/healthz
```

The certificate is self-signed and nothing is kept after a restart until you set
`data_dir`. A plain source build does not contain the web interface;
[`web/README.md`](web/README.md) explains how to embed it or run it against a mock.

To use only the resolver as a library:

```bash
cargo run -p dnscraft-resolver --example query -- example.com A
```

## How it is built

```text
                    ┌─────────────────────────────────────────┐
  Do53/DoT/DoH/DoQ  │              dnscraft (binary)          │
 ─────────────────► │  listeners → policy → filtering/resolver│
                    │         ↑              ↑                │
                    │    clients/tls    control-api           │
                    │                   ├─ /api/v1  REST      │
                    │                   ├─ /mcp/v1  MCP       │
                    │                   ├─ cluster  mTLS      │
                    │                   └─ optional web UI    │
                    └─────────────────────────────────────────┘
```

A query enters through a listener, gets a view and profile from its source
address, and is then filtered, answered from local records, forwarded or
resolved. Everything ships as one binary.

| Crate | Role |
|-------|------|
| [`dnscraft`](crates/dnscraft/README.md) | Server binary (TOML bootstrap + assembler) |
| [`dnscraft-proto`](crates/dnscraft-proto/README.md) | DNS wire format + DNSSEC types |
| [`dnscraft-common`](crates/dnscraft-common/README.md) | Shared `Clock`, `Secret`, net/config helpers |
| [`dnscraft-testkit`](crates/dnscraft-testkit/README.md) | Fake DNS hierarchy for tests |
| [`dnscraft-resolver`](crates/dnscraft-resolver/README.md) | Recursion, DNSSEC, cache |
| [`dnscraft-filtering`](crates/dnscraft-filtering/README.md) | Filter lists and matching |
| [`dnscraft-clients`](crates/dnscraft-clients/README.md) | UniFi + manual client directory |
| [`dnscraft-tls`](crates/dnscraft-tls/README.md) | ACME, cert store, DynDNS |
| [`dnscraft-policy`](crates/dnscraft-policy/README.md) | Views/profiles and query pipeline |
| [`dnscraft-listeners`](crates/dnscraft-listeners/README.md) | Do53 / DoT / DoH / DoQ |
| [`dnscraft-api`](crates/dnscraft-api/README.md) | REST, auth, query log, stats, MCP/cluster wiring |
| [`dnscraft-mcp`](crates/dnscraft-mcp/README.md) | MCP protocol + 39 tools, resources, prompts |
| [`dnscraft-cluster`](crates/dnscraft-cluster/README.md) | Master/sub-node protocol (Prefer-QUIC → HTTP/2, reverse RPC; [ADR-0008](docs/adr/0008-cluster-transport-v2.md)) |
| [`web/`](web/README.md) | SvelteKit SPA |

Build order and module ids: [`CAPABILITY-MAP.md`](CAPABILITY-MAP.md).

## Configuration

Node-local bootstrap is TOML. Versioned runtime config (filters, policy,
listeners, …) lives in SQLite under `data_dir` and is edited via the API / UI;
the TOML seeds an empty store and still owns non-replicated fields (bind
addresses, cluster role, secrets paths).

| File | Use |
|------|-----|
| [`deploy/dnscraft.example.toml`](deploy/dnscraft.example.toml) | Local loopback smoke |
| [`deploy/dnscraft.docker.toml`](deploy/dnscraft.docker.toml) | Compose / image default |

```bash
# Health
curl -kfsS https://127.0.0.1:8443/healthz
curl -kfsS https://127.0.0.1:8443/readyz

# REST surface (auth required for /api/v1/*)
# MCP is opt-in: [control_api.mcp] enabled = true
```

Full endpoint list: [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md).

## Documentation

| Where | What you find there |
|-------|---------------------|
| [`deploy/README.md`](deploy/README.md) | Docker images, ports, secrets, proxies, backup and restore |
| [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) | REST endpoints and MCP |
| [`docs/SPEC.md`](docs/SPEC.md) | Goals, non-goals and project-wide decisions |
| [`CAPABILITY-MAP.md`](CAPABILITY-MAP.md) | Index of the module specs and build order |
| [`docs/adr/`](docs/adr/) | Why the larger technical decisions were made |
| [`web/README.md`](web/README.md) | Working on the web interface |
| [`fuzz/README.md`](fuzz/README.md) | Fuzz targets |
| [`tasks/progress.md`](tasks/progress.md) | Progress log |

## Development

Same gates as [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

MSRV **1.89**. Crypto is **ring-only** (`deny.toml` bans `aws-lc-*` and
`openssl*`). Fuzz targets need nightly + `cargo-fuzz` ([`fuzz/`](fuzz/README.md)).

Web UI: `pnpm check`, `pnpm lint`, `pnpm test`, `pnpm test:e2e` under `web/`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
