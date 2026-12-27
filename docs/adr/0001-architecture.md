# ADR 0001: verinom v1 Architecture — Unified DNS Sync & ACME DNS-01 Retrieval

- **Status:** Accepted
- **Date:** 2026-12-27
- **Module:** `github.com/mabels/verinom`

## Context

In non-Kubernetes environments (OVN fabrics, bare-metal clusters, VMs, edge/homelab networks), services often run on private/internal IP addresses behind NAT, CGNAT, or firewalled uplinks. Exposing port 80 for ACME HTTP-01 is frequently impossible or undesirable.

What is needed is a standalone equivalent of Kubernetes' `external-dns` + `cert-manager` pair:
1. Publish and maintain DNS records (`A`, `AAAA`, `CNAME`) for internal or external IPs across many DNS providers.
2. Obtain and automatically renew trusted TLS certificates for those names via **ACME DNS-01**.

## Decision

Build **verinom** as a single Go binary and Docker container using:
- **`libdns`** as the unified DNS provider abstraction (60+ providers behind `RecordGetter`, `RecordSetter`, `RecordDeleter`).
- **`CertMagic`** as the ACME DNS-01 issuance, storage, and background renewal engine, reusing the exact same `libdns` provider instances.

### Core Design

1. **Single Provider Registry (`internal/dns/providers.go`)**
   - Each configured provider entry (`name`, `type`, `credentials`) is instantiated once as a `libdns` provider.
   - The same provider instance is used both for DNS record reconciliation and for CertMagic's `DNS01Solver`.

2. **Idempotent DNS Reconciler (`internal/dns/reconciler.go`)**
   - Reads desired records (`zone`, `name`, `type`, `value`, `ttl`) from config.
   - Tracks ownership using a companion TXT record (e.g., `_verinom.<name>` with value `heritage=verinom,owner=<owner-id>`), mirroring `external-dns` semantics so `verinom` never clobbers manually managed records.
   - Reconciles on startup and on a configurable interval (or config reload).

3. **Certificate Manager (`internal/certs/manager.go`)**
   - Wraps `certmagic.Config` with `certmagic.ACMEIssuer` configured strictly for **DNS-01** (`DisableHTTPChallenge: true`, `DisableTLSALPNChallenge: true`).
   - Supports configurable ACME CA (Let's Encrypt production, Let's Encrypt staging, or custom ACME directory such as `step-ca`).
   - Persists CertMagic state in a dedicated data directory (`storage_dir`) and exports clean PEM pairs (`fullchain.pem`, `privkey.pem`) per domain into `export_dir` on issuance/renewal.

4. **Declarative Configuration (`internal/config/config.go`)**
   - YAML (and JSON, since JSON is valid YAML) configuration file.
   - Supports environment variable expansion (`${VAR}`) for provider API tokens so secrets stay out of config files.

### Non-Goals for v1

- **Certificate distribution** to remote KVMs, containers, or network appliances (MikroTik, Technitium, etc.) is intentionally out of scope for v1. Once v1 reliably syncs DNS and maintains fresh certs on disk, v2 will add distribution/signaling on top of `CertMagic`'s `cert_obtained` events.

## Consequences

- **Pros:**
  - One binary, one container, one credential format for both DNS records and DNS-01 certs.
  - Broad DNS provider support via the `libdns` ecosystem (Cloudflare, Hetzner, Route53, RFC 2136, PowerDNS, DigitalOcean, etc.).
  - Zero Kubernetes dependency; easy to embed in `ovn-fabric` or any Docker/systemd host.
- **Cons:**
  - Adding a new `libdns` provider requires compiling it into the Go binary (standard for Go/Caddy/xcaddy-style builds; mitigated by a clean provider registry).
