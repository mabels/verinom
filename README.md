# verinom

**verinom** (*veri* + *nom* — certified names) is a standalone, non-Kubernetes DNS and TLS certificate service.

It combines the roles of `external-dns` and `cert-manager` into a single lightweight Go binary (and Docker image) built on **`libdns`** and **`CertMagic`**:

- **Gives names:** Reconciles desired `A` / `AAAA` / `CNAME` records (including internal/private IPs) against external DNS providers with TXT ownership tracking.
- **Certifies them:** Obtains and automatically renews TLS certificates via **ACME DNS-01** using the exact same DNS provider credentials—no inbound HTTP port exposure required.

## Why verinom?

Modern uplinks (CGNAT, dynamic IPs, firewalled home/edge labs, OVN overlays) make HTTP-01 challenges impractical for internal services. Getting trusted TLS certificates for internal IPs requires **DNS-01**, which means broad DNS provider support is the critical piece.

By unifying on `libdns` + `CertMagic`, `verinom` uses **one provider plugin model and one credential set** for both DNS record reconciliation and ACME DNS-01 challenges, with zero Kubernetes dependency.

## Scope (v1)

- Declarative YAML/JSON config for DNS providers, zones, records, and certificate requests
- Idempotent DNS record reconciliation (`A`, `AAAA`, `CNAME`) with TXT ownership markers
- Automated ACME DNS-01 certificate issuance and renewal via `CertMagic`
- Local certificate storage (`fullchain.pem` + `privkey.pem`)
- Packaged as a single Go binary and minimal Docker image

*(Certificate distribution to heterogeneous targets—containers, KVMs, network appliances—is intentionally deferred to v2 once the core retrieval service is solid.)*

## Architecture

See [docs/adr/0001-architecture.md](docs/adr/0001-architecture.md).

## Quick Start

```sh
# Build
go build ./cmd/verinom

# Run
./verinom -config verinom.yaml
```
