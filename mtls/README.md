# Bastion

A homelab security project built around a simple loop: audit your infrastructure, fix what's broken, verify the fix.

Bastion does two things. First, a Python-based compliance checker inspects your running Docker environment and produces a report flagging containers with missing limits, bad restart policies, root users, stale images, and missing mTLS. Second, an internal PKI built on step-ca issues and rotates TLS certificates, and Traefik enforces mTLS across all internal service routes. Once Parts 2 and 3 are complete, re-running the checker passes every check.

CI runs on every push. If the compliance score drops, the pipeline fails.

---

## Quick Start

```bash
# 1. Clone the repo
git clone https://github.com/musashifolk/Bastion
cd Bastion

# 2. Install dependencies
make install

# 3. Set your homelab IP for the CA
cp pki/step-ca/.env.example pki/step-ca/.env
# edit pki/step-ca/.env and set HOMELAB_IP

# 4. Start the internal CA
make up-pki

# 5. Run the compliance checker
make check

# 6. View the report
make report
```

> Run Parts 2 and 3 in order. The mTLS check will FAIL until step-ca is running and Traefik is configured with certs from it.

No Docker available? `make dry-run` runs the checker against fake data to validate report generation and scoring.

---

## Part 1 — Compliance Checker

Checks every running container for:

| Check | Description |
|-------|-------------|
| `no_root_user` | Container must not run as root |
| `not_privileged` | Privileged mode must be disabled |
| `memory_limit_set` | Memory limit must be configured |
| `cpu_limit_set` | CPU limit must be configured |
| `restart_policy_set` | Restart policy must not be `no` |
| `no_unnecessary_host_ports` | Only ports 80 and 443 allowed on host (override with `ALLOWED_PORTS`) |
| `image_not_stale` | Image must not be older than 90 days |
| `no_unresolved_criticals` | No CRITICAL CVEs via Trivy (skipped if Trivy isn't installed) |
| `mtls_enforced` | Traefik must present a cert signed by BastionCA |

Before running it, work through the [hardening checklist](compliance-checker/docs/hardening-checklist.md).

Outputs `reports/report.json` for CI and `reports/report.html` for human review.

```bash
make check        # run against live containers
make dry-run      # run with fake data, no Docker required
make lint         # ruff
```

To allow extra host ports:

```bash
ALLOWED_PORTS=80,443,8443 make check
```

---

## Part 2 — Internal PKI

Runs step-ca as an internal certificate authority in Docker. Handles cert issuance and automatic rotation via ACME. All internal services get certs signed by BastionCA.

Set `HOMELAB_IP` in `pki/step-ca/.env` first (see `.env.example`), then:

```bash
make up-pki
```

> `DOCKER_STEPCA_INIT_*` settings only apply the first time the `step-ca-data` volume is created. Changing them later has no effect unless you recreate the volume, which generates a new root CA and invalidates every cert issued so far.

---

## Part 3 — mTLS Enforcement

Traefik enforces mutual TLS on all internal service routes using certificates issued by step-ca. Every service (Grafana, Prometheus, Portainer) requires a client cert signed by BastionCA. Unauthenticated requests are rejected at the proxy layer.

See [`mtls/README.md`](mtls/README.md) for setup details.

---

## CI

GitHub Actions runs ruff and the checker in `--dry-run` mode on every push and pull request to `main`. Real checks need a live Docker daemon, so they run on the homelab.

---

## Stack

| Tool | Role |
|------|------|
| Python | Compliance checker and report generation |
| Docker | Container runtime for all services |
| Trivy | CVE scanning per container |
| step-ca | Internal certificate authority |
| Traefik v3 | Reverse proxy with mTLS enforcement |
| GitHub Actions | CI lint and dry-run on every push |
| Debian 13 | Host OS |