# Deployment & Operations Guide

This guide walks through building `lakebase-compute-cell` container images, preparing PostgreSQL/Neon runtime bundles, configuring mTLS PKI and `host.json`, integrating with a Neon storage & control plane, and deploying to Kubernetes, Docker, or bare-metal Linux hosts.

## Table of Contents

1. [Prerequisites & Host Requirements](#1-prerequisites--host-requirements)
2. [Building Container Images](#2-building-container-images)
3. [Security, PKI & mTLS Enrollment](#3-security-pki--mtls-enrollment)
4. [Configuration Reference (`host.json`)](#4-configuration-reference-hostjson)
5. [Working Together with Neon](#5-working-together-with-neon)
6. [Deployment Modes](#6-deployment-modes)
7. [Day-2 Operations & Troubleshooting](#7-day-2-operations--troubleshooting)

## 1. Prerequisites & Host Requirements

`cell-agent` runs an automated `preflight` gate on startup (`cell-agent check`) and refuses to serve if any host invariant is violated. Ensure the target Linux node or container meets these requirements:

- **Linux Kernel & Unified cgroup v2**: `/sys/fs/cgroup` must be mounted as `cgroup2fs` (`stat -fc %T /sys/fs/cgroup` returns `cgroup2fs`) with `cpu`, `memory`, `pids`, and `io` controllers delegable.
- **IPv4 Forwarding**: `net.ipv4.ip_forward=1` must be enabled in the cell's network namespace.
- **System Binaries on `PATH`** (in `cgroup` mode): `bwrap` (`bubblewrap`), `ip` and `ss` (`iproute2`), `nft` (`nftables`), `conntrack`, and `openssl`.
- **Python Runtime**: Python `>= 3.7` with `psycopg2` (`python3-psycopg2`) installed for persistent libpq readiness checks.
- **Kernel & Process Ceilings**:
  - `RLIMIT_NOFILE` (soft limit): `>= max_slots * 8 + 512` (recommend `65535`).
  - `kernel.pid_max`: `>= 4 * max_slots + 1024`.
  - `cgroup.max.descendants`: `max` or `>= max_slots + 8`.
  - `net.ipv4.ip_local_port_range`: lower bound must be strictly greater than `pg_port_base + max_slots` (e.g., if `pg_port_base=20000` and `max_slots=280`, ephemeral ports starting at `32768` are safe).
  - **Free Disk Space**: `work_root` must have at least `minimum_free_disk_bytes` available (e.g., `20 GiB`).
- **Root-Owned Trusted Paths**: `host.json`, `peers.json`, `runtime_rootfs`, `state_root`, `work_root`, and every runtime bundle—along with **every ancestor directory**—must be owned by `root` (`uid 0`), must not be symlinks, and must not be group- or world-writable (`mode & 0o022 == 0`). `work_root` must have exact mode `0711`.

## 2. Building Container Images

### Where the Dockerfiles Live

| File | Purpose |
| :--- | :--- |
| `docker/Dockerfile.compute-cell` | Builds the `lakebase-compute-cell` container image by layering `cell-agent`, `cell-init`, and Linux sandbox/networking packages onto a Neon PostgreSQL compute base image. |
| `docker/cell-init.py` | Minimal PID-1 wrapper installed at `/usr/local/bin/cell-init` that forwards `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGQUIT` to `cell-agent` and reaps orphaned zombies from sandboxed endpoints. |

### Step 1: Prepare the Neon Compute Base Image (`BASE_IMAGE`)

`docker/Dockerfile.compute-cell` starts with `ARG BASE_IMAGE=lakeon-compute-v17:c18` and layers the compute cell runtime on top of it. Your `BASE_IMAGE` can be **any** Debian/Ubuntu (`apt-get`) or RHEL/EulerOS/Fedora (`dnf`) Linux image that contains a Neon-patched PostgreSQL 17 build and `compute_ctl`:

- **PostgreSQL binaries**: `postgres`, `initdb`, `psql`, `pg_ctl`, `pg_basebackup` (located in `/usr/bin`, `/usr/local/pgsql/bin`, `/usr/local/bin`, or `/usr/local/v17/bin`—the Dockerfile symlinks them into `/usr/bin` automatically).
- **Neon `compute_ctl` binary**: `/usr/local/bin/compute_ctl` (or `/usr/local/pgsql/bin/compute_ctl`, which the Dockerfile symlinks to `/usr/local/bin/compute_ctl`).
- **Shared libraries & extensions**: PostgreSQL libraries and Neon extensions (e.g., `neon`, `neon_rmgr`, `pgvector`, etc.).

If you are building the base Neon compute image from the upstream `neondatabase/neon` repository, build its `compute/compute-node.Dockerfile` (or your custom PG17 Neon compute image) first:

```bash
# Inside your local neondatabase/neon checkout:
docker build \
  -f compute/compute-node.Dockerfile \
  --build-arg PG_VERSION=v17 \
  -t neon-compute-v17:local .
```

You can also use a pre-built Neon compute image (such as `neondatabase/compute-node-v17:<tag>` or your internal registry image) as `BASE_IMAGE`.

### Step 2: Compile the `lakebase-compute-cell` Image

Run `docker build` from the **root of the `lakebase-compute-cell` repository**:

```bash
docker build \
  -f docker/Dockerfile.compute-cell \
  --build-arg BASE_IMAGE=neon-compute-v17:local \
  -t lakebase-compute-cell:latest .
```

For multi-architecture builds or cross-compiling from Apple Silicon (`arm64`) for Linux `amd64` servers:

```bash
docker buildx build \
  --platform linux/amd64 \
  -f docker/Dockerfile.compute-cell \
  --build-arg BASE_IMAGE=<registry>/neon-compute-v17:latest \
  -t <registry>/lakebase-compute-cell:v0.2.0 \
  --push .
```

#### What `Dockerfile.compute-cell` Does

1. Detects `apt-get` or `dnf` and installs `bubblewrap`, `conntrack`, `iproute2`, `nftables`, `openssl`, `lsof`, `procps`, `libcap`, `python3` (`>= 3.7`), and `python3-psycopg2`.
2. Removes single-tenant sidecar/exporter binaries (`pgbouncer`, `postgres_exporter`, `sql_exporter`) that are replaced by the shared cell runtime and `cell_sampler`.
3. Normalizes symlinks for `postgres`, `initdb`, `psql`, `compute_ctl`, `bwrap`, `nft`, `conntrack`, `ip`, and `ss`.
4. Copies `cell-agent/` to `/opt/lakebase/cell-agent` (read-only, `chmod -R a-w`, `__pycache__` stripped) and installs `/usr/local/bin/cell-agent` and `/usr/local/bin/cell-init`.
5. Sets `PYTHONPATH=/opt/lakebase/cell-agent`, `PYTHONDONTWRITEBYTECODE=1`, and `CELL_DRIVER=cgroup`.
6. Exposes `8443` (mTLS control API) and `3090` (Prometheus metrics), with entrypoint `["/usr/local/bin/cell-init", "--", "/usr/local/bin/cell-agent"]` and default command `["serve", "--manifest", "/etc/lakebase-cell/host.json"]`.

### Step 3: Preparing Read-Only Runtime Bundles (Optional / Multi-Runtime)

`cell-agent` binds a read-only PostgreSQL runtime directory at `/opt/neon` inside every sandboxed endpoint. You can either point `runtime_artifacts` directly at the binaries inside the container image (e.g., `/usr/local`) **or** package versioned read-only bundles under `/opt/lakebase/runtimes/pg17-<digest>/` to support zero-downtime rolling upgrades across multiple PG/Neon versions on the same cell.

Expected layout of a runtime bundle directory:

```text
/opt/lakebase/runtimes/pg17-<digest>/
├── bin/
│   └── compute_ctl          # executable (required by preflight in both launch modes)
├── lib/                     # shared libraries (*.so*) needed by postgres/compute_ctl
└── v17/
    ├── bin/
    │   ├── postgres         # executable
    │   ├── initdb           # executable (required for pg_launch=postgres)
    │   └── psql
    ├── lib/                 # PG extensions & libraries
    └── share/               # PG share files
```

Compute a deterministic 32-character hex digest and lock permissions:

```bash
DIGEST=$(sha256sum /opt/lakebase/runtimes/pg17/v17/bin/postgres | cut -c1-32)
mv /opt/lakebase/runtimes/pg17 "/opt/lakebase/runtimes/pg17-$DIGEST"
chown -R root:root "/opt/lakebase/runtimes/pg17-$DIGEST"
find "/opt/lakebase/runtimes/pg17-$DIGEST" \( -type d -o -type f \) -exec chmod go-w {} +
chmod -R a+rX "/opt/lakebase/runtimes/pg17-$DIGEST"
```

Register the digest in `host.json` under `"runtimes": { "<DIGEST>": "/opt/lakebase/runtimes/pg17-<DIGEST>" }`.

## 3. Security, PKI & mTLS Enrollment

The `cell-agent` API server binds only to a private IPv4 address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `127.0.0.0/8`), enforces `TLS >= 1.2`, and verifies every client certificate against three rules:

1. Chains to `tls_ca` and is within its `notBefore`/`notAfter` validity window.
2. Contains the **exact** SAN URI `spiffe://lakeon/control-plane` (and no other URI SANs).
3. Its DER SHA-256 fingerprint is listed in `peer_inventory` (`peers.json`).

### Generating mTLS Certificates (OpenSSL 3 Compatible)

```bash
mkdir -p /etc/lakebase-cell/tls
cd /etc/lakebase-cell/tls
CELL_IP="192.168.0.246"   # Replace with the cell's private IPv4 address

# 1. Cell CA (explicit keyUsage required by OpenSSL 3 / Python ssl)
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=Lakebase Cell CA" -keyout ca.key -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

# 2. Server certificate
cat > server.ext <<EOF
basicConstraints=critical,CA:FALSE
subjectAltName=IP:${CELL_IP},IP:127.0.0.1,URI:spiffe://lakeon/compute-agent/cell-01
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
EOF
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=cell-agent" \
  -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -sha256 -extfile server.ext -out server.crt

# 3. Control-plane client certificate (exact SPIFFE URI required)
cat > client.ext <<EOF
basicConstraints=critical,CA:FALSE
subjectAltName=URI:spiffe://lakeon/control-plane
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature,keyEncipherment
EOF
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=cell-control-plane" \
  -keyout client.key -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -sha256 -extfile client.ext -out client.crt

rm -f server.csr client.csr server.ext client.ext
chmod 0600 *.key
chmod 0644 *.crt

# 4. Enroll client leaf fingerprint in peers.json
FP=$(openssl x509 -in client.crt -outform DER | sha256sum | cut -d' ' -f1)
printf '{"fingerprints":["%s"]}\n' "$FP" > /etc/lakebase-cell/peers.json
chmod 0600 /etc/lakebase-cell/peers.json
chown -R root:root /etc/lakebase-cell
```

`peers.json` is re-read dynamically on every request via `PeerPolicy`, so you can rotate control-plane certificates without restarting `cell-agent` by adding the new fingerprint before removing the old one.

## 4. Configuration Reference (`host.json`)

Place `host.json` in a root-owned directory (e.g., `/etc/lakebase-cell/host.json`, mode `0600`). Note that `host.boot_id` **must** match `/proc/sys/kernel/random/boot_id` of the running Linux kernel.

### Complete Production Example (Neon `compute_ctl` + Provisional Pool)

```json
{
  "driver": "cgroup",
  "pg_launch": "compute_ctl",
  "nft_layout": "vmap",
  "cell_class": "m",
  "cgroup_root": "/sys/fs/cgroup",
  "clock_trusted": true,
  "readiness_transport": "auto",
  "sample_interval_seconds": 1.0,
  "max_agent_connections": 128,
  "host": {
    "host_id": "cell-m-01",
    "boot_id": "<cat /proc/sys/kernel/random/boot_id>",
    "agent_epoch": 1,
    "compute_class": "overcommitted",
    "policy_version": "cell-p0-v1",
    "max_slots": 280
  },
  "subnet": "10.252.0.0/23",
  "private_address": "10.244.1.15",
  "advertise_address": "10.244.1.15",
  "agent_port": 8443,
  "pg_port_base": 20000,
  "uid_base": 200000,
  "pg_sources": [
    "10.244.0.0/16",
    "127.0.0.1/32"
  ],
  "egress": [
    {"address": "10.96.0.10", "protocol": "udp", "port": 53},
    {"address": "10.96.0.10", "protocol": "tcp", "port": 53},
    {"address": "10.96.10.0/24", "protocol": "tcp", "port": 6400},
    {"address": "10.96.10.0/24", "protocol": "tcp", "port": 9898},
    {"address": "10.96.11.0/24", "protocol": "tcp", "port": 5454},
    {"address": "10.96.11.0/24", "protocol": "tcp", "port": 7676}
  ],
  "dns_servers": ["10.96.0.10"],
  "runtime_rootfs": "/",
  "runtime_artifacts": "/opt/lakebase/runtimes/pg17-<digest>",
  "runtimes": {
    "<32-or-64-char-hex-digest>": "/opt/lakebase/runtimes/pg17-<digest>"
  },
  "state_root": "/var/lib/lakebase-cell/state",
  "work_root": "/data1/lakebase-cell/work",
  "tls_cert": "/etc/lakebase-cell/tls/server.crt",
  "tls_key": "/etc/lakebase-cell/tls/server.key",
  "tls_ca": "/etc/lakebase-cell/tls/ca.crt",
  "peer_inventory": "/etc/lakebase-cell/peers.json",
  "minimum_free_disk_bytes": 21474836480,
  "provisional_pool": {
    "enabled": true,
    "min_idle": 4,
    "max_idle": 12,
    "budget_ratio": 0.10,
    "per_slot_bytes": 33554432,
    "slot_headroom": 2,
    "max_ttl_seconds": 3600,
    "claiming_ttl_seconds": 30,
    "reconcile_interval_seconds": 5.0,
    "replenish_debounce_seconds": 0.40,
    "replenish_workers": 4,
    "max_replenish_per_tick": 4,
    "compute_jwt_public_jwk_path": "/etc/lakebase-cell/compute-jwk.json",
    "runtime_digest": "<32-or-64-char-hex-digest>"
  },
  "s2_idle": {
    "enabled": true,
    "idle_seconds": 60.0,
    "resident_watermark_ratio": 0.75
  }
}
```

### Key Manifest Fields

| Field | Required | Description |
| :--- | :--- | :--- |
| `driver` | Yes | `"cgroup"` (containers & private cgroup namespace) or `"systemd"` (legacy native host). |
| `pg_launch` | No | `"compute_ctl"` (default, production Neon mode) or `"postgres"` (direct postmaster for standalone dev/test). |
| `cell_class` | `cgroup` | `"s"` (`/24`, <=120 slots), `"m"` (`/23`, <=280 slots), or `"l"` (`/22`, <=540 slots). |
| `clock_trusted` | `cgroup` | Must be `true` in `cgroup` mode (asserts node NTP is managed externally; agent still checks monotonic drift `<= 5 s`). |
| `subnet` | Yes | Dedicated IPv4 CIDR for slot veth pairs. Prefix must match `cell_class` (`/24`, `/23`, or `/22`) and must not overlap any existing host route. |
| `private_address` | Yes | Private IPv4 address for the mTLS API and nftables DNAT listener. |
| `advertise_address` | No | Optional IP/hostname returned as `pg_host` in endpoint descriptors (defaults to `private_address`). |
| `pg_port_base` | Yes | Starting TCP port for endpoint doors (`pg_port_base + slot`). Must stay below `net.ipv4.ip_local_port_range` and not overlap `agent_port`. |
| `uid_base` | Yes | Starting UID/GID for per-slot Linux users (`lakeon-compute-<uid>`). |
| `pg_sources` | Yes | IPv4 CIDRs allowed to reach `<private_address>:(pg_port_base + slot)` (e.g., Neon Proxy / PgBouncer / SSH bastion). |
| `egress` | Yes | Explicit outbound allowlist (`address`, `protocol`, `port`) for sandboxed endpoints (DNS, Pageserver, Safekeeper). Everything else is dropped. |
| `runtime_artifacts` | Yes | Default read-only runtime bundle directory bound at `/opt/neon`. |
| `runtimes` | No | Map of `<32-or-64-hex-digest>` -> bundle path for multi-version runtime selection. |
| `postgres_binary` | No | Optional explicit override path to the `postgres` binary inside the bundle. |
| `max_agent_connections` | No | Concurrent mTLS HTTP worker limit (`1..256`; defaults to `64`/`128`/`192` by `cell_class`). |
| `state_root` | Yes | Persistent directory (`0700`) holding `cell_state.sqlite` (WAL), `process.lock`, and `locks/`. |
| `work_root` | Yes | Fast local disk directory (must be exact mode `0711`) for per-slot `config.json`, `pgdata`, sockets, and `.trash/`. |
| `minimum_free_disk_bytes` | Yes | Minimum free space on `work_root` required by `preflight` and `pressure_safe()`. |

## 5. Working Together with Neon

`lakebase-compute-cell` acts as the compute execution plane beneath a Neon-compatible control plane, connecting each isolated PostgreSQL endpoint to your Neon **Pageserver** and **Safekeeper** cluster.

### Network & Egress Allowlist

Because every endpoint runs in an isolated network namespace with a default-drop nftables policy, you must explicitly allowlist your Neon infrastructure in `host.json`:

- **Ingress (`pg_sources`)**: Add the CIDRs of your Neon Proxy, PgBouncer, or application gateway pods that connect to PostgreSQL on `<private_address>:(pg_port_base + slot)`.
- **Egress (`egress`)**:
  - Cluster DNS (`udp/53` and `tcp/53`)
  - Neon **Pageserver** libpq port (`tcp/6400`) and HTTP API (`tcp/9898`) if used
  - Neon **Safekeeper** WAL port (`tcp/5454`) and HTTP API (`tcp/7676`)
  - Optional remote extension / object storage endpoints if configured in `compute_ctl`

### Control-Plane Reconciliation Loop

`cell-agent` refuses `START`, `READY`, `prepare`, and `start-fast` unless it holds an unexpired reconciliation lease (`<= 5 s`) matching its current inventory revision. Your control plane should run a background heartbeat loop every `2–3 s`:

1. `GET /v1/host/reconciliation` -> returns `{host, session_id, revision, allocations}`.
2. Reconcile any unexpected allocations against control-plane desired state.
3. `POST /v1/host/reconcile` with:

```json
{
  "api_version": 1,
  "host": { "...": "from GET /v1/host/reconciliation" },
  "session_id": "<session_id>",
  "minimum_revision": 42,
  "allocations": [ "..." ],
  "issued_at_ms": 1766500000000,
  "expires_at_ms": 1766500004000
}
```

### Endpoint Lifecycle (Cold Path)

1. **`POST /v1/allocations/{id}/prepare`**: Reserves a slot, configures the slot network namespace & nftables DNAT door, and writes the Neon `ComputeConfig`.
   - `allocation` contains `identity` (`allocation_id`, `incarnation`, `host_id`, `boot_id`, `agent_epoch`), `neon_tenant_id`, `neon_timeline_id`, `mode` (`"PRIMARY"` or `"REPLICA"`), `owner_id`, `compute_class`, and `policy_version`.
   - `compute_config` contains `plan_cu`, `max_connections`, optional `runtime_digest`, `spec` (Neon `ComputeSpec` with `mode: "Primary"|"Replica"`, `tenant_id`, `timeline_id`, `pageserver_connstring`, `safekeeper_connstrings`, `cluster.settings`, etc.), and `compute_ctl_config`.
   - Returns `{slot, pg_host, pg_port, execution_ref, ...}`.
2. **`PUT /v1/allocations/{id}`** (`action: "START"`): Starts `compute_ctl` inside `bwrap` + `cell.slice/ep-{id}`.
3. **`POST /v1/allocations/{id}/ready`** (`action: "READY"`): Executes `READINESS_SQL` against PostgreSQL and verifies `neon.tenant_id`, `neon.timeline_id`, `port`, `listen_addresses`, and `default_transaction_read_only`. Once `200 OK` returns, route traffic to `pg_host:pg_port`.
4. **`POST /v1/allocations/{id}/stop`** (`action: "STOP"`): Stops the cgroup (`0` PIDs proven), tears down the netns/veth/nftables door, moves the slot workdir to `.trash/` for async deletion, and tombstones the allocation in `cell_state.sqlite`.

### Fast-Start Path (Provisional Warm Pool)

To cut cold-start latency to a single round trip when using `pg_launch: "compute_ctl"`:

1. Provide the Compute JWT public key (JWKS JSON) at `provisional_pool.compute_jwt_public_jwk_path` (e.g., `/etc/lakebase-cell/compute-jwk.json`):

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "compute-key-1",
      "use": "sig",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

2. Enable `provisional_pool` in `host.json`. `cell-agent` autonomously pre-warms `min_idle..max_idle` slots running `compute_ctl` in `ComputeStatus::Empty` with pre-provisioned network fabric (`net_key`).
3. Call **`POST /v1/allocations/{id}/start-fast`** with the same payload as `prepare` (plus optional `timeout_ms`, default `10000`). In one call, `cell-agent`:
   - Atomically claims an idle slot (`cell_slots` FIFO)
   - Migrates the cgroup (applying a temporary `1 CU` boost for fractional plans `< 1 CU` during startup, then tightening back to purchased limits)
   - Reuses the pre-provisioned netns/veth/nftables door (`rekey_ms: 0`)
   - Sends `POST /configure` directly to `compute_ctl` on `:55434`
   - Verifies `READINESS_SQL` and commits to `cell_state.sqlite` in one WAL transaction
   - Returns `{fast_path: true, bind_ms, pg: {pg_host, pg_port, tenant_id, timeline_id, mode}, ...}`
4. If no provisional slot is available (`HTTP 409 {"error": "NO_PROVISIONAL_SLOT"}`), fall back seamlessly to the cold path (`prepare` -> `START` -> `READY`).

### Four-Tier Lifecycle (`S1–S4`), Hibernation & Live Reconfiguration

- **Autonomous `S1 ↔ S2` Warm Idle (`ACTIVE ↔ RESIDENT_IDLE`)**: When `s2_idle.enabled` is true (default), endpoints with `0` external client TCP sessions on `:55433` and idle background CPU for `s2_idle.idle_seconds` automatically transition `S1 -> S2`: `postmaster` and `shared_buffers` remain warm in DRAM and `<private_address>:(pg_port_base + slot)` remains open, while `cell-agent` lowers cgroup `cpu.weight = 1` and `memory.low = 0` (preserving work-conserving `cpu.max = 1.2 * plan_cu`). New SQL traffic hits the open door directly (`~8 ms`) and automatically promotes the slot back to `S1`. You can also trigger `S2` explicitly via `POST /v1/endpoints/{id}/park-s2`.
- **Local-Disk Hibernate (`S1/S2 -> S3`)** (`POST /v1/endpoints/{id}/hibernate`): Stops the PostgreSQL postmaster (`0` PIDs, `0` DRAM) and parks the allocation in `HIBERNATED` (`S3`) state while keeping its slot, network namespace, and local NVMe `PGDATA + LFC` intact. Resume in one round trip via **`POST /v1/allocations/{id}/resume-fast`** (or `PUT /v1/allocations/{id}` + `POST /v1/allocations/{id}/ready`).
- **Pageserver Release (`S4`)** (`POST /v1/allocations/{id}/stop`): Frees the local slot and recycles `work_root/<slot>` via `.trash/`; subsequent wakes bind a prewarmed `PROV_IDLE` slot via **`POST /v1/allocations/{id}/start-fast`**.
- **Reconfigure** (`POST /v1/endpoints/{id}/reconfigure`): Updates allowed `PGC_SIGHUP` settings (`work_mem`, `maintenance_work_mem`, `autovacuum_work_mem`, `temp_buffers`, `effective_cache_size`, `random_page_cost`, `seq_page_cost`, `default_statistics_target`, `log_min_duration_statement`, `log_statement`, `log_lock_waits`, `deadlock_timeout`, `statement_timeout`, `idle_in_transaction_session_timeout`, `lock_timeout`, `checkpoint_completion_target`, `checkpoint_timeout`, `wal_compression`, `autovacuum_vacuum_scale_factor`, `autovacuum_analyze_scale_factor`, `neon.file_cache_size_limit`) in `config.json` + `postgresql.auto.conf` and sends `SIGHUP` to the postmaster.

## 6. Deployment Modes

### Agent CLI Subcommands

Before serving, every cell runs through this initialization sequence as `root`:

```bash
# 1. Create per-slot system users/groups (lakeon-compute-<uid_base..uid_base+max_slots-1>)
cell-agent provision-identities --manifest /etc/lakebase-cell/host.json

# 2. Initialize cell_state.sqlite (WAL) and locks/ under state_root
cell-agent initialize --manifest /etc/lakebase-cell/host.json

# 3. Validate all host, cgroup v2, port, UID, subnet, and bwrap preflight gates
cell-agent check --manifest /etc/lakebase-cell/host.json

# 4. Start the mTLS control API (and provisional pool if enabled)
cell-agent serve --manifest /etc/lakebase-cell/host.json
```

### Option A: Kubernetes Deployment

In Kubernetes (with containerd/CRI-O on a cgroup v2 node, where each Pod receives a private cgroup namespace), deploy one cell per Pod with:

- An `initContainer` that injects the node's `/proc/sys/kernel/random/boot_id` into `/etc/lakebase-cell/host.json`, ensures `work_root` is `0711`, enables `net.ipv4.ip_forward=1`, and runs `provision-identities`, `initialize`, and `check`.
- The main `cell-agent` container (`lakebase-compute-cell:latest`) with a `preStop` lifecycle hook that drains in-flight transactions before termination.
- A companion `cell-sampler` container exposing Prometheus metrics on `:3090`.

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: lakebase-cell-m
  namespace: lakebase-compute
spec:
  serviceName: lakebase-cell-m
  replicas: 1
  selector:
    matchLabels:
      app: lakebase-cell-m
  template:
    metadata:
      labels:
        app: lakebase-cell-m
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "3090"
    spec:
      terminationGracePeriodSeconds: 660
      initContainers:
        - name: cell-init-setup
          image: <registry>/lakebase-compute-cell:latest
          securityContext:
            privileged: true
          env:
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
          command: ["/bin/bash", "-c"]
          args:
            - |
              set -euo pipefail
              sysctl -w net.ipv4.ip_forward=1
              mkdir -p /etc/lakebase-cell /var/lib/lakebase-cell/state /data1/lakebase-cell/work
              chmod 0755 /etc/lakebase-cell
              chmod 0700 /var/lib/lakebase-cell/state
              chmod 0711 /data1/lakebase-cell/work
              BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
              sed -e "s|__BOOT_ID__|${BOOT_ID}|g" \
                  -e "s|__POD_IP__|${POD_IP}|g" \
                  -e "s|__HOST_ID__|${POD_NAME}|g" \
                  /etc/lakebase-cell-tpl/host.json > /etc/lakebase-cell/host.json
              chmod 0600 /etc/lakebase-cell/host.json
              cell-agent provision-identities --manifest /etc/lakebase-cell/host.json
              cell-agent initialize --manifest /etc/lakebase-cell/host.json
              cell-agent check --manifest /etc/lakebase-cell/host.json
          volumeMounts:
            - name: host-manifest-tpl
              mountPath: /etc/lakebase-cell-tpl
              readOnly: true
            - name: cell-etc
              mountPath: /etc/lakebase-cell
            - name: cell-tls
              mountPath: /etc/lakebase-cell/tls
              readOnly: true
            - name: cell-peers
              mountPath: /etc/lakebase-cell/peers.json
              subPath: peers.json
              readOnly: true
            - name: cell-state
              mountPath: /var/lib/lakebase-cell/state
            - name: cell-work
              mountPath: /data1/lakebase-cell/work
      containers:
        - name: cell-agent
          image: <registry>/lakebase-compute-cell:latest
          securityContext:
            privileged: true
          ports:
            - name: agent-mtls
              containerPort: 8443
          resources:
            requests:
              cpu: "14"
              memory: "30Gi"
            limits:
              cpu: "14"
              memory: "30Gi"
          lifecycle:
            preStop:
              exec:
                command:
                  - /bin/bash
                  - -c
                  - |
                    # Call POST /v1/cell/drain and poll GET /v1/cell/drain/status
                    # until active_txn_count == 0 and resident_count == 0 (bounded by 600s)
                    /usr/local/bin/cell-drain-wait
          volumeMounts:
            - name: cell-etc
              mountPath: /etc/lakebase-cell
            - name: cell-tls
              mountPath: /etc/lakebase-cell/tls
              readOnly: true
            - name: cell-peers
              mountPath: /etc/lakebase-cell/peers.json
              subPath: peers.json
              readOnly: true
            - name: cell-state
              mountPath: /var/lib/lakebase-cell/state
            - name: cell-work
              mountPath: /data1/lakebase-cell/work
        - name: cell-sampler
          image: <registry>/lakebase-compute-cell:latest
          command: ["/usr/bin/python3"]
          args:
            - -m
            - lakeon_compute_agent.cell_sampler
            - --root
            - /sys/fs/cgroup
            - --bind
            - 0.0.0.0
            - --port
            - "3090"
            - --interval
            - "1.0"
          ports:
            - name: metrics
              containerPort: 3090
      volumes:
        - name: host-manifest-tpl
          configMap:
            name: lakebase-cell-manifest
        - name: cell-etc
          emptyDir: {}
        - name: cell-tls
          secret:
            secretName: lakebase-cell-tls
            defaultMode: 0600
        - name: cell-peers
          secret:
            secretName: lakebase-cell-peers
            defaultMode: 0600
        - name: cell-state
          emptyDir: {}
        - name: cell-work
          emptyDir: {}
```

> **Note on `emptyDir` vs. PVC**: `cell-state` and `cell-work` should be backed by fast local NVMe/ephemeral storage (or a dedicated local PVC) with at least `minimum_free_disk_bytes` free. In Neon mode, durable database state lives in Pageserver/Safekeeper, so local disk is only ephemeral cache and WAL/socket scratch space.

### Option B: Standalone Docker Deployment

Run the cell image directly on a cgroup v2 Linux host with `--cgroupns=private`:

```bash
# 1. Initialize SQLite state (run once per host/state_root)
docker run --rm --privileged --cgroupns=private \
  --sysctl net.ipv4.ip_forward=1 \
  -v /etc/lakebase-cell:/etc/lakebase-cell:ro \
  -v /var/lib/lakebase-cell/state:/var/lib/lakebase-cell/state \
  -v /data1/lakebase-cell/work:/data1/lakebase-cell/work \
  lakebase-compute-cell:latest \
  initialize --manifest /etc/lakebase-cell/host.json

# 2. Start the cell container
docker run -d --name lakebase-cell \
  --privileged --cgroupns=private \
  --sysctl net.ipv4.ip_forward=1 \
  --ulimit nofile=65535:65535 \
  --cpus=4 --memory=8g \
  -p 127.0.0.1:8443:8443 \
  -p 127.0.0.1:3090:3090 \
  -v /etc/lakebase-cell:/etc/lakebase-cell:ro \
  -v /var/lib/lakebase-cell/state:/var/lib/lakebase-cell/state \
  -v /data1/lakebase-cell/work:/data1/lakebase-cell/work \
  lakebase-compute-cell:latest \
  serve --manifest /etc/lakebase-cell/host.json
```

> **Important**: If slot UIDs (`uid_base .. uid_base + max_slots - 1`) are not baked into your image's `/etc/passwd`, run `provision-identities` inside the container's entrypoint before `serve` (or bake them into a derived image layer).

### Option C: Bare-Metal / VM Standalone Deployment (`systemd`, No Kubernetes)

`deploy/ecs-standalone/deploy.sh` provides an idempotent installer for running a `cgroup`-driver cell natively under `systemd` without Docker or Kubernetes. It automatically:

1. Copies `cell-agent` to `/opt/lakebase/cell-agent` and installs `/usr/local/bin/cell-agent`.
2. Packages `PG_SRC` into a read-only runtime bundle under `/opt/lakebase/runtimes/pg17-<digest>`.
3. Provisions reserved slot users (`lakeon-compute-<uid>`).
4. Generates an OpenSSL 3 mTLS CA, server cert, client cert, and `peers.json`.
5. Generates `/etc/lakebase-cell/host.json` (`pg_launch: "postgres"` by default; switch to `"compute_ctl"` and add Neon `egress` rules to connect to Neon storage).
6. Installs `/usr/local/bin/lakebase-cell-ns` (private cgroup-namespace wrapper), `/usr/local/bin/cell-drain-wait` (graceful `ExecStop` hook), `lakebase-cell.service`, and `lakebase-cell-metrics.service`.

Run as `root` on the target host:

```bash
# Copy or clone the repository to /opt/lakebase-src
CELL_CLASS=s \
MAX_SLOTS=4 \
PG_SRC=/data1/cell-work/pg17 \
SRC_ROOT=/opt/lakebase-src \
  bash /opt/lakebase-src/deploy/ecs-standalone/deploy.sh

systemctl start lakebase-cell lakebase-cell-metrics
systemctl status lakebase-cell lakebase-cell-metrics
```

Common environment overrides for `deploy.sh`: `CELL_CLASS`, `MAX_SLOTS`, `UID_BASE`, `PG_PORT_BASE`, `CELL_IP`, `DATA_ROOT`, `STATE_ROOT`, `CONF_ROOT`, `LOG_FILE`, `OPT_ROOT`, `PG_SRC`, `SRC_ROOT`, `DNS_A`, and `DNS_B`.

To operate the cell remotely from your workstation via SSH tunnel:

```bash
scp root@<node-host>:/etc/lakebase-cell/tls/{ca.crt,client.crt,client.key} ~/.lakebase-cell/
ssh -N -L 8443:<cell-private-ip>:8443 -L 3090:127.0.0.1:3090 root@<node-host> &

python3 deploy/ecs-standalone/cellctl.py \
  --host 127.0.0.1 \
  --ca ~/.lakebase-cell/ca.crt \
  --cert ~/.lakebase-cell/client.crt \
  --key ~/.lakebase-cell/client.key health
```

## 7. Day-2 Operations & Troubleshooting

### Graceful Drain

Before maintenance, node reboot, or Pod termination:

1. Call `POST /v1/cell/drain` (refuses new `prepare`/`START`/`start-fast` requests and immediately evicts all idle provisional slots).
2. Poll `GET /v1/cell/drain/status` until `active_txn_count == 0` and `resident_count == 0`.
3. Stop the cell service or Pod.

### Zero-Downtime Agent Hot Reload

To pick up a new `cell-agent` code version or updated `host.json` without interrupting running PostgreSQL endpoints:

1. Update `/opt/lakebase/cell-agent` or `/etc/lakebase-cell/host.json`.
2. Call `POST /v1/cell/reload`.
3. `cell-agent` gracefully stops its provisional background loop, closes `cell_state.sqlite`, and calls `os.execv` in place. Because sandboxed postmasters do not set `PR_SET_PDEATHSIG`, all running endpoints stay alive and are reattached automatically from `cell_state.sqlite` and `cell.slice/ep-*`. The `X-Lakeon-Agent-Session` header changes to a new UUID, signaling the control plane to re-reconcile.

### Rolling Runtime Bundle Upgrades

1. Stage the new read-only PG/Neon bundle under `/opt/lakebase/runtimes/pg17-<new_digest>` (root-owned, `go-w`).
2. Add `<new_digest>` to `runtimes` in `host.json` (and update `provisional_pool.runtime_digest` if using warm slots).
3. Trigger `POST /v1/cell/reload`. Existing endpoints keep running on the old bundle while newly created endpoints and newly replenished provisional slots automatically rotate to `<new_digest>`.

### Enabling Debug Tracebacks

Set `CELL_DEBUG=1` in the `cell-agent` environment to print local Python tracebacks to stderr on unexpected `503` errors. Wire responses remain error-code-only so sensitive configuration or credentials are never leaked over HTTP.

### Common Preflight & Runtime Error Codes

| Error Code | Cause | Fix |
| :--- | :--- | :--- |
| `HOST_BOOT_ID_MISMATCH` | `host.boot_id` in `host.json` does not match `/proc/sys/kernel/random/boot_id`. | Regenerate `host.json` with the current kernel `boot_id` (e.g., after a host reboot). |
| `MANIFEST_PATH_UNTRUSTED` / `HOST_ROOT_UNTRUSTED` | Manifest, state, work, or runtime path (or an ancestor) is a symlink, not owned by `root`, or group/world-writable. | `chown root:root` and `chmod go-w` on the path and all parent directories. |
| `DEDICATED_WORK_ROOT_0711_REQUIRED` | `work_root` does not have exact mode `0711`. | Run `chmod 0711 <work_root>`. |
| `HOST_FORWARDING_REQUIRED` | IPv4 forwarding is disabled. | Run `sysctl -w net.ipv4.ip_forward=1`. |
| `CELL_SUBNET_CLASS_MISMATCH` | `subnet` CIDR prefix does not match `cell_class`. | Use `/24` for `s`, `/23` for `m`, or `/22` for `l`. |
| `ALLOCATION_SUBNET_OVERLAPS_HOST_ROUTE` | `subnet` overlaps an existing route on the host/Pod. | Choose a non-overlapping private CIDR (e.g., `10.252.0.0/23`). |
| `CELL_EPHEMERAL_PORT_OVERLAPS_PG_RANGE` | `pg_port_base + max_slots` reaches into `ip_local_port_range`. | Lower `pg_port_base` (e.g., `20000`) or raise `net.ipv4.ip_local_port_range`. |
| `CELL_POD_BUDGET_BELOW_CLASS` | Container cgroup CPU or memory limit is smaller than `cell_class` requires. | Raise container limits to at least `4 vCPU / 8 GiB` (`s`), `14 vCPU / 30 GiB` (`m`), or `30 vCPU / 64 GiB` (`l`). |
| `CONTROL_PLANE_CERTIFICATE_NOT_APPROVED` | Client cert is expired, lacks `URI:spiffe://lakeon/control-plane`, or its SHA-256 fingerprint is missing from `peers.json`. | Verify SANs (`openssl x509 -noout -text`) and update `peers.json`. |
| `HOST_NOT_RECONCILED_OR_CLOCK_UNHEALTHY` | Control-plane reconciliation lease expired (`> 5 s`) or wall clock drifted. | Ensure the control plane calls `POST /v1/host/reconcile` every `2–3 s` and NTP is synced. |
| `AGENT_BUSY` (`HTTP 503`) | All mTLS worker slots and overflow queue are saturated. | Retry with backoff or increase `max_agent_connections` (up to `256`). |
| `NO_PROVISIONAL_SLOT` (`HTTP 409`) | Warm pool is empty, disabled, or draining during `start-fast`. | Fall back to `prepare` -> `START` -> `READY`, or check `GET /v1/cell/status` for `provisional.last_error`. |
| `PROVISIONAL_JWKS_INVALID` | Missing or malformed `compute_jwt_public_jwk_path`. | Ensure the file is valid JSON containing a JWK or `{"keys": [...]}` array. |
| `UNKNOWN_LOCAL_NETWORK_NAMESPACE` | Stale `/run/netns/lakeon-*` namespace left behind from a prior crash. | Clean up orphaned `lakeon-*` netns entries before starting a fresh cell instance. |
