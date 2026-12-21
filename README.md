# Lakebase Compute Cell

`lakebase-compute-cell` is the shared compute cell runtime and `cell-agent` daemon (`lakeon_compute_agent`) for running multiple isolated Lakebase / Neon PostgreSQL endpoints on a single Linux host or Kubernetes Pod.

Instead of dedicating a container or VM per database endpoint, a compute cell runs one privileged `cell-agent` that manages up to hundreds of lightweight PostgreSQL slots using Linux kernel primitives:

- **Process & filesystem isolation**: Each endpoint runs inside a `bubblewrap` (`bwrap`) sandbox under a dedicated unprivileged UID/GID (`uid_base + slot`), with a read-only PostgreSQL runtime bundle bound at `/opt/neon` and a private per-slot work directory.
- **Resource isolation**: Under the `cgroup` driver (default for containers), each endpoint gets its own cgroup v2 subtree (`cell.slice/ep-<allocation_id>`) with plan-derived `cpu.max`, `cpu.weight`, `memory.low`/`high`/`max`, `memory.swap.max=0`, `memory.oom.group=1`, and `pids.max`. A legacy `systemd` driver is also supported for native hosts without cgroup v2 delegation.
- **Network isolation**: Each endpoint runs in its own Linux network namespace (`lakeon-*`) connected via a veth pair (`lv*`/`ln*`). A single shared `table ip lakeon` nftables `vmap` (`dnat_map` / `fwd_map`) routes `<private_address>:(pg_port_base + slot)` to the endpoint while enforcing strict `pg_sources` ingress and `egress` allowlists (and dropping IPv6).
- **Durable state & fencing**: Allocation claims, revocations, tombstones, and parking states (`HIBERNATED`, `SUSPENDED`) are persisted in SQLite WAL (`journal.sqlite` and `catalog.sqlite`). All mutating operations require a fresh control-plane reconciliation lease (`<= 5 s`) and mutual TLS with leaf certificate pinning.
- **Provisional compute pool (P0.1)**: Optional cell-autonomous warm pool of `Empty`-mode `compute_ctl` slots (`provisional.sqlite`) supporting single-round-trip `POST /v1/allocations/{id}/start-fast` binds with automatic budget, memory-pressure, and TTL eviction.
- **Zero-downtime operations**: Graceful `drain` lets in-flight transactions finish before stopping, and `reload` performs an in-place `os.execv` while preserving running PostgreSQL postmasters.

## Repository Layout

```text
.
├── cell-agent/
│   ├── lakeon_compute_agent/   # Core cell-agent Python package
│   │   ├── daemon.py           # CLI entrypoint, preflight gates, NativeProtocol RPCs
│   │   ├── tls_server.py       # Bounded mTLS HTTP/1.1 server & leaf-pinning PeerPolicy
│   │   ├── cgroup_driver.py    # cgroup v2 cell driver (cell.slice/ep-*)
│   │   ├── systemd_driver.py   # Legacy systemd host driver
│   │   ├── sandbox.py          # bwrap, netns, veth, and nftables vmap management
│   │   ├── neon.py             # compute_ctl / direct postgres config & readiness SQL
│   │   ├── provisional_pool.py # Autonomous warm pool manager for start-fast
│   │   ├── cell_sampler.py     # Decoupled cgroup telemetry & Prometheus :3090 exporter
│   │   ├── journal.py          # Durable allocation state machine (journal.sqlite)
│   │   ├── runtime.py          # Slot catalog (catalog.sqlite), locking, reconciliation
│   │   ├── policy.py           # Cell classes (s/m/l) and versioned slot ceilings
│   │   ├── resources.py        # CU-to-cgroup limit calculations
│   │   ├── readiness.py        # Persistent libpq / psql readiness transport
│   │   └── identities.py       # Per-slot UID/GID provisioning & traversal checks
│   └── tests/                  # Provisional pool unit tests
├── docker/
│   ├── Dockerfile.compute-cell # Shared compute cell container image
│   └── cell-init.py            # Minimal PID-1 signal forwarder & zombie reaper
├── deploy/
│   └── ecs-standalone/         # Standalone systemd deployment (no Kubernetes)
│       ├── deploy.sh           # Idempotent host installer (PKI, manifest, systemd units)
│       ├── cellctl.py          # Minimal mTLS CLI client & background reconciler
│       └── README.md           # Standalone ECS node notes
└── tests/                      # Unit tests (test_*.py) & Linux functional/canary tests
```

## Cell Classes & Capacity Policy

Capacity is governed by versioned policy revisions in `cell-agent/lakeon_compute_agent/policy.py` (`native-compute-v1` caps overcommitted hosts at 24 slots; `cell-p0-v1` approves up to 540 slots). In `cgroup` mode, the manifest declares a `cell_class` that couples slot count, IPv4 pool prefix, and container budget:

| Cell Class | Max Slots | Subnet Prefix | CPU Budget | Memory Ceiling |
| :--- | ---: | :--- | ---: | ---: |
| `s` | 120 | `/24` | 4,000 m (4 vCPU) | 8 GiB |
| `m` | 280 | `/23` | 14,000 m (14 vCPU) | 30 GiB |
| `l` | 540 | `/22` | 30,000 m (30 vCPU) | 64 GiB |

## Prerequisites

To run a compute cell on Linux:

- **Kernel & cgroups**: Linux with unified cgroup v2 (`/sys/fs/cgroup` mounted as `cgroup2fs`) and `net.ipv4.ip_forward=1`.
- **System tools** (must be on `PATH`): `bwrap` (bubblewrap), `ip` and `ss` (iproute2), `nft` (nftables), `conntrack`, and `openssl`.
- **Python**: Python `>= 3.7` with `psycopg2` (`python3-psycopg2`) for persistent libpq readiness checks.
- **PostgreSQL runtime bundle**: A root-owned, non-group/world-writable directory containing `v17/bin/postgres`, `v17/bin/initdb`, `bin/compute_ctl`, and required shared libraries under `lib/`.
- **Host / container ceilings**: Sufficient `RLIMIT_NOFILE` (`>= max_slots * 8 + 512`), `kernel.pid_max` (`>= 4 * max_slots + 1024`), `cgroup.max.descendants` (`>= max_slots + 8`), free disk space (`>= minimum_free_disk_bytes`), and a `pg_port_base` range below `net.ipv4.ip_local_port_range`.

## Building the Container Image

Build from the repository root using `docker/Dockerfile.compute-cell`. The Dockerfile layers `cell-agent`, `cell-init`, and required sandbox/networking packages onto a base Neon/Lakebase PostgreSQL compute image (supports both `apt-get` and `dnf` base images):

```bash
docker build \
  -f docker/Dockerfile.compute-cell \
  --build-arg BASE_IMAGE=lakeon-compute-v17:c18 \
  -t lakebase-compute-cell:p0 .
```

The resulting image:

- Installs `/usr/local/bin/cell-init` (PID-1 reaper) and `/usr/local/bin/cell-agent`.
- Places the read-only Python package at `/opt/lakebase/cell-agent` (`PYTHONPATH=/opt/lakebase/cell-agent`, `CELL_DRIVER=cgroup`).
- Exposes ports `8443` (mTLS control API) and `3090` (Prometheus metrics).
- Uses `ENTRYPOINT ["/usr/local/bin/cell-init", "--", "/usr/local/bin/cell-agent"]` and `CMD ["serve", "--manifest", "/etc/lakebase-cell/host.json"]`.

## Configuration

### Host Manifest (`host.json`)

The manifest file and every ancestor directory must be owned by `root` (`uid 0`), must not be symlinks, and must not be group- or world-writable (`0o022` mask clear).

```json
{
  "driver": "cgroup",
  "pg_launch": "compute_ctl",
  "nft_layout": "vmap",
  "cell_class": "s",
  "cgroup_root": "/sys/fs/cgroup",
  "clock_trusted": true,
  "readiness_transport": "auto",
  "sample_interval_seconds": 1.0,
  "host": {
    "host_id": "cell-s-01",
    "boot_id": "<value from /proc/sys/kernel/random/boot_id>",
    "agent_epoch": 1,
    "compute_class": "overcommitted",
    "policy_version": "cell-p0-v1",
    "max_slots": 120
  },
  "subnet": "10.252.1.0/24",
  "private_address": "192.168.0.246",
  "agent_port": 8443,
  "pg_port_base": 20000,
  "uid_base": 200000,
  "pg_sources": ["192.168.0.0/24", "127.0.0.1/32"],
  "egress": [
    {"address": "10.96.0.10", "protocol": "udp", "port": 53},
    {"address": "10.96.0.10", "protocol": "tcp", "port": 53}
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
  "minimum_free_disk_bytes": 21474836480
}
```

Key fields:

- `driver`: `cgroup` (container / private cgroup namespace) or `systemd` (native host). Falls back to `CELL_DRIVER` env var or `systemd`.
- `pg_launch`: `compute_ctl` (production Neon/Lakebase launcher) or `postgres` (direct postmaster launch without a Neon storage/control plane, used in standalone P0 setups).
- `advertise_address`: Optional override for the PostgreSQL host address returned in endpoint descriptors (defaults to `private_address`).
- `work_root`: Must have mode `0711` and be traversable by all reserved slot UIDs.
- `provisional_pool` *(optional, requires `driver: "cgroup"` and `pg_launch: "compute_ctl"`)*: Enables the autonomous warm pool for `/start-fast`:

```json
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
  "compute_jwt_public_jwk_path": "/etc/lakebase-cell/compute-jwk.json",
  "runtime_digest": "<32-or-64-char-hex-digest>"
}
```

### mTLS & Peer Enrollment (`peers.json`)

The API server listens only on a private IPv4 address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `127.0.0.0/8`) with TLS >= 1.2 and mandatory client certificates:

1. Client certificates must chain to `tls_ca` and carry the exact SAN URI `spiffe://lakeon/control-plane`.
2. Their DER SHA-256 fingerprint must be listed in `peer_inventory` (`peers.json`):

```bash
FP=$(openssl x509 -in /etc/lakebase-cell/tls/client.crt -outform DER | sha256sum | cut -d' ' -f1)
printf '{"fingerprints":["%s"]}\n' "$FP" > /etc/lakebase-cell/peers.json
chmod 0600 /etc/lakebase-cell/peers.json
```

Set `CELL_DEBUG=1` in the environment to print local Python tracebacks to stderr on unexpected 503 errors (wire responses remain error-code-only).

## Deployment

### Agent CLI Actions

`cell-agent` (or `python3 -m lakeon_compute_agent`) must run as `root` and supports four subcommands:

```bash
# 1. Create per-slot system users/groups (lakeon-compute-<uid>)
cell-agent provision-identities --manifest /etc/lakebase-cell/host.json

# 2. Initialize journal.sqlite, catalog.sqlite, and locks/ under state_root
cell-agent initialize --manifest /etc/lakebase-cell/host.json

# 3. Validate all host, cgroup, port, UID, subnet, and bwrap preflight gates
cell-agent check --manifest /etc/lakebase-cell/host.json

# 4. Run preflight and start the mTLS server (and provisional pool if enabled)
cell-agent serve --manifest /etc/lakebase-cell/host.json
```

### Option 1: Standalone Host Deployment (systemd, no Kubernetes)

`deploy/ecs-standalone/deploy.sh` idempotently installs a standalone `cgroup`-driver cell on a cgroup v2 Linux host under systemd (`lakebase-cell.service` and `lakebase-cell-metrics.service`), generating mTLS PKI, `host.json`, a read-only PG17 runtime bundle, reserved slot users, a private cgroup-namespace wrapper (`lakebase-cell-ns`), and a graceful `ExecStop` drain hook (`cell-drain-wait`).

Run as `root` on the target host:

```bash
# Copy the repository to /opt/lakebase-src (or set SRC_ROOT) and provide PG_SRC
CELL_CLASS=s MAX_SLOTS=4 PG_SRC=/data1/cell-work/pg17 SRC_ROOT=/opt/lakebase-src \
  bash deploy/ecs-standalone/deploy.sh

systemctl start lakebase-cell lakebase-cell-metrics
systemctl status lakebase-cell lakebase-cell-metrics
```

Configurable environment variables in `deploy.sh` include `CELL_CLASS`, `MAX_SLOTS`, `UID_BASE`, `PG_PORT_BASE`, `CELL_IP`, `DATA_ROOT`, `STATE_ROOT`, `CONF_ROOT`, `LOG_FILE`, `OPT_ROOT`, `PG_SRC`, `SRC_ROOT`, `DNS_A`, and `DNS_B`. See [`deploy/ecs-standalone/README.md`](deploy/ecs-standalone/README.md) for node paths, SSH tunneling, and operational details.

### Option 2: Container / Kubernetes Deployment

When deploying the `lakebase-compute-cell` image in Docker or Kubernetes:

1. Run the container with its own cgroup v2 namespace, `net.ipv4.ip_forward=1`, and privileges sufficient for cgroup v2 delegation, network namespaces, nftables, and `bubblewrap`.
2. Mount the root-owned `host.json`, TLS certificates, `peers.json`, read-only PostgreSQL runtime bundles, and persistent `state_root` / `work_root` volumes (`work_root` mode `0711`).
3. Run `provision-identities` (if slot UIDs are not baked into `/etc/passwd`) and `initialize` once per cell before `serve`.
4. Run `python3 -m lakeon_compute_agent.cell_sampler --root /sys/fs/cgroup --bind 0.0.0.0 --port 3090` as a sidecar or companion process to expose Prometheus metrics.
5. Configure a `preStop` lifecycle hook that calls `POST /v1/cell/drain` and polls `GET /v1/cell/drain/status` until `active_txn_count == 0` and `resident_count == 0` before termination.

## Usage & Operations

### Driving a Cell with `cellctl.py`

`deploy/ecs-standalone/cellctl.py` is a lightweight mTLS CLI that maintains the required reconciliation lease (`<= 5 s`) automatically while exercising endpoint lifecycle commands:

```bash
# Optional: tunnel from a workstation to a private cell IP
ssh -N -L 8443:<cell-private-ip>:8443 root@<node-host>

# Query cell health, status, and resource accounting
python3 deploy/ecs-standalone/cellctl.py \
  --host 127.0.0.1 --ca ca.crt --cert client.crt --key client.key health
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 resources
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 endpoints

# Create and stop an endpoint (runs prepare -> start -> ready with live reconciler)
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 create-endpoint ep-a --plan-cu 1.0 --connections 6
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 stop-endpoint ep-a

# Graceful drain and hot in-place agent reload
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 drain
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 drain-status
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 reload
```

### mTLS HTTP API Reference

All endpoints are served over mTLS on `https://<private_address>:<agent_port>` (default `8443`) and return JSON with an `X-Lakeon-Agent-Session` header.

| Method & Path | Description |
| :--- | :--- |
| `GET /v1/host` | Registered host identity |
| `GET /v1/host/health` | Host health, clock, reconciliation lease, and pressure gate status |
| `GET /v1/host/resources` | Host/cgroup memory, PSI pressure, disk availability, and provisional budget |
| `GET /v1/host/reconciliation` | Current session ID, revision, and live allocation inventory |
| `POST /v1/host/reconcile` | Renew control-plane reconciliation lease (`<= 5 s`) |
| `GET /v1/cell/health` | Fixed-size pollable cell health summary |
| `GET /v1/cell/status` | Session ID, driver, `pg_launch`, drain state, runtimes, and provisional pool summary |
| `GET /v1/cell/resources` | Per-endpoint kernel accounting and sampler snapshot |
| `POST /v1/cell/drain` | Enter drain mode (refuse new wakes, evict idle provisional slots) |
| `GET /v1/cell/drain/status` | Poll `draining`, `active_txn_count`, `resident_count`, and `unknown_endpoints` |
| `POST /v1/cell/reload` | Hot `os.execv` reload of `cell-agent` without stopping running endpoints |
| `POST /v1/allocations/{id}/prepare` | Reserve slot, materialize config/PGDATA, and prepare netns/nftables door |
| `GET /v1/allocations/{id}/prepared` | Fetch prepared slot descriptor |
| `PUT /v1/allocations/{id}` | `START` a prepared allocation |
| `POST /v1/allocations/{id}/ready` | Verify PostgreSQL readiness and tenant/timeline identity |
| `POST /v1/allocations/{id}/stop` | `STOP` allocation, prove 0 PIDs, clean up netns/work dir, and tombstone |
| `POST /v1/allocations/{id}/cancel-unprepared` | Cancel an allocation that never completed `prepare` |
| `GET /v1/allocations/{id}` | Inspect allocation journal state |
| `POST /v1/allocations/{id}/start-fast` | Claim and bind a warm provisional slot in one round trip |
| `POST /v1/endpoints/{id}/hibernate` | Stop postmaster while preserving slot, netns, and local disk for fast wake |
| `POST /v1/endpoints/{id}/reconfigure` | Apply allowed `PGC_SIGHUP` PostgreSQL settings and send `SIGHUP` |

### Prometheus Metrics

Run the standalone metrics exporter (plain HTTP, intended for local/ops scraping only):

```bash
PYTHONPATH=cell-agent python3 -m lakeon_compute_agent.cell_sampler \
  --root /sys/fs/cgroup --bind 127.0.0.1 --port 3090 --interval 1.0
```

Scrape `http://127.0.0.1:3090/metrics`. Exported metrics include:

- Cell gauges: `cell_n_resident`, `cell_n_active_queries`, `cell_n_endpoints`, `cell_snapshot_timestamp_ms`.
- Per-endpoint gauges/counters (labeled by `endpoint`): `endpoint_cpu_throttled_ratio`, `endpoint_memory_anon_bytes`, `endpoint_memory_file_bytes`, `endpoint_memory_shmem_bytes`, `endpoint_memory_current_bytes`, `endpoint_pids_current`, `endpoint_memory_events`.
- Provisional pool metrics (when enabled): `cell_provisional_slots`, `cell_provisional_effective_cap`, `cell_provisional_allocatable_buffer_bytes`, `cell_provisional_stuck_claiming_reclaimed_total`, `cell_provisional_evictions_total`.

## Testing

### Unit Tests

Run the unit test suites locally (no root or Linux kernel primitives required):

```bash
# Core agent, journal, protocol, cgroup, sandbox, and mTLS unit tests
PYTHONPATH=cell-agent python3 -m unittest discover -s tests -p 'test_*.py' -v

# Provisional pool unit tests
PYTHONPATH=cell-agent python3 -m unittest discover -s cell-agent/tests -v
```

### Linux Functional & Canary Tests

End-to-end tests under `tests/` exercise real Linux namespaces, `bwrap`, `nft`, `cgroup` v2, and PostgreSQL/Neon runtimes and must be run as `root` on a configured Linux host:

- `tests/functional_sandbox_linux.py`
- `tests/functional_network_linux.py`
- `tests/functional_supervisor_linux.py`
- `tests/functional_runtime_services_linux.py`
- `tests/functional_neon_canary_linux.py`
- `tests/production_neon_canary.py`
