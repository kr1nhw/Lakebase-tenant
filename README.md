# Lakebase Compute Cell

`lakebase-compute-cell` is an open-source shared compute cell runtime and `cell-agent` daemon (`lakeon_compute_agent`) for running dozens to hundreds of isolated [Neon](https://github.com/neondatabase/neon) / Lakebase PostgreSQL compute endpoints on a single Linux host or Kubernetes Pod.

Instead of dedicating a container or microVM to every database endpoint, a compute cell runs one privileged `cell-agent` that packs lightweight, strongly isolated PostgreSQL slots using standard Linux kernel primitives—while remaining natively compatible with Neon's `compute_ctl`, `pageserver`, and `safekeeper` storage engine.

> Looking for step-by-step instructions on building images, configuring PKI, integrating with Neon, and deploying to Kubernetes, Docker, or bare-metal Linux? See the **[Deployment & Operations Guide (`DEPLOYMENT.md`)](DEPLOYMENT.md)**.

## Architecture

```mermaid
flowchart TB
    CP["Control Plane / Neon Console<br/>(mTLS + SPIFFE + Leaf Pinning)"]
    Proxy["Neon Proxy / Client Gateway"]
    Prom["Prometheus"]

    subgraph Cell["Compute Cell Host / Kubernetes Pod (cgroup v2 namespace)"]
        Agent["cell-agent (:8443 mTLS)<br/>cell_state.sqlite (WAL)"]
        Sampler["cell_sampler (:3090 HTTP)<br/>cgroup v2 telemetry"]
        NFT["nftables vmap (table ip lakeon)<br/>dnat_map / fwd_map"]

        subgraph Slice["cell.slice (cgroup v2 subtree)"]
            S0["ep-alloc-0<br/>bwrap + UID 200000<br/>netns lakeon-*<br/>compute_ctl + PG17"]
            S1["ep-alloc-1<br/>bwrap + UID 200001<br/>netns lakeon-*<br/>compute_ctl + PG17"]
            P0["ep-prov-0 (Warm Pool)<br/>Empty compute_ctl<br/>ready for start-fast"]
        end

        Bundle["Read-Only PG Runtime Bundle<br/>(/opt/neon)"]
    end

    Storage["Neon Storage Layer<br/>(Pageserver + Safekeeper)"]

    CP -->|"mTLS :8443<br/>reconcile / prepare / start-fast / stop"| Agent
    Proxy -->|"TCP :20000+slot<br/>(pg_sources allowlist)"| NFT
    Prom -->|"GET /metrics"| Sampler
    Agent --> Slice
    Sampler -.->|"read cgroup stats"| Slice
    NFT -->|"DNAT via veth lv*/ln*"| Slice
    Bundle -.->|"ro-bind /opt/neon"| Slice
    Slice -->|"egress allowlist<br/>WAL & pages"| Storage
```

### Core Capabilities

- **Process & Filesystem Isolation**: Every endpoint executes inside a `bubblewrap` (`bwrap`) sandbox under a dedicated unprivileged UID/GID (`uid_base + slot`), with a read-only PostgreSQL/Neon runtime bundle bound at `/opt/neon` and a private per-slot work directory (`0711` parent, `0700` slot workdir).
- **Resource Isolation (`cgroup` v2)**: Under the default `cgroup` driver, each endpoint receives a dedicated cgroup v2 subtree (`cell.slice/ep-<allocation_id>`) with plan-derived `cpu.max`, `cpu.weight`, `memory.low`/`high`/`max` (including a `448 MiB` `memory.high` floor and temporary `1 CU` startup boost for fractional plans), `memory.swap.max=0`, `memory.oom.group=1`, and `pids.max`. A legacy `systemd` driver is also supported on native hosts without cgroup v2 delegation.
- **Network Isolation**: Each endpoint lives in its own Linux network namespace (`lakeon-*`) attached via a veth pair (`lv*`/`ln*`). A single shared `table ip lakeon` nftables `vmap` (`dnat_map` / `fwd_map`) routes `<private_address>:(pg_port_base + slot)` into the slot while enforcing explicit `pg_sources` ingress and `egress` allowlists and dropping IPv6.
- **Unified Durable State & Four-Tier `S1–S4` Lifecycle**: Allocation claims, catalog descriptors, revocations, tombstones, four-tier endpoint states (`S1 ACTIVE` <-> `S2 RESIDENT_IDLE` -> `S3 HIBERNATED` -> `S4 SUSPENDED/FREE`), and provisional slots are persisted in a single embedded SQLite WAL database (`cell_state.sqlite`) with one mutex-guarded writer and lock-free MVCC snapshot readers. All mutating RPCs require a fresh control-plane reconciliation lease (`<= 5 s`) and mutual TLS (`>= 1.2`) with leaf certificate pinning.
- **Cell-Autonomous `S1 ↔ S2` Warm Idle (`RESIDENT_IDLE`)**: Idle endpoints automatically transition `S1 -> S2` locally inside `cell-agent` while keeping `postmaster` + `PGC_POSTMASTER` (`shared_buffers`) warm in DRAM and keeping the slot door (`:20000 + slot`) **open**, dropping `cpu.weight = 1` and `memory.low = 0` (while preserving work-conserving `cpu.max = 1.2 * plan_cu` and `memory.swap.max = 0`). Incoming SQL hits the open door immediately (`~8 ms`, zero control-plane wake RPC) and automatically promotes the cgroup back to `S1` (`cpu.weight = 100 * plan_cu`, `memory.low = 256 MiB * plan_cu`). Under cell DRAM pressure (`resident_budget`), oldest-LRU `S2` slots can hibernate to `S3` (`HIBERNATED` on local disk).
- **Autonomous Provisional Warm Pool (`start-fast`)**: Optional background pool of `Empty`-mode `compute_ctl` slots with pre-provisioned network fabric (`net_key`, 0 ms / 0-fork network reuse) and direct in-process `:55434` HTTP `/configure`. Supports single-round-trip `POST /v1/allocations/{id}/start-fast` binds, parallel replenishment, and automatic budget, memory-pressure, runtime-rotation, and TTL eviction.
- **High-Concurrency mTLS & Async Cleanup**: Class-sized `ThreadPoolExecutor` (`64` / `128` / `192` workers for `s` / `m` / `l`, up to `256`) with HTTP/1.1 Keep-Alive, bounded overflow queueing (`503 AGENT_BUSY`), and asynchronous retired-workdir reclamation via `WorkDirReaper` (`work_root/.trash/`).
- **Zero-Downtime Operations**: Graceful `drain` holds shutdown until in-flight PostgreSQL transactions finish, `reload` performs an in-place `os.execv` while preserving running postmasters, and `hibernate` / `reconfigure` support disk-preserving parking and live `PGC_SIGHUP` GUC updates.

## Repository Layout

```text
.
├── README.md                          # Project overview, architecture, API, and testing
├── DEPLOYMENT.md                      # Comprehensive image build, Neon integration & deployment guide
├── cell-agent/
│   ├── lakeon_compute_agent/          # Core cell-agent Python package
│   │   ├── daemon.py                  # CLI entrypoint, preflight gates, NativeProtocol RPCs
│   │   ├── state_store.py             # Unified SQLite WAL store (cell_state.sqlite) & slot FSM
│   │   ├── tls_server.py              # High-concurrency mTLS HTTP/1.1 server & PeerPolicy
│   │   ├── cgroup_driver.py           # cgroup v2 driver (cell.slice/ep-*)
│   │   ├── cgroup_launch.py           # Helper for entering cgroup/netns during launch
│   │   ├── systemd_driver.py          # Legacy systemd host driver
│   │   ├── sandbox.py                 # bwrap, netns, veth, and nftables vmap management
│   │   ├── neon.py                    # compute_ctl / direct postgres config & readiness SQL
│   │   ├── netns_http.py              # Direct HTTP transport to compute_ctl :55434
│   │   ├── provisional_pool.py        # Autonomous warm pool manager for start-fast
│   │   ├── cell_sampler.py            # Decoupled cgroup telemetry & Prometheus :3090 exporter
│   │   ├── journal.py                 # Durable allocation journal adapter
│   │   ├── runtime.py                 # Slot catalog adapter, process lock, reconciliation lease
│   │   ├── protocol.py                # Authenticated command parsing & CommandGate
│   │   ├── supervisor.py              # Fencing supervisor & execution_digest calculation
│   │   ├── policy.py                  # Cell classes (s/m/l) and versioned slot ceilings
│   │   ├── resources.py               # CU-to-cgroup limit calculations (cell_limits)
│   │   ├── readiness.py               # Persistent libpq / psql readiness transport
│   │   ├── identities.py              # Per-slot UID/GID provisioning & traversal checks
│   │   ├── private_launch.py          # Optional private service env wrapper
│   │   └── model.py                   # Typed HostIdentity, ComputeIdentity, AllocationSpec
│   └── tests/                         # Provisional pool unit tests
├── docker/
│   ├── Dockerfile.compute-cell        # Shared compute cell container image Dockerfile
│   └── cell-init.py                   # Minimal PID-1 signal forwarder & zombie reaper
├── deploy/
│   └── ecs-standalone/                # Standalone bare-metal/VM systemd deployment
│       ├── deploy.sh                  # Idempotent host installer (PKI, manifest, systemd units)
│       ├── cellctl.py                 # Minimal mTLS CLI client & background reconciler
│       └── README.md                  # Standalone node notes
└── tests/                             # Unit tests (test_*.py) & Linux functional/canary tests
```

## How It Works with Neon

`lakebase-compute-cell` supports two PostgreSQL launch modes via the `pg_launch` field in `host.json`:

1. **`pg_launch: "compute_ctl"` (Production Neon Mode)**:
   - Each endpoint launches Neon's `compute_ctl` binary from the read-only runtime bundle (`/opt/neon/bin/compute_ctl`) inside its `bwrap` sandbox and network namespace.
   - `compute_ctl` binds four distinct internal ports inside the slot's network namespace: `55433` (PostgreSQL), `55434` (external HTTP `/status`, `/configure`), `55435` (internal HTTP), and `55436` (`vm_monitor`).
   - Your control plane passes a standard Neon `ComputeConfig` (`spec` + `compute_ctl_config`, including Pageserver and Safekeeper endpoints and credentials) in the `prepare` or `start-fast` request. `cell-agent` verifies that `neon.tenant_id` and `neon.timeline_id` match the allocation identity, injects the slot's private listener settings, and verifies PostgreSQL readiness via `READINESS_SQL`.
   - When the **provisional pool** is enabled, `cell-agent` boots `compute_ctl` into `ComputeStatus::Empty` using your Compute JWT public JWKS (`compute_jwt_public_jwk_path`). On `POST /v1/allocations/{id}/start-fast`, `cell-agent` claims an idle slot, migrates its cgroup, posts the full `ComputeConfig` directly to `http://<slot-ip>:55434/configure`, and confirms `READINESS_SQL` in a single round trip.
2. **`pg_launch: "postgres"` (Standalone / Local Dev Mode)**:
   - Launches `postgres` directly from the runtime bundle (`v17/bin/postgres`) and initializes local `PGDATA` via `initdb` without requiring Neon Pageserver or Safekeeper services. Ideal for local development, CI, and standalone host testing (used by `deploy/ecs-standalone/deploy.sh`).

See [Working Together with Neon](DEPLOYMENT.md#5-working-together-with-neon) in `DEPLOYMENT.md` for full `ComputeConfig` examples, egress allowlist rules, and control-plane reconciliation details.

## Cell Classes & Capacity Policy

Capacity is governed by versioned policy revisions in `cell-agent/lakeon_compute_agent/policy.py` (`native-compute-v1` caps overcommitted hosts at `24` slots; `cell-p0-v1` approves up to `540` slots). In `cgroup` mode, `cell_class` couples max slots, IPv4 pool prefix, and container budget:

| Cell Class | Max Slots | Subnet Prefix | CPU Budget | Memory Ceiling | Default mTLS Workers |
| :--- | ---: | :--- | ---: | ---: | ---: |
| `s` | 120 | `/24` | 4,000 m (4 vCPU) | 8 GiB | 64 |
| `m` | 280 | `/23` | 14,000 m (14 vCPU) | 30 GiB | 128 |
| `l` | 540 | `/22` | 30,000 m (30 vCPU) | 64 GiB | 192 |

Per-endpoint cgroup v2 ceilings are derived from `plan_cu` and `max_connections` (`resources.py:cell_limits`), with default 20% CPU and memory headroom (`x = 0.2`, `x_m = 0.2`):

| Cgroup File | Formula |
| :--- | :--- |
| `cpu.max` | `(1 + 0.2) * plan_cu` cores per `100 ms` period |
| `cpu.weight` | `100 * plan_cu` (clamped to `[1, 10000]`) |
| `memory.low` | `256 MiB * plan_cu` (capped at `memory.high`) |
| `memory.high` | `max(448 MiB, 1792 MiB * plan_cu)` (capped at `memory.max`) |
| `memory.max` | `(1 + 0.2) * 2 GiB * plan_cu` |
| `memory.swap.max` | `0` (`memory.oom.group = 1`) |
| `pids.max` | `24 + 3 * max_connections` |

### Four-Tier Endpoint Lifecycle (`S1–S4`)

| Tier | `cell_slots.state` | Process & Cgroup Profile | Local Disk (`PGDATA + LFC`) | Door (`pg_port_base + slot`) | Wake / Transition Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`S1 · ACTIVE`** | `ACTIVE` | `postmaster` running active queries; `cpu.weight = 100 * CU`, `cpu.max = 1.2 * CU`, `memory.low = 256 MiB * CU`, `swap.max = 0` | Live R/W | Open | Already active (`~8 ms` E2E SQL). |
| **`S2 · RESIDENT_IDLE`** | `RESIDENT_IDLE` | **Autonomous warm idle**: `postmaster` stays alive holding `shared_buffers` in DRAM; `cpu.weight = 1`, `memory.low = 0`, work-conserving `cpu.max = 1.2 * CU` | Live warm | **Open** | **Automatic in-cell `S1 <-> S2`**: incoming SQL runs immediately (`~8 ms`, zero `/wake_compute` round trip); sampler promotes cgroup back to `S1`. |
| **`S3 · HIBERNATED`** | `HIBERNATED` | `postmaster` stopped (`0` PIDs, `0` CPU, `0` DRAM) via `resident_budget` LRU or idle hibernate | **Preserved** (`PGDATA + LFC` + `net_key` kept on local NVMe) | Closed (`RST` -> control-plane wake) | **`S3 -> S1` local-disk resume (`~140–165 ms`)**: `POST /v1/allocations/{id}/resume-fast` boots in place with Unix-socket `libpq` readiness (consumes 0 provisional slots). |
| **`S4 · SUSPENDED`** | `FREE` (released) | `0` PIDs, `0` CPU, `0` DRAM | **Recycled** (`.trash/` -> `FREE`; data in Pageserver + Safekeeper) | Freed | **`S4 -> S1` Pageserver restore (`~236 ms`)**: claims any prewarmed `PROV_IDLE` slot via `POST /v1/allocations/{id}/start-fast` + Pageserver `basebackup`. |

## Quick Start

### 1. Build the Container Image

Build from the repository root using `docker/Dockerfile.compute-cell`, passing your Neon PostgreSQL compute image as `BASE_IMAGE` (supports both Debian/Ubuntu `apt-get` and RHEL/EulerOS `dnf` bases):

```bash
docker build \
  -f docker/Dockerfile.compute-cell \
  --build-arg BASE_IMAGE=lakeon-compute-v17:c18 \
  -t lakebase-compute-cell:latest .
```

See [Building Container Images](DEPLOYMENT.md#2-building-container-images) for how to build or adapt `BASE_IMAGE` from upstream Neon and how to package standalone runtime bundles.

### 2. Deploy a Standalone Cell (Linux Host, No Kubernetes)

On a cgroup v2 Linux host with a PostgreSQL 17 runtime directory (`PG_SRC` containing `v17/` and `libs/`):

```bash
CELL_CLASS=s MAX_SLOTS=4 PG_SRC=/data1/cell-work/pg17 SRC_ROOT=/opt/lakebase-src \
  sudo -E bash deploy/ecs-standalone/deploy.sh

sudo systemctl start lakebase-cell lakebase-cell-metrics
sudo systemctl status lakebase-cell lakebase-cell-metrics
```

For Kubernetes and Docker container deployments, see [Deployment Modes](DEPLOYMENT.md#6-deployment-modes) in `DEPLOYMENT.md`.

### 3. Drive the Cell with `cellctl.py`

`deploy/ecs-standalone/cellctl.py` maintains the required control-plane reconciliation lease (`<= 5 s`) automatically while exercising endpoint lifecycle commands:

```bash
# Check health, status, and kernel resource accounting
python3 deploy/ecs-standalone/cellctl.py \
  --host 127.0.0.1 \
  --ca /etc/lakebase-cell/tls/ca.crt \
  --cert /etc/lakebase-cell/tls/client.crt \
  --key /etc/lakebase-cell/tls/client.key health

python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 resources
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 endpoints

# Create and stop an endpoint (runs prepare -> start -> ready)
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 create-endpoint ep-a --plan-cu 1.0 --connections 6
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 stop-endpoint ep-a

# Graceful drain and zero-downtime hot reload
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 drain
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 drain-status
python3 deploy/ecs-standalone/cellctl.py --host 127.0.0.1 reload
```

## mTLS HTTP API Reference

All endpoints are served over mTLS (`TLS >= 1.2`) on `https://<private_address>:<agent_port>` (default `8443`). Client certificates must chain to `tls_ca`, carry the exact SAN URI `spiffe://lakeon/control-plane`, and match a SHA-256 leaf fingerprint in `peers.json`. Every response includes an `X-Lakeon-Agent-Session` header.

| Method & Path | Description |
| :--- | :--- |
| `GET /v1/host` | Registered host identity and full allocation records |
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
| `POST /v1/allocations/{id}/stop` | `STOP` allocation, prove 0 PIDs, clean up netns/workdir, and tombstone |
| `POST /v1/allocations/{id}/cancel-unprepared` | Cancel an allocation that never completed `prepare` |
| `GET /v1/allocations/{id}` | Inspect allocation journal state |
| `POST /v1/allocations/{id}/start-fast` | Claim and bind a warm provisional slot in one round trip (`S4 -> S1`) |
| `POST /v1/allocations/{id}/resume-fast` | Resume a local-disk `HIBERNATED` (`S3`) slot in place and wait for `libpq` readiness in one round trip (`S3 -> S1`) |
| `POST /v1/endpoints/{id}/park-s2` | Demote an active resident endpoint to `S2` (`RESIDENT_IDLE`: `cpu.weight=1`, `memory.low=0`, door open) |
| `POST /v1/endpoints/{id}/hibernate` | Stop postmaster (`S1/S2 -> S3 HIBERNATED`) while preserving slot, netns, and local disk for fast wake |
| `POST /v1/endpoints/{id}/reconfigure` | Apply allowed `PGC_SIGHUP` PostgreSQL settings and send `SIGHUP` |

## Observability & Prometheus Metrics

Run the standalone metrics exporter (plain HTTP, intended for local or cluster-internal scraping):

```bash
PYTHONPATH=cell-agent python3 -m lakeon_compute_agent.cell_sampler \
  --root /sys/fs/cgroup --bind 127.0.0.1 --port 3090 --interval 1.0
```

Scrape `http://127.0.0.1:3090/metrics`:

- **Cell gauges**: `cell_n_resident`, `cell_n_active_queries`, `cell_n_endpoints`, `cell_snapshot_timestamp_ms`.
- **Per-endpoint metrics** (labeled by `endpoint`): `endpoint_cpu_throttled_ratio`, `endpoint_memory_anon_bytes`, `endpoint_memory_file_bytes`, `endpoint_memory_shmem_bytes`, `endpoint_memory_current_bytes`, `endpoint_pids_current`, `endpoint_memory_events`.
- **Provisional pool metrics** (when enabled): `cell_provisional_slots`, `cell_provisional_effective_cap`, `cell_provisional_allocatable_buffer_bytes`, `cell_provisional_stuck_claiming_reclaimed_total`, `cell_provisional_evictions_total`.

## Testing

### Unit Tests

Run the unit test suites locally on macOS or Linux (no root privileges or kernel namespaces required):

```bash
# Core agent, state store, journal, protocol, cgroup, sandbox, P0.2, and mTLS tests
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
