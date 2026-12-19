# Standalone cell on an ECS node (no Kubernetes)

`deploy.sh` installs one shared-compute cell natively on a cgroup v2 host and
runs it under systemd; `cellctl.py` is the client that drives it.

Deployed and running on **124.70.101.73** (`ecs-9244-cdd9`, private
`192.168.0.246`, Huawei Cloud EulerOS 3.0, kernel 6.6, cgroup v2).

## What the deployment is

```
systemd unit  lakebase-cell.service      -> /usr/local/bin/lakebase-cell-ns serve
              └─ agent in its own cgroup namespace, root = /sys/fs/cgroup/lakebase-cell
              ├─ cell.slice/ep-<endpoint>     one cgroup subtree per endpoint
              ├─ agent/                       inert leaf holding the agent's own processes
              └─ endpoints: bwrap sandbox + own netns + PG17 from the runtime bundle

systemd unit  lakebase-cell-metrics.service -> Prometheus exposition on 127.0.0.1:3090
```

Paths:

| Path | Contents |
|---|---|
| `/etc/lakebase-cell/host.json` | cell manifest (identity, subnet, ports, limits, runtimes) |
| `/etc/lakebase-cell/tls/` | CA, server cert/key, client cert/key |
| `/etc/lakebase-cell/peers.json` | SHA-256 of the one enrolled client leaf |
| `/opt/lakebase/cell-agent/` | the agent package (`lakeon_compute_agent`) |
| `/opt/lakebase/runtimes/pg17-<digest>/` | read-only PG17 runtime bundle bound at `/opt/neon` |
| `/data1/lakebase-cell/work/` | per-slot work directories and PGDATA (real block device) |
| `/var/lib/lakebase-cell/state/` | journal.sqlite + catalog.sqlite |
| `/var/log/lakebase-cell.log` | agent log (journald cannot attribute it: the agent is outside the unit cgroup) |

## API address

The agent listens on the node's private address **`https://192.168.0.246:8443`**
(mutual TLS, leaf pinned). The security group on this ECS only opens port 22, so
reach it through an SSH tunnel:

```bash
ssh -N -L 8443:192.168.0.246:8443 root@124.70.101.73
# then, from the Mac:
cellctl --host 127.0.0.1 health
```

`cellctl` defaults to `--host 127.0.0.1 --ca /etc/lakebase-cell/tls/ca.crt ...`.
Copy the client material to the Mac to call it from there:

```bash
scp root@124.70.101.73:/etc/lakebase-cell/tls/{ca.crt,client.crt,client.key} ~/.lakebase-cell/
cellctl --host 127.0.0.1 --ca ~/.lakebase-cell/ca.crt \
        --cert ~/.lakebase-cell/client.crt --key ~/.lakebase-cell/client.key health
```

The server certificate carries `IP:192.168.0.246, IP:127.0.0.1`, so both the
tunnel target and `127.0.0.1` verify.

## Commands

```bash
cellctl --host 127.0.0.1 health          # host identity + clock/reconcile/pressure gates
cellctl --host 127.0.0.1 reconcile       # take a reconciliation lease (<=5 s)
cellctl --host 127.0.0.1 endpoints       # allocations the cell holds
cellctl --host 127.0.0.1 resources       # per-endpoint kernel accounting (anon/file/shmem, pressures)
cellctl --host 127.0.0.1 drain-status    # {draining, active_txn_count, resident_count}
cellctl --host 127.0.0.1 drain           # refuse new wakes, let in-flight work finish
cellctl --host 127.0.0.1 reload          # hot os.execv the agent in place
cellctl --host 127.0.0.1 create-endpoint ep-a --plan-cu 1
cellctl --host 127.0.0.1 stop-endpoint ep-a
```

`curl` works too (any mTLS client):

```bash
curl --cacert ca.crt --cert client.crt --key client.key \
     https://127.0.0.1:8443/v1/host/health
```

Prometheus metrics (scrape from the node or the same tunnel):

```bash
curl -s http://127.0.0.1:3090/metrics | grep '^cell_'
# cell_n_resident / cell_n_active_queries / cell_n_endpoints / endpoint_*
```

## How the cell is operated

- Endpoint lifecycle: `prepare` (POST `/v1/allocations/{id}/prepare`) → `start`
  (PUT `/v1/allocations/{id}`) → `ready` (POST `/v1/allocations/{id}/ready`) →
  `stop` (POST `/v1/allocations/{id}/stop`). `cellctl create-endpoint` does all
  four and keeps a reconciliation lease alive while it does.
- An endpoint is admitted only while the cell holds a reconciliation lease
  (`/v1/host/reconcile`, `<= 5 s`). Without a control plane this is `cellctl`'s
  job; that is why `cellctl endpoints`/`create-endpoint` run a background
  reconciler.
- Endpoint network door: `192.168.0.246:(20000 + slot)`, DNAT'd by the single
  shared `ip lakeon` nftables table (`dnat_map` vmap) into the endpoint's own
  netns. Only `pg_sources` in the manifest may use it (this deployment: the
  node's own address, which is where an SSH tunnel lands).
- Stop: `systemctl stop lakebase-cell` runs `ExecStop=/usr/local/bin/cell-drain-wait`
  (drain, poll until `active_txn_count == 0` and `resident_count == 0`, then
  `cgroup.kill` the cell tree). `TimeoutStopSec=660`.
- Reload: `POST /v1/cell/reload` re-execs the agent in place. The sandbox is not
  tied to the agent's lifetime (no `PR_SET_PDEATHSIG`), so running postmasters
  survive; the new image reattaches through the journal + the endpoint cgroups.

## Status on 124.70.101.73 (2026-12-16)

| Item | State |
|---|---|
| cell service + metrics under systemd | running, `active` |
| mTLS API reachable (via tunnel) | yes — `health`, `reconcile`, `endpoints`, `resources`, `drain`, `drain-status`, `reload` |
| hot `execv` reload (G0.14 ①) | **verified**: session id changes, same unit, port stays bound |
| `prepare` for an endpoint | works (`ep-a` reserved, slot 0, door 20000) |
| `start` for an endpoint | **blocked** — see below |
| `drain` blocking until `active_txn_count == 0` (G0.14 ③) | implemented; needs a running endpoint to exercise |

### Blocker: joining the endpoint network namespace

`start` fails at the sandbox launch:

```
ip netns exec lakeon-<hash> ...   -> setting the network namespace failed: Invalid argument
setns(fd, CLONE_NEWNET)           -> EINVAL
```

while the very same `ip netns exec` succeeds inside `Sandbox.prepare()` (which is
how the netns is created and configured). So the namespace exists, is joinable
during `prepare`, and is not joinable from the launcher a moment later. `EINVAL`
from `setns` on an nsfs fd means the fd is not a namespace of that type, so the
likely cause is that the bind mount under `/run/netns` lives in the agent's
private mount namespace and the launcher resolves a different object.

What is already ruled out: netns creation and configuration (prepare succeeds),
privilege dropping (the launcher has not dropped anything yet at that point),
and the cgroup join (the launcher writes `cgroup.procs` first, then joins).

Next step: have the launcher inherit the namespace by fd (`/proc/<agent>/ns/net`)
or create the netns through a path that does not depend on a bind mount in a
private mount namespace — and re-run `G0.14`.
