#!/usr/bin/env bash
# Deploy one shared-compute cell natively (no Kubernetes) on a cgroup v2 host.
#
# This is the P0 standalone deployment: the cell-agent runs from the source tree
# under systemd, inside a private cgroup namespace, and serves the mTLS API on
# :8443 plus metrics on :3090. PostgreSQL endpoints are real postmasters started
# by the agent from a read-only PG runtime bundle (pg_launch=postgres -> no Neon
# control plane needed; compute_ctl remains the production launcher).
#
# Idempotent: safe to re-run. Run as root ON the target host.
#
# Usage: bash deploy.sh
set -euo pipefail

CELL_CLASS="${CELL_CLASS:-s}"                  # s=/24 (<=120 doors), m=/23, l=/22
MAX_SLOTS="${MAX_SLOTS:-4}"
UID_BASE="${UID_BASE:-200000}"
PG_PORT_BASE="${PG_PORT_BASE:-20000}"
CELL_IP="${CELL_IP:-$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)}"
DATA_ROOT="${DATA_ROOT:-/data1/lakebase-cell}"
STATE_ROOT="${STATE_ROOT:-/var/lib/lakebase-cell}"
CONF_ROOT="${CONF_ROOT:-/etc/lakebase-cell}"
LOG_FILE="${LOG_FILE:-/var/log/lakebase-cell.log}"
OPT_ROOT="${OPT_ROOT:-/opt/lakebase}"
PG_SRC="${PG_SRC:-/data1/cell-work/pg17}"      # v17/ + libs/ extracted from the neon image
SRC_ROOT="${SRC_ROOT:-/opt/lakebase-src}"      # where this repo is copied to
POLICY_VERSION=cell-p0-v1
# Upstream resolvers the endpoints may use. Defaults to the host's own
# resolv.conf entries: on this platform those are the VPC DNS (100.125/16).
DNS_A="${DNS_A:-$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)}"
DNS_B="${DNS_B:-$(awk '/^nameserver/{print $2}' /etc/resolv.conf | sed -n 2p)}"
[ -n "$DNS_B" ] || DNS_B="$DNS_A"

log() { printf '[deploy] %s\n' "$*"; }

log "cell ip=$CELL_IP class=$CELL_CLASS slots=$MAX_SLOTS"

# ----------------------------------------------------------------- prerequisites
for binary in bwrap nft conntrack ip python3 openssl; do
  command -v "$binary" >/dev/null || { echo "missing dependency: $binary" >&2; exit 1; }
done
python3 -c 'import psycopg2' 2>/dev/null || { echo "missing dependency: python3-psycopg2" >&2; exit 1; }
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] || { echo "cgroup v2 required" >&2; exit 1; }
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# ------------------------------------------------------------------- directories
mkdir -p "$OPT_ROOT" "$CONF_ROOT/tls" "$STATE_ROOT"/{state,work,locks} "$DATA_ROOT"/{work,data}
chmod 0711 "$OPT_ROOT"
chmod 0700 "$STATE_ROOT/state" "$STATE_ROOT/locks"
chmod 0711 "$STATE_ROOT/work" "$DATA_ROOT/work"
chmod 0755 "$DATA_ROOT/data"

# ------------------------------------------------------------------- cell-agent
mkdir -p "$OPT_ROOT/cell-agent"
rm -rf "$OPT_ROOT/cell-agent/lakeon_compute_agent"
cp -R "$SRC_ROOT/cell-agent/lakeon_compute_agent" "$OPT_ROOT/cell-agent/"
find "$OPT_ROOT/cell-agent" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
cat > /usr/local/bin/cell-agent <<'EOF'
#!/bin/sh
exec python3 -m lakeon_compute_agent "$@"
EOF
chmod 0755 /usr/local/bin/cell-agent

# ------------------------------------------------- PG read-only runtime bundle
# The bundle is what bwrap binds at /opt/neon for every endpoint, so the agent's
# argv, LD_LIBRARY_PATH and extension paths stay version agnostic.
DIGEST=$(sha256sum "$PG_SRC/v17/bin/postgres" | cut -c1-32)
BUNDLE="$OPT_ROOT/runtimes/pg17-$DIGEST"
mkdir -p "$OPT_ROOT/runtimes"
if [ ! -d "$BUNDLE" ]; then
  log "building pg17 runtime bundle $BUNDLE"
  mkdir -p "$BUNDLE/bin" "$BUNDLE/lib"
  cp -R "$PG_SRC/v17" "$BUNDLE/"
  cp -L "$PG_SRC/libs/"*.so* "$BUNDLE/lib/" 2>/dev/null || true
  chmod -R a+rX "$BUNDLE"
  # compute_ctl lives beside the runtime in production images; preflight insists
  # that <runtime>/bin/compute_ctl exists even when pg_launch=postgres.
  if [ -x "$PG_SRC/compute_ctl" ]; then cp "$PG_SRC/compute_ctl" "$BUNDLE/bin/compute_ctl"
  elif [ -x "$PG_SRC/v17/bin/compute_ctl" ]; then cp "$PG_SRC/v17/bin/compute_ctl" "$BUNDLE/bin/compute_ctl"; fi
  chmod 0755 "$BUNDLE/bin/compute_ctl" 2>/dev/null || true
else
  log "runtime bundle already present"
fi
chown -R root:root "$BUNDLE"
find "$BUNDLE" \( -type d -o -type f \) -exec chmod go-w {} +

# ---------------------------------------------------------------- tenant users
# Names/gecos/shell must match what identities.ensure_identities() validates.
for i in $(seq 0 $((MAX_SLOTS-1))); do
  uid=$((UID_BASE+i)); name="lakeon-compute-$uid"
  if ! getent passwd "$uid" >/dev/null 2>&1; then
    groupadd --gid "$uid" "$name"
    useradd --uid "$uid" --gid "$uid" --no-user-group --no-create-home --no-log-init \
            --home-dir /nonexistent --shell /usr/sbin/nologin \
            --comment 'Lakeon compute runtime' --password '!' "$name"
  fi
done

# ------------------------------------------------------------------ mTLS PKI
if [ ! -f "$CONF_ROOT/tls/ca.crt" ]; then
  log "generating PKI"
  (
    cd "$CONF_ROOT/tls"
    # Explicit CA extensions: OpenSSL 3 refuses to verify a CA that has no
    # keyUsage extension, so a bare `req -x509` produces a certificate that
    # strict clients (python ssl, modern curl builds) reject.
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
      -subj "/CN=Lakebase Cell CA" -keyout ca.key -out ca.crt \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
    cat > server.ext <<EXT
basicConstraints=critical,CA:FALSE
subjectAltName=IP:$CELL_IP,IP:127.0.0.1,URI:spiffe://lakeon/compute-agent/cell-$CELL_CLASS-p0
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
EXT
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=cell-agent" \
      -keyout server.key -out server.csr >/dev/null 2>&1
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -days 3650 -sha256 -extfile server.ext -out server.crt >/dev/null 2>&1
    cat > client.ext <<EXT
basicConstraints=critical,CA:FALSE
subjectAltName=URI:spiffe://lakeon/control-plane
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature,keyEncipherment
EXT
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=cell-client" \
      -keyout client.key -out client.csr >/dev/null 2>&1
    openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -days 3650 -sha256 -extfile client.ext -out client.crt >/dev/null 2>&1
    rm -f server.csr client.csr
  )
fi
chmod 0600 "$CONF_ROOT/tls/"*.key
chmod 0644 "$CONF_ROOT/tls/"*.crt
# Peer inventory: SHA-256 of the enrolled client certificate (leaf pinning).
FP=$(openssl x509 -in "$CONF_ROOT/tls/client.crt" -outform DER | sha256sum | cut -d' ' -f1)
printf '{"fingerprints":["%s"]}\n' "$FP" > "$CONF_ROOT/peers.json"
chmod 0600 "$CONF_ROOT/peers.json"

# --------------------------------------------------------------- cell manifest
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
cat > "$CONF_ROOT/host.json" <<JSON
{
  "driver": "cgroup",
  "pg_launch": "postgres",
  "nft_layout": "vmap",
  "cell_class": "$CELL_CLASS",
  "cgroup_root": "/sys/fs/cgroup",
  "clock_trusted": true,
  "readiness_transport": "auto",
  "sample_interval_seconds": 1.0,
  "host": {
    "host_id": "cell-$CELL_CLASS-$(hostname)",
    "boot_id": "$BOOT_ID",
    "agent_epoch": 1,
    "compute_class": "overcommitted",
    "policy_version": "$POLICY_VERSION",
    "max_slots": $MAX_SLOTS
  },
  "subnet": "10.252.1.0/24",
  "private_address": "$CELL_IP",
  "agent_port": 8443,
  "pg_port_base": $PG_PORT_BASE,
  "uid_base": $UID_BASE,
  "pg_sources": ["$CELL_IP/32", "127.0.0.1/32"],
  "egress": [
    {"address": "$DNS_A", "protocol": "udp", "port": 53},
    {"address": "$DNS_A", "protocol": "tcp", "port": 53},
    {"address": "$DNS_B", "protocol": "udp", "port": 53},
    {"address": "$DNS_B", "protocol": "tcp", "port": 53}
  ],
  "dns_servers": ["$DNS_A", "$DNS_B"],
  "compute_cpus": [0, 1, 2, 3],
  "runtime_rootfs": "/",
  "runtime_artifacts": "$BUNDLE",
  "runtimes": {"$DIGEST": "$BUNDLE"},
  "state_root": "$STATE_ROOT/state",
  "work_root": "$DATA_ROOT/work",
  "tls_cert": "$CONF_ROOT/tls/server.crt",
  "tls_key": "$CONF_ROOT/tls/server.key",
  "tls_ca": "$CONF_ROOT/tls/ca.crt",
  "peer_inventory": "$CONF_ROOT/peers.json",
  "minimum_free_disk_bytes": 21474836480
}
JSON
chmod 0600 "$CONF_ROOT/host.json"
chown root:root "$CONF_ROOT/host.json"

# ------------------------------------------------- PG client tools on the PATH
# The host has no PostgreSQL: the cell keeps it as a read-only runtime bundle
# (each endpoint binds that bundle at /opt/neon), and those binaries need their
# own libraries. One wrapper, symlinked under the usual names, finds the bundle
# and sets the library path so `psql -h <cell> -p 20000` just works.
cat > /usr/local/bin/pgcell <<'EOF'
#!/bin/sh
tool=$(basename "$0")
bundle=""
for candidate in /opt/lakebase/runtimes/pg*/; do
  [ -x "${candidate}v17/bin/$tool" ] && bundle="${candidate%/}"
done
if [ -z "$bundle" ]; then
  echo "$tool: no PostgreSQL runtime bundle under /opt/lakebase/runtimes" >&2
  exit 127
fi
LD_LIBRARY_PATH="$bundle/lib:$bundle/v17/lib" exec "$bundle/v17/bin/$tool" "$@"
EOF
chmod 0755 /usr/local/bin/pgcell
for tool in psql pg_isready pg_dump pg_restore pg_ctl initdb; do
  ln -sf /usr/local/bin/pgcell "/usr/local/bin/$tool"
done

# ------------------------------------------------------- cgroup-namespace launcher
# A cell container gets a private cgroup namespace from the runtime. On a plain
# host we create the same thing: our own cgroup becomes the namespace root and
# cgroup2 is remounted so /proc/self/cgroup reads 0::/.
cat > /usr/local/bin/lakebase-cell-ns <<'EOF'
#!/usr/bin/env bash
# Run one cell-agent action with a private cgroup namespace whose root is the
# cell's OWN cgroup tree (/sys/fs/cgroup/lakebase-cell), not the systemd unit's.
#
# Why not the unit's cgroup: the agent delegates controllers from its namespace
# root, and a cgroup with subtree_control set cannot hold processes. Using the
# unit's cgroup therefore makes systemd fail every later start with 219/CGROUP.
#
# This script stays in the unit's cgroup as its main process so systemd can
# always signal it; it forwards termination to the cell tree with a group kill.
set -euo pipefail
ACTION="${1:-serve}"
ROOT=/sys/fs/cgroup
TREE="$ROOT/lakebase-cell"

# A previous instance that died without its stop hook leaves the tree unable to
# accept processes (children + subtree_control = EBUSY). Reset it: group-kill
# anything still running, drop children deepest-first, then disable the
# controllers by name (an empty write is a no-op in cgroup v2).
reset_cell_tree() {
  [ -d "$TREE" ] || return 0
  [ -f "$TREE/cgroup.kill" ] && echo 1 > "$TREE/cgroup.kill" 2>/dev/null || true
  sleep 0.2
  for round in 1 2 3; do
    for child in "$TREE"/*/*/; do rmdir "${child%/}" 2>/dev/null || true; done
    for child in "$TREE"/*/; do rmdir "${child%/}" 2>/dev/null || true; done
  done
  for controller in $(cat "$TREE/cgroup.subtree_control" 2>/dev/null); do
    echo "-$controller" > "$TREE/cgroup.subtree_control" 2>/dev/null || true
  done
  return 0
}

mkdir -p "$TREE"
reset_cell_tree

# The agent refuses to serve while an unknown endpoint namespace is visible
# (UNKNOWN_LOCAL_NETWORK_NAMESPACE), and /run/netns entries outlive the mount
# namespace that bind-mounted them. This launcher is the only cell instance, so
# a lakeon-* entry visible here at start time is a leftover from a previous
# generation: drop the stale file so the fabric is rebuilt on demand.
for stale in /run/netns/lakeon-*; do
  [ -e "$stale" ] || continue
  rm -f "$stale" 2>/dev/null || true
done

run_agent() {
  echo "$BASHPID" > "$TREE/cgroup.procs"
  exec unshare --cgroup --mount --fork --propagation private bash -c '
    umount /sys/fs/cgroup 2>/dev/null || true
    mount -t cgroup2 none /sys/fs/cgroup
    exec /usr/bin/python3 -m lakeon_compute_agent "$1" --manifest /etc/lakebase-cell/host.json
  ' _ "$ACTION"
}

run_agent &
CHILD=$!
shutdown() {
  echo 1 > "$TREE/cgroup.kill" 2>/dev/null || true
  wait "$CHILD" 2>/dev/null || true
  exit 0
}
trap shutdown TERM INT
wait "$CHILD"
EOF
chmod 0755 /usr/local/bin/lakebase-cell-ns

# ------------------------------------------------------- drain-on-stop hook
# The G0.14 contract in systemd form: on stop, ask the cell to drain and hold
# until no backend is mid-transaction and no endpoint is still resident. The K8s
# equivalent is lifecycle.preStop + terminationGracePeriodSeconds.
cat > /usr/local/bin/cell-drain-wait <<'EOF'
#!/usr/bin/env bash
# Never block a stop forever: bounded by DRAIN_TIMEOUT (default 600s).
set -uo pipefail
HOST="${CELL_IP:-$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)}"
TIMEOUT="${DRAIN_TIMEOUT:-120}"
FAILED=0
cellctl --host "$HOST" health >/dev/null 2>&1 || exit 0   # agent not up: nothing to drain
cellctl --host "$HOST" drain >/dev/null 2>&1 || exit 0
deadline=$(( $(date +%s) + TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if ! status=$(cellctl --host "$HOST" drain-status 2>/dev/null); then
    # Cannot read the cell state: do not stall the stop on a blind poll.
    FAILED=$((FAILED+1)); [ "$FAILED" -ge 3 ] && break
    sleep 1; continue
  fi
  read -r active resident <<<"$(printf '%s' "$status" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["active_txn_count"], d["resident_count"])' 2>/dev/null || echo "1 1")"
  echo "cell-drain-wait: active_txn_count=$active resident_count=$resident unknown=$FAILED"
  [ "$active" -eq 0 ] && [ "$resident" -eq 0 ] && break
  sleep 2
done
# The agent lives outside the unit cgroup, so end it with a group kill: this is
# what makes `systemctl stop` return instead of waiting for an empty cgroup.
if [ -f /sys/fs/cgroup/lakebase-cell/cgroup.kill ]; then
  echo 1 > /sys/fs/cgroup/lakebase-cell/cgroup.kill 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 /usr/local/bin/cell-drain-wait

# ---------------------------------------------------------------------- systemd
cat > /etc/systemd/system/lakebase-cell.service <<'EOF'
[Unit]
Description=Lakebase shared compute cell (cell-agent)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=PYTHONPATH=/opt/lakebase/cell-agent
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=CELL_DRIVER=cgroup
Environment=LD_LIBRARY_PATH=/opt/lakebase/runtimes
# The agent runs in its own cgroup tree, so journald cannot attribute its output
# to this unit. Keep an explicit log file instead of losing operator output.
StandardOutput=append:/var/log/lakebase-cell.log
StandardError=append:/var/log/lakebase-cell.log
ExecStartPre=/usr/local/bin/lakebase-cell-ns initialize
ExecStart=/usr/local/bin/lakebase-cell-ns serve
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
# An in-flight transaction must survive a stop: ExecStop drains first, then the
# whole unit cgroup goes down. KillMode stays at the default (control-group):
# the launcher forks, so killing only the main pid would orphan the agent and
# leave it holding the process lock.
ExecStop=/usr/local/bin/cell-drain-wait
TimeoutStopSec=660

[Install]
WantedBy=multi-user.target
EOF
touch "$LOG_FILE" && chmod 0600 "$LOG_FILE"
systemctl daemon-reload
systemctl enable lakebase-cell.service >/dev/null

# ------------------------------------------------------------------ metrics unit
cat > /etc/systemd/system/lakebase-cell-metrics.service <<'EOF'
[Unit]
Description=Lakebase shared compute cell metrics (:3090)
After=lakebase-cell.service

[Service]
Type=simple
Environment=PYTHONPATH=/opt/lakebase/cell-agent
# The cell slice lives under the agent's unit cgroup, so the sampler is pointed
# at it explicitly (the metrics process is outside the cell namespace).
ExecStart=/usr/bin/python3 -m lakeon_compute_agent.cell_sampler --root /sys/fs/cgroup/system.slice/lakebase-cell.service --bind 127.0.0.1 --port 3090
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable lakebase-cell-metrics.service >/dev/null

log "deployment complete"
log "  manifest   $CONF_ROOT/host.json"
log "  runtime    $BUNDLE (digest $DIGEST)"
log "  api        https://$CELL_IP:8443 (mTLS, client cert in $CONF_ROOT/tls/client.crt)"
log "  metrics    http://127.0.0.1:3090/metrics"
log "  start with: systemctl start lakebase-cell lakebase-cell-metrics"
