#!/usr/bin/env python3
"""cellctl - minimal control-plane client for a standalone compute cell.

The cell-agent only starts an endpoint while it holds a fresh reconciliation
lease (<= 5 s) that matches its own inventory exactly. A real control plane
keeps that lease alive; for a standalone deployment this CLI does it: it starts
a background reconciler and then drives the ordinary endpoint lifecycle.

Usage:
  cellctl [--host H] [--port 8443] [--ca ca.crt] [--cert client.crt] [--key client.key] CMD

  health | resources | reconcile | drain | drain-status | reload
  create-endpoint <id> [--plan-cu 1.0] [--connections 6] [--runtime-digest HEX]
  stop-endpoint <id>
  endpoints                       # list allocations known to the cell
"""
import argparse
import hashlib
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

DEFAULT_TLS = '/etc/lakebase-cell/tls'


class Cell:
    def __init__(self, host, port, ca, cert, key):
        self.base = f'https://{host}:{port}'
        self.context = ssl.create_default_context(cafile=ca)
        self.context.load_cert_chain(cert, key)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        # Never proxy a cell endpoint: it is a private address or an SSH tunnel,
        # and an https_proxy in the environment would otherwise swallow the
        # request (urllib reads it, curl usually bypasses 127.0.0.1).
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self.context))
        self.session = None
        self.host_identity = None
        self.inventory = []

    def request(self, method, path, body=None, timeout=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method,
                                         headers={'Content-Type': 'application/json'})
        if timeout is None:
            timeout = float(os.environ.get('CELLCTL_TIMEOUT', '20'))
        try:
            with self.opener.open(request, timeout=timeout) as response:
                raw = response.read()
                self.session = response.headers.get('X-Lakeon-Agent-Session') or self.session
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            payload = error.read().decode(errors='replace')
            raise SystemExit(f'{method} {path} -> HTTP {error.code} {payload[:300]}') from None

    # ------------------------------------------------------------- reconcile
    def reconcile_once(self):
        view = self.request('GET', '/v1/host/reconciliation')
        self.session = view['session_id']
        self.host_identity = view['host']
        now = int(time.time() * 1000)
        answer = self.request('POST', '/v1/host/reconcile', {
            'api_version': 1, 'host': view['host'], 'session_id': view['session_id'],
            'minimum_revision': view['revision'], 'allocations': view['allocations'],
            'issued_at_ms': now, 'expires_at_ms': now + 4000,
        })
        self.inventory = view['allocations']
        return answer

    def keep_reconciling(self, stop):
        while not stop.is_set():
            try:
                self.reconcile_once()
            except SystemExit:
                pass
            except Exception:
                pass
            stop.wait(2.0)

    # ------------------------------------------------------------- lifecycle
    def envelope(self, action, allocation, execution_ref, lifetime_ms=60000):
        now = int(time.time() * 1000)
        return {'api_version': 1, 'command_id': 'cellctl-' + uuid.uuid4().hex[:16],
                'action': action, 'execution_ref': execution_ref,
                'issued_at_ms': now, 'expires_at_ms': now + lifetime_ms,
                'allocation': allocation}

    def create_endpoint(self, endpoint_id, plan_cu, connections, runtime_digest):
        self.reconcile_once()
        self.host_identity or self.request('GET', '/v1/host/health')
        health = self.request('GET', '/v1/host/health')
        host = health['host']
        now = int(time.time() * 1000)
        identity = {'allocation_id': endpoint_id, 'incarnation': 'inc-1', 'host_id': host['host_id'],
                    'boot_id': host['boot_id'], 'agent_epoch': host['agent_epoch']}
        # One PRIMARY per (tenant, timeline): derive them from the endpoint id so
        # a cell can hold many endpoints side by side.
        seed = hashlib.sha256(('lakebase-cell:' + endpoint_id).encode()).hexdigest()
        tenant, timeline = seed[:32], seed[32:64]
        allocation = {'identity': identity, 'neon_tenant_id': tenant, 'neon_timeline_id': timeline,
                      'mode': 'PRIMARY', 'owner_id': endpoint_id,
                      'compute_class': host['compute_class'], 'policy_version': host['policy_version']}
        compute_config = {
            'plan_cu': plan_cu, 'max_connections': connections,
            'server_settings': [['shared_buffers', '16MB'], ['fsync', 'off'],
                                ['logging_collector', 'off']],
            'spec': {'mode': 'Primary', 'tenant_id': tenant, 'timeline_id': timeline,
                     'cluster': {'settings': []}},
            'compute_ctl_config': {},
        }
        if runtime_digest:
            compute_config['runtime_digest'] = runtime_digest
        # prepare is POST on the sub-path; the bare allocation path is PUT/START.
        prepared = self.request('POST', f'/v1/allocations/{endpoint_id}/prepare', {
            'api_version': 1, 'command_id': 'prepare-' + uuid.uuid4().hex[:16],
            'issued_at_ms': now, 'expires_at_ms': now + 60000,
            'allocation': allocation, 'compute_config': compute_config,
        })
        execution_ref = prepared['execution_ref']
        full = dict(allocation, spec_digest=execution_ref)
        self.request('PUT', f'/v1/allocations/{endpoint_id}',
                     self.envelope('START', full, execution_ref))
        ready = self.request('POST', f'/v1/allocations/{endpoint_id}/ready',
                             self.envelope('READY', full, execution_ref))
        return prepared, ready

    def stop_endpoint(self, endpoint_id):
        record = self.request('GET', f'/v1/allocations/{endpoint_id}')
        allocation = dict(self.descriptor(endpoint_id)['allocation'])
        execution_ref = allocation['spec_digest']
        return self.request('POST', f'/v1/allocations/{endpoint_id}/stop',
                            self.envelope('STOP', allocation, execution_ref))

    def descriptor(self, endpoint_id):
        return self.request('GET', f'/v1/allocations/{endpoint_id}/prepared')


def main():
    parser = argparse.ArgumentParser(description='standalone compute cell client')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--ca', default=DEFAULT_TLS + '/ca.crt')
    parser.add_argument('--cert', default=DEFAULT_TLS + '/client.crt')
    parser.add_argument('--key', default=DEFAULT_TLS + '/client.key')
    parser.add_argument('command', choices=('health', 'resources', 'reconcile', 'drain',
                                           'drain-status', 'reload', 'create-endpoint',
                                           'stop-endpoint', 'endpoints'))
    parser.add_argument('endpoint_id', nargs='?')
    parser.add_argument('--plan-cu', type=float, default=1.0)
    parser.add_argument('--connections', type=int, default=6)
    parser.add_argument('--runtime-digest', default='')
    arguments = parser.parse_args()

    cell = Cell(arguments.host, arguments.port, arguments.ca, arguments.cert, arguments.key)

    def cell_envelope():
        now = int(time.time() * 1000)
        return {'api_version': 1, 'command_id': 'cellctl-' + uuid.uuid4().hex[:16],
                'issued_at_ms': now, 'expires_at_ms': now + 60000}

    if arguments.command == 'health':
        print(json.dumps(cell.request('GET', '/v1/host/health'), indent=2))
    elif arguments.command == 'resources':
        print(json.dumps(cell.request('GET', '/v1/cell/resources'), indent=2))
    elif arguments.command == 'reconcile':
        print(json.dumps(cell.reconcile_once(), indent=2))
    elif arguments.command == 'drain':
        print(json.dumps(cell.request('POST', '/v1/cell/drain', cell_envelope()), indent=2))
    elif arguments.command == 'drain-status':
        # A stop hook must not fail because the lease happened to be stale.
        try:
            cell.reconcile_once()
        except SystemExit:
            pass
        print(json.dumps(cell.request('GET', '/v1/cell/drain/status'), indent=2))
    elif arguments.command == 'reload':
        print(json.dumps(cell.request('POST', '/v1/cell/reload', cell_envelope()), indent=2))
    elif arguments.command == 'endpoints':
        print(json.dumps(cell.reconcile_once(), indent=2))
    elif arguments.command == 'create-endpoint':
        if not arguments.endpoint_id:
            raise SystemExit('create-endpoint needs an endpoint id')
        stop = threading.Event()
        thread = threading.Thread(target=cell.keep_reconciling, args=(stop,), daemon=True)
        thread.start()
        time.sleep(1.0)  # let the first lease land before START is allowed
        try:
            prepared, ready = cell.create_endpoint(arguments.endpoint_id, arguments.plan_cu,
                                                   arguments.connections, arguments.runtime_digest)
        finally:
            stop.set()
        print(json.dumps({'slot': prepared['slot'], 'pg_port': prepared['pg_port'],
                          'runtime_digest': prepared.get('runtime_digest'),
                          'pg': ready.get('pg'), 'state': ready.get('observation', {}).get('state')},
                         indent=2))
    elif arguments.command == 'stop-endpoint':
        if not arguments.endpoint_id:
            raise SystemExit('stop-endpoint needs an endpoint id')
        stop = threading.Event()
        threading.Thread(target=cell.keep_reconciling, args=(stop,), daemon=True).start()
        time.sleep(1.0)
        try:
            print(json.dumps(cell.stop_endpoint(arguments.endpoint_id), indent=2))
        finally:
            stop.set()


if __name__ == '__main__':
    main()
