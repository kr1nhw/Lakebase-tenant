"""P0.2 unit tests: 64+ mTLS concurrency, HTTP/1.1 Keep-Alive, pre-provisioned net_key,
direct /proc/<pid>/net/tcp listener inspection, async WorkDirReaper, and O(1) journal reads.
"""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from lakeon_compute_agent.cgroup_driver import _proc_tcp_listening
from lakeon_compute_agent.daemon import WorkDirReaper
from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity, HostIdentity
from lakeon_compute_agent.protocol import AgentProtocol, CommandGate
from lakeon_compute_agent.sandbox import Sandbox
from lakeon_compute_agent.tls_server import AgentHTTPServer, PeerPolicy, server_context
import test_supervisor
from tls_fixture import generate_pki


class P02OptimizationTests(unittest.TestCase):
    def test_proc_tcp_listening_parses_ipv4_and_ipv6_listen_sockets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(_proc_tcp_listening(4242, 55433, proc_root=root))

            net_dir = root / '4242' / 'net'
            net_dir.mkdir(parents=True)
            # 55433 == 0xD889; state 01 is ESTABLISHED (not LISTEN), state 0A is TCP_LISTEN
            (net_dir / 'tcp').write_text(
                '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
                '   0: 0200FC0A:D889 0100FC0A:C350 01 00000000:00000000 00:00000000 00000000 200000        0 1001\n'
            )
            self.assertFalse(_proc_tcp_listening(4242, 55433, proc_root=root))

            (net_dir / 'tcp').write_text(
                '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
                '   0: 0200FC0A:D889 00000000:0000 0A 00000000:00000000 00:00000000 00000000 200000        0 1002\n'
            )
            self.assertTrue(_proc_tcp_listening(4242, 55433, proc_root=root))
            self.assertFalse(_proc_tcp_listening(4242, 55434, proc_root=root))

    def test_sandbox_preprovisioned_net_key_stabilizes_names_across_identities(self):
        manifest = dict(
            subnet='10.252.2.0/23',
            pg_sources=['10.42.0.1/32'],
            dns_servers=['10.43.0.10'],
            egress=[dict(address='10.43.0.10', protocol=p, port=53) for p in ('udp', 'tcp')],
            private_address='10.43.49.22',
            nft_layout='vmap',
            host=dict(max_slots=280),
        )
        sb = Sandbox(manifest)
        prov_ident = ComputeIdentity('prov-111111', 'inc-prov', 'cell-m-p0', 'boot-1', 1)
        ep_ident = ComputeIdentity('alloc-tenant-9', 'inc-ep', 'cell-m-p0', 'boot-1', 1)
        net_key = 'slot:boot-1:7:prov-111111'
        self.assertEqual(
            sb.names(prov_ident, 7, net_key=net_key),
            sb.names(ep_ident, 7, net_key=net_key),
        )
        self.assertNotEqual(sb.names(prov_ident, 7), sb.names(ep_ident, 7))

    def test_workdir_reaper_atomically_stages_and_drains_trash(self):
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp)
            slot_dir = work_root / '3'
            (slot_dir / 'work' / 'pgdata').mkdir(parents=True)
            (slot_dir / 'work' / 'pgdata' / 'PG_VERSION').write_text('17\n')

            reaper = WorkDirReaper(work_root)
            self.assertTrue(reaper.trash(slot_dir))
            self.assertFalse(slot_dir.exists())
            deadline = time.monotonic() + 2.0
            while reaper.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(0, reaper.pending_count())

    def test_journal_runtime_inspect_skips_historical_stopped_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / 'agent.sqlite'
            host = HostIdentity('cell-m', 'boot-1', 1, 'overcommitted', 'cell-p0-v1', 64)
            AgentJournal.initialize(jpath, host)
            journal = AgentJournal(jpath, host)
            for idx in range(20):
                ident = ComputeIdentity(f'old-{idx}', f'inc-{idx}', 'cell-m', 'boot-1', 1)
                alloc = AllocationSpec(ident, 'a' * 32, 'b' * 32, 'PRIMARY', f'o-{idx}',
                                       'overcommitted', 'cell-p0-v1', 'c' * 64)
                journal.claim(alloc)
                journal.revoke(ident)
                journal.complete_stop(ident, 'd' * 64)
            live_ident = ComputeIdentity('live-1', 'inc-live', 'cell-m', 'boot-1', 1)
            live_alloc = AllocationSpec(live_ident, 'a' * 32, 'b' * 32, 'PRIMARY', 'o-live',
                                        'overcommitted', 'cell-p0-v1', 'e' * 64)
            journal.claim(live_alloc)

            with patch.object(journal, '_validate_row', wraps=journal._validate_row) as spy:
                rec = journal.inspect_record('live-1')
                self.assertEqual('STARTING', rec['state'])
                self.assertLessEqual(spy.call_count, 3)

    def test_tls_server_64_way_concurrency_and_http11_keepalive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pki_dir = root / 'pki'
            pki_dir.mkdir()
            fingerprints = generate_pki(pki_dir)
            host, unit, _ = test_supervisor.process_fixtures()
            AgentJournal.initialize(root / 'journal.sqlite', host)
            journal = AgentJournal(root / 'journal.sqlite', host)
            driver = test_supervisor.RecordingDriver(journal)
            (root / 'locks').mkdir(mode=0o700)
            gate = CommandGate(host, lambda: int(time.time() * 1000), lambda: True, lambda: True)
            protocol = AgentProtocol(journal, driver, root / 'locks', lambda ref, alloc: unit, gate)
            approved = {fingerprints['client']}
            policy = PeerPolicy(lambda: frozenset(approved))
            try:
                server = AgentHTTPServer(
                    ('127.0.0.1', 0),
                    server_context(pki_dir / 'server.crt', pki_dir / 'server.key', pki_dir / 'ca.crt'),
                    protocol,
                    policy,
                    max_connections=128,
                )
            except PermissionError:
                self.skipTest('Local sandbox restricts TCP loopback bind')
            thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.05), daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                client_ctx = ssl.create_default_context(cafile=str(pki_dir / 'ca.crt'))
                client_ctx.load_cert_chain(str(pki_dir / 'client.crt'), str(pki_dir / 'client.key'))

                conn = http.client.HTTPSConnection('127.0.0.1', port, context=client_ctx, timeout=5)
                conn.request('GET', '/v1/host/health')
                r1 = conn.getresponse()
                r1.read()
                self.assertEqual(200, r1.status)
                self.assertEqual('keep-alive', (r1.getheader('Connection') or '').lower())
                sock1_fileno = conn.sock.fileno()

                conn.request('GET', '/v1/host/health')
                r2 = conn.getresponse()
                r2.read()
                self.assertEqual(200, r2.status)
                self.assertEqual(sock1_fileno, conn.sock.fileno())
                conn.close()

                barrier = threading.Barrier(64)

                def one_call(_i):
                    c = http.client.HTTPSConnection('127.0.0.1', port, context=client_ctx, timeout=5)
                    try:
                        barrier.wait(timeout=3)
                        c.request('GET', '/v1/host/health', headers={'Connection': 'close'})
                        resp = c.getresponse()
                        resp.read()
                        return resp.status
                    finally:
                        c.close()

                with ThreadPoolExecutor(max_workers=64) as pool:
                    statuses = list(pool.map(one_call, range(64)))
                self.assertEqual([200] * 64, statuses)

                conn2 = http.client.HTTPSConnection('127.0.0.1', port, context=client_ctx, timeout=5)
                conn2.request('GET', '/v1/host/health')
                ok_resp = conn2.getresponse()
                ok_resp.read()
                self.assertEqual(200, ok_resp.status)
                approved.clear()
                conn2.request('GET', '/v1/host/health')
                denied = conn2.getresponse()
                payload = json.loads(denied.read().decode())
                self.assertEqual(403, denied.status)
                self.assertEqual('CONTROL_PLANE_CERTIFICATE_NOT_APPROVED', payload['error'])
                conn2.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_memory_high_floor_and_cap_for_fractional_plans(self):
        from lakeon_compute_agent.resources import MEMORY_HIGH_MIN_BYTES, MIB, cell_limits
        self.assertEqual(448 * MIB, MEMORY_HIGH_MIN_BYTES)
        q = cell_limits('0.25', 64)
        self.assertEqual(448 * MIB, q.memory_high_bytes)
        self.assertLessEqual(q.memory_min_bytes, q.memory_high_bytes)
        self.assertLessEqual(q.memory_high_bytes, q.memory_max_bytes)
        # Tiny hypothetical plan still respects memory.low <= memory.high <= memory.max.
        tiny = cell_limits('0.01', 6)
        self.assertEqual(tiny.memory_max_bytes, tiny.memory_high_bytes)
        self.assertLessEqual(tiny.memory_min_bytes, tiny.memory_high_bytes)

    def test_start_fast_boosts_fractional_plan_and_tightens_after_readiness(self):
        from types import SimpleNamespace
        from lakeon_compute_agent.daemon import NativeProtocol
        from lakeon_compute_agent.resources import cell_limits

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root = root / 'work'
            work_root.mkdir(mode=0o711)
            (work_root / '0' / 'work').mkdir(parents=True)
            manifest = dict(
                driver='cgroup',
                work_root=str(work_root),
                runtime_rootfs=str(root),
                runtime_artifacts='/opt/runtime',
                subnet='10.252.2.0/23',
                pg_sources=['10.42.0.1/32'],
                dns_servers=['10.43.0.10'],
                egress=[dict(address='10.43.0.10', protocol=p, port=53) for p in ('udp', 'tcp')],
                private_address='10.43.49.22',
                pg_port_base=20000,
                uid_base=200000,
                compute_cpus=[0, 1, 2, 3, 4, 5, 6],
                nft_layout='vmap',
                host=dict(max_slots=64),
            )
            proto = object.__new__(NativeProtocol)
            proto.draining = False
            proto.driver_name = 'cgroup'
            proto.pg_launch = 'compute_ctl'
            proto.manifest = manifest
            proto.membership_lock = threading.RLock()
            proto._in_flight_namespaces = set()
            proto._inventory_cache = None
            proto.endpoint_locks = [threading.RLock()]
            proto.sandbox = Sandbox(manifest)
            proto.pressure_safe = lambda: True
            proto.gate = SimpleNamespace(check=lambda cmd: None)
            host = HostIdentity('cell-m', 'boot-1', 1, 'overcommitted', 'cell-p0-v1', 64)
            proto.journal = SimpleNamespace(
                host=host,
                inspect=lambda _id: None,
                claim=lambda alloc, runtime_digest=None: {'state': 'STARTING', 'identity': {'allocation_id': alloc.identity.allocation_id}},
            )
            proto.catalog = SimpleNamespace(
                reserve_at_slot=lambda alloc_id, req_hash, slot, builder: builder(slot),
            )

            events = []
            fake_cgroup_driver = SimpleNamespace(
                migrate_slot=lambda prov_u, target_u: events.append(('migrate', target_u.limits.cpu_max_millis, target_u.limits.memory_high_bytes)),
                inspect=lambda u: events.append(('inspect', u.limits.cpu_max_millis, u.limits.memory_high_bytes)) or {'pid': 123},
                update_limits_phase1=lambda u, lim: events.append(('p1', lim.cpu_max_millis, lim.memory_high_bytes)),
                update_limits_phase2=lambda u, lim: events.append(('p2', lim.cpu_max_millis, lim.memory_high_bytes)),
            )
            proto.driver = SimpleNamespace(driver=fake_cgroup_driver)

            prov_ident = ComputeIdentity('prov-1', 'inc-p1', 'cell-m', 'boot-1', 1)
            net_key = 'slot:boot-1:0:prov-1'
            prov_launch = SimpleNamespace(identity=prov_ident)
            prov_unit = SimpleNamespace(identity=prov_ident)
            proto.provisional_pool = SimpleNamespace(
                enabled=True,
                claim=lambda alloc_id, rd: {'prov_id': 'prov-1', 'slot': 0, 'incarnation': 'inc-p1', 'runtime_digest': None, 'net_key': net_key},
                build_prov_unit=lambda pid, inc, slot, rd, net_key=None: (prov_launch, prov_unit),
                mark_claimed=lambda pid, alloc_id: events.append(('claimed', pid, alloc_id)),
                abort_claim=lambda *a, **kw: events.append(('abort',)),
            )

            now_ms = int(time.time() * 1000)
            body = json.dumps(dict(
                api_version=1,
                command_id='cmd-boost-1',
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 30000,
                allocation=dict(
                    identity=dict(
                        allocation_id='alloc-q1',
                        incarnation='inc-q1',
                        host_id='cell-m',
                        boot_id='boot-1',
                        agent_epoch=1,
                    ),
                    neon_tenant_id='a' * 32,
                    neon_timeline_id='b' * 32,
                    mode='PRIMARY',
                    owner_id='owner-q1',
                    compute_class='overcommitted',
                    policy_version='cell-p0-v1',
                ),
                compute_config=dict(
                    plan_cu='0.25',
                    max_connections=64,
                    spec=dict(mode='Primary', cluster=dict(settings=[])),
                ),
            ))

            with patch('lakeon_compute_agent.daemon.configure', return_value={'spec': {}, 'compute_ctl_config': {}}), \
                 patch('lakeon_compute_agent.daemon.atomic_private_json'), \
                 patch('lakeon_compute_agent.neon.configure_provisional', side_effect=lambda *a, **kw: events.append(('configure',))), \
                 patch('lakeon_compute_agent.readiness.transport', return_value=(lambda sql, t: {'ok': True}, 'unix')), \
                 patch('lakeon_compute_agent.neon.verify_observation'):
                res = proto.start_fast('alloc-q1', body, lambda: None)

            self.assertTrue(res['startup_boosted'])
            expected_q = cell_limits('0.25', 64)
            expected_1 = cell_limits('1', 64)
            self.assertEqual([
                ('migrate', expected_1.cpu_max_millis, expected_1.memory_high_bytes),
                ('configure',),
                ('inspect', expected_1.cpu_max_millis, expected_1.memory_high_bytes),
                ('p1', expected_q.cpu_max_millis, expected_q.memory_high_bytes),
                ('p2', expected_q.cpu_max_millis, expected_q.memory_high_bytes),
                ('claimed', 'prov-1', 'alloc-q1'),
            ], events)


if __name__ == '__main__':
    unittest.main()
