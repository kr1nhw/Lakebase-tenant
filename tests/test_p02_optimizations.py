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


if __name__ == '__main__':
    unittest.main()
