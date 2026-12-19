from dataclasses import asdict
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import tempfile
import threading
import time
import unittest

from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import canonical
from lakeon_compute_agent.protocol import AgentProtocol,CommandGate
from lakeon_compute_agent.tls_server import AgentHTTPServer,PeerPolicy,server_context
import test_supervisor
from tls_fixture import generate_pki


class TlsServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki_tmp=tempfile.TemporaryDirectory();cls.pki=Path(cls.pki_tmp.name)
        cls.fingerprints=generate_pki(cls.pki)
    @classmethod
    def tearDownClass(cls):cls.pki_tmp.cleanup()

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name);host,unit,allocation=test_supervisor.process_fixtures()
        self.host,self.unit,self.allocation=host,unit,allocation
        AgentJournal.initialize(root/'journal.sqlite',host);self.journal=AgentJournal(root/'journal.sqlite',host)
        self.driver=test_supervisor.RecordingDriver(self.journal)
        self.driver.inspect=lambda spec:'process-receipt'
        (root/'locks').mkdir(mode=0o700)
        gate=CommandGate(host,lambda:int(time.time()*1000),lambda:True,lambda:True)
        protocol=AgentProtocol(self.journal,self.driver,root/'locks',lambda ref,allocation:unit,gate)
        self.approved={self.fingerprints['client'],self.fingerprints['wrong-role']}
        policy=PeerPolicy(lambda:frozenset(self.approved))
        self.server=AgentHTTPServer(('127.0.0.1',0),server_context(self.pki/'server.crt',self.pki/'server.key',self.pki/'ca.crt'),protocol,policy)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3)

    def request(self,method,path,body=None,client='client',headers=None):
        context=ssl.create_default_context(cafile=str(self.pki/'ca.crt'))
        if client:context.load_cert_chain(str(self.pki/(client+'.crt')),str(self.pki/(client+'.key')))
        conn=http.client.HTTPSConnection('127.0.0.1',self.server.server_address[1],context=context,timeout=3)
        try:
            conn.request(method,path,body,headers or {})
            response=conn.getresponse();return response.status,json.loads(response.read())
        finally:conn.close()

    def command(self,action='START'):
        now=int(time.time()*1000)
        return canonical(dict(api_version=1,command_id='tls-command',action=action,
                              execution_ref=self.allocation.spec_digest,issued_at_ms=now,expires_at_ms=now+30000,
                              allocation=asdict(self.allocation))).encode()

    def test_real_mtls_supervisor_start_inspect_stop_and_tombstone(self):
        self.assertEqual(200,self.request('GET','/v1/host')[0])
        status,start=self.request('PUT','/v1/allocations/ca_1',self.command())
        self.assertEqual(200,status);self.assertEqual('STARTING',start['state'])
        self.assertEqual('STARTING',self.request('GET','/v1/allocations/ca_1')[1]['state'])
        status,stopped=self.request('POST','/v1/allocations/ca_1/stop',self.command('STOP'))
        self.assertEqual(200,status);self.assertEqual('STOPPED',stopped['state'])
        self.assertEqual(stopped,self.request('POST','/v1/allocations/ca_1/stop',self.command('STOP'))[1])
        self.assertEqual(409,self.request('PUT','/v1/allocations/ca_1',self.command())[0])
        self.assertEqual(1,self.driver.starts);self.assertEqual(1,self.driver.stops)

    def test_private_mount_version_stays_out_of_both_preparation_responses(self):
        from unittest.mock import Mock
        public=dict(api_version=1,state='PREPARED',work_mount_version=1,services_version=1)
        stored=dict(public,audit_mount_version=1)
        self.server.protocol.prepare=Mock(return_value=stored)
        self.server.protocol.catalog=Mock()
        self.server.protocol.catalog.get.return_value=stored
        self.assertEqual((200,public),self.request('POST','/v1/allocations/ca_1/prepare',b'{}'))
        self.assertEqual((200,public),self.request('GET','/v1/allocations/ca_1/prepared'))
        self.assertEqual(1,stored['audit_mount_version'])

    def test_prepare_with_runtime_services_and_missing_spec_returns_neon_config_invalid(self):
        from lakeon_compute_agent.daemon import NativeProtocol
        from lakeon_compute_agent.runtime import Catalog
        from lakeon_compute_agent.sandbox import Sandbox
        root = Path(self.temp.name)
        manifest = dict(subnet='10.252.1.0/24', private_address='192.168.1.3',
                        pg_port_base=20000, uid_base=10000, work_root=str(root/'work'),
                        compute_cpus=[1], runtime_artifacts='/usr/local/neon', runtime_rootfs='/opt/rootfs',
                        dns_servers=['192.168.1.53'], pg_sources=['192.168.1.1/32'],
                        egress=[dict(address='192.168.1.53', protocol=p, port=53) for p in ('udp','tcp')])
        Catalog.initialize(root/'catalog')
        protocol = NativeProtocol(manifest, self.journal, Catalog(root/'catalog'), Sandbox(manifest), root/'locks')
        protocol.gate = self.server.protocol.gate
        protocol.pressure_safe = lambda: True
        self.server.protocol = protocol
        allocation = asdict(self.allocation)
        del allocation['spec_digest']
        now = protocol.gate.now_ms()
        request = dict(api_version=1, command_id='prepare', issued_at_ms=now, expires_at_ms=now+30000,
                       allocation=allocation, compute_config=dict(compute_ctl_config={}, runtime_services=dict(
                           api_version=1, audit_endpoint='collector.example:5000', exporter=None)))
        self.assertEqual((409, {'error':'NEON_CONFIG_INVALID'}),
                         self.request('POST','/v1/allocations/ca_1/prepare',json.dumps(request).encode()))

    def test_old_registered_session_cannot_dispatch_to_restarted_agent(self):
        status,body=self.request('PUT','/v1/allocations/ca_1',self.command(),headers={'X-Lakeon-Agent-Session':'00000000-0000-0000-0000-000000000001'})
        self.assertEqual(409,status)
        self.assertEqual('AGENT_SESSION_CHANGED',body['error'])
        self.assertEqual(0,self.driver.starts)

    def test_stale_session_reads_the_bounded_body_before_rejecting(self):
        from unittest.mock import patch
        from lakeon_compute_agent.tls_server import _HeaderBudget, _Handler
        from queue import Queue
        events=Queue()
        def read(stream,length):
            events.put('read')
            return stream.raw.read(length)
        reply=_Handler._reply
        def respond(handler,status,value):
            events.put('reply')
            return reply(handler,status,value)
        ctx=ssl.create_default_context(cafile=str(self.pki/'ca.crt'))
        ctx.load_cert_chain(str(self.pki/'client.crt'),str(self.pki/'client.key'))
        conn=http.client.HTTPSConnection('127.0.0.1',self.server.server_address[1],context=ctx,timeout=3)
        try:
            with patch.object(_HeaderBudget,'read',read,create=True),patch.object(_Handler,'_reply',respond):
                body=self.command()
                conn.putrequest('PUT','/v1/allocations/ca_1')
                conn.putheader('Content-Length',str(len(body)))
                conn.putheader('X-Lakeon-Agent-Session','stale-session')
                conn.endheaders()
                first=events.get(timeout=2)
                conn.send(body)
                self.assertEqual('read',first)
                response=conn.getresponse()
                self.assertEqual(409,response.status)
                self.assertEqual({'error':'AGENT_SESSION_CHANGED'},json.loads(response.read()))
                self.assertEqual(0,self.driver.starts)
        finally:conn.close()

    def test_missing_certificate_and_wrong_role_or_unapproved_leaf_rejected(self):
        with self.assertRaises((ssl.SSLError,ConnectionError,http.client.RemoteDisconnected)):
            self.request('GET','/v1/host',client=None)
        for client in ('wrong-role','other'):
            with self.assertRaises((ssl.SSLError,ConnectionError,http.client.RemoteDisconnected)):
                self.request('GET','/v1/host',client=client)
        self.approved.add(self.fingerprints['other'])
        self.assertEqual(200,self.request('GET','/v1/host',client='other')[0])
        self.approved.remove(self.fingerprints['client'])
        with self.assertRaises((ssl.SSLError,ConnectionError,http.client.RemoteDisconnected)):
            self.request('GET','/v1/host')

    def test_body_limits_transfer_encoding_and_duplicate_lengths_rejected(self):
        self.assertEqual(413,self.request('PUT','/v1/allocations/ca_1',b'x'*65537)[0])
        self.assertEqual(400,self.request('PUT','/v1/allocations/ca_1',b'',headers={'Transfer-Encoding':'chunked'})[0])
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_server_certificate_requires_correct_ca_and_hostname(self):
        context=ssl.create_default_context()
        with self.assertRaises(ssl.SSLCertVerificationError):
            with context.wrap_socket(__import__('socket').create_connection(self.server.server_address),server_hostname='127.0.0.1'):
                pass
        context=ssl.create_default_context(cafile=str(self.pki/'ca.crt'))
        with self.assertRaises(ssl.SSLCertVerificationError):
            with context.wrap_socket(__import__('socket').create_connection(self.server.server_address),server_hostname='wrong-host'):
                pass

    def test_revoked_certificate_cannot_start_after_waiting_for_coordinator(self):
        import concurrent.futures
        from lakeon_compute_agent.supervisor import ComputeSupervisor
        checked=threading.Event();gate=self.server.protocol.gate;original=gate.check
        def observe(command):original(command);checked.set()
        gate.check=observe
        supervisor=ComputeSupervisor(self.journal,self.driver,self.server.protocol.lock_root,lambda allocation:None)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            with supervisor._locked(self.unit):
                future=pool.submit(self.request,'PUT','/v1/allocations/ca_1',self.command())
                self.assertTrue(checked.wait(2))
                self.approved.remove(self.fingerprints['client'])
            self.assertEqual(403,future.result(timeout=3)[0])
        self.assertIsNone(self.journal.inspect('ca_1'))
        self.assertFalse(self.driver.live)

    def test_duplicate_content_length_is_rejected(self):
        context=ssl.create_default_context(cafile=str(self.pki/'ca.crt'))
        context.load_cert_chain(str(self.pki/'client.crt'),str(self.pki/'client.key'))
        conn=http.client.HTTPSConnection('127.0.0.1',self.server.server_address[1],context=context,timeout=3)
        try:
            body=self.command();conn.putrequest('PUT','/v1/allocations/ca_1')
            conn.putheader('Content-Length',str(len(body)));conn.putheader('Content-Length',str(len(body)))
            conn.endheaders(body)
            response=conn.getresponse();self.assertEqual(400,response.status);response.read()
        finally:conn.close()
        self.assertIsNone(self.journal.inspect('ca_1'))

    def test_wildcard_or_public_listener_is_refused_before_bind(self):
        context=server_context(self.pki/'server.crt',self.pki/'server.key',self.pki/'ca.crt')
        for address in ('0.0.0.0','8.8.8.8'):
            instance=None
            try:
                with self.assertRaises(ValueError):
                    instance=AgentHTTPServer((address,0),context,self.server.protocol,self.server.peer_policy)
            finally:
                if instance is not None:instance.server_close()

    def test_trickled_headers_have_absolute_deadline_and_release_worker(self):
        import socket
        self.server.slots=threading.BoundedSemaphore(1)
        self.server.ingress_timeout=0.25
        context=ssl.create_default_context(cafile=str(self.pki/'ca.crt'))
        context.load_cert_chain(str(self.pki/'client.crt'),str(self.pki/'client.key'))
        raw=socket.create_connection(self.server.server_address,timeout=2)
        connection=context.wrap_socket(raw,server_hostname='127.0.0.1')
        try:
            connection.sendall(b'GET /v1/host HTTP/1.1\r\nX-Slow: ')
            for _ in range(8):
                time.sleep(0.08)
                try:connection.sendall(b'x')
                except (ssl.SSLError,ConnectionError):break
            deadline=time.monotonic()+1
            while not self.server.slots.acquire(blocking=False):
                self.assertLess(time.monotonic(),deadline,'Slow ingress retained worker past absolute deadline')
                time.sleep(0.01)
            self.server.slots.release()
        finally:connection.close()
        self.assertEqual(200,self.request('GET','/v1/host')[0])
