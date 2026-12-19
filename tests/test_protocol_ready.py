from dataclasses import replace
import unittest
import test_protocol
from lakeon_compute_agent.neon import NeonLaunch, NeonError
from lakeon_compute_agent.protocol import AgentProtocol, ProtocolError
from lakeon_compute_agent.supervisor import execution_digest


class ReadyProtocolTest(unittest.TestCase):
    body = test_protocol.ProtocolTest.body
    # Reuse the journal/clock helpers, not the inherited test cases.
    def setUp(self):
        test_protocol.ProtocolTest.setUp(self)
        self.launch = NeonLaunch(self.unit.identity, 65534, 65534, '/opt/neon', '/var/lib/native',
                                 '/var/lib/native/config.json', 56500, 36500, 36501, 36502, self.unit.limits,listen_address='192.168.3.122')
        self.unit = self.launch.unit_spec()
        self.allocation = replace(self.allocation, spec_digest=execution_digest(self.unit))
        self.observation = dict(tenant_id='1'*32, timeline_id='2'*32, port='56500',
                                unix_socket_directories=self.launch.socket_directory,
                                listen_addresses='192.168.3.122', default_transaction_read_only='off')
        self.driver.inspect = lambda unit:'process-receipt' if self.driver.live else None
        self.query = lambda sql, timeout:self.observation
        self.protocol = AgentProtocol(self.journal,self.driver,self.root/'locks',lambda ref,allocation:self.unit,
                                      self.gate,readiness_resolver=lambda allocation:(self.launch,self.query))

    def test_ready_requires_started_process_and_verified_sql_and_is_not_durable_state(self):
        with self.assertRaises(ProtocolError):self.protocol.execute('READY','ca_1',self.body('READY'))
        self.protocol.execute('START','ca_1',self.body())
        result=self.protocol.execute('READY','ca_1',self.body('READY'))
        self.assertEqual('STARTING', result['observation']['state'])
        self.assertEqual(dict(tenant_id='1'*32,timeline_id='2'*32,mode='PRIMARY',pg_host='192.168.3.122',pg_port=56500),result['pg'])
        self.assertEqual('STARTING',self.journal.inspect('ca_1')['state'])
        self.assertEqual(1,self.driver.starts)
        self.assertNotIn('socket',str(result))

    def test_wrong_storage_process_exit_and_revoked_allocation_never_ready(self):
        self.protocol.execute('START','ca_1',self.body())
        self.observation['tenant_id']='3'*32
        with self.assertRaises(NeonError):self.protocol.execute('READY','ca_1',self.body('READY'))
        self.observation['tenant_id']='1'*32
        self.driver.live=False
        with self.assertRaises(NeonError):self.protocol.execute('READY','ca_1',self.body('READY'))
        self.driver.live=True
        self.protocol.execute('STOP','ca_1',self.body('STOP'))
        with self.assertRaises(ProtocolError):self.protocol.execute('READY','ca_1',self.body('READY'))

    def test_expiry_and_peer_revocation_during_query_reject_result(self):
        self.protocol.execute('START','ca_1',self.body())
        def slow(sql,timeout):self.now=120_000;return self.observation
        self.query=slow
        with self.assertRaises(ProtocolError):self.protocol.execute('READY','ca_1',self.body('READY'))
        self.now=100_000;self.query=lambda sql,timeout:self.observation
        checks=[0]
        def revoked():
            checks[0]+=1
            if checks[0]>1:raise ProtocolError('CERTIFICATE_REVOKED')
        with self.assertRaises(ProtocolError):self.protocol.execute('READY','ca_1',self.body('READY'),peer_check=revoked)

    def test_process_replacement_during_sql_rejects_ready(self):
        self.protocol.execute('START','ca_1',self.body())
        def replaced(sql,timeout):
            self.driver.inspect=lambda unit:'new-process'
            return self.observation
        self.query=replaced
        with self.assertRaises(NeonError) as caught:self.protocol.execute('READY','ca_1',self.body('READY'))
        self.assertEqual('PG_PROCESS_CHANGED',caught.exception.code)

    def test_readiness_catalog_cannot_substitute_another_execution(self):
        self.protocol.execute('START','ca_1',self.body())
        self.protocol.readiness_resolver=lambda allocation:(replace(self.launch,work_directory='/var/lib/other'),self.query)
        with self.assertRaises(NeonError):self.protocol.execute('READY','ca_1',self.body('READY'))

    def test_no_ready_provider_fails_closed(self):
        self.protocol.execute('START','ca_1',self.body())
        self.protocol.readiness_resolver=None
        with self.assertRaises(ProtocolError):self.protocol.execute('READY','ca_1',self.body('READY'))

    def test_socket_only_compute_is_not_publishable_as_tcp_route(self):
        self.launch=replace(self.launch,listen_address='')
        self.unit=self.launch.unit_spec()
        # Launch settings are trusted catalog content; SQL must agree before publishing.
        self.protocol.execute('START','ca_1',self.body())
        self.observation['listen_addresses']=''
        with self.assertRaises(NeonError) as caught:self.protocol.execute('READY','ca_1',self.body('READY'))
        self.assertEqual('PG_PRIVATE_LISTENER_REQUIRED',caught.exception.code)

    def test_public_wildcard_or_loopback_listen_is_rejected(self):
        for address in ('*','0.0.0.0','8.8.8.8','127.0.0.1','192.168.3.122,10.0.0.1'):
            with self.subTest(address=address),self.assertRaises(ValueError):
                replace(self.launch,listen_address=address)
