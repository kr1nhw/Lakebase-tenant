import concurrent.futures
import unittest
import uuid
import test_protocol
from lakeon_compute_agent.protocol import AgentProtocol


class HostSessionTest(unittest.TestCase):
    def setUp(self):test_protocol.ProtocolTest.setUp(self)

    def test_restart_changes_session_without_changing_host_or_allocation_identity(self):
        first=self.protocol.host();second=self.protocol.host()
        self.assertEqual(str(uuid.UUID(first['session_id'])),first['session_id'])
        self.assertEqual(first['session_id'],second['session_id'])
        self.assertGreater(second['sequence'],first['sequence'])
        restarted=AgentProtocol(self.journal,self.driver,self.root/'locks',lambda ref,allocation:self.unit,self.gate)
        current=restarted.host()
        self.assertNotEqual(first['session_id'],current['session_id'])
        self.assertEqual(first['host'],current['host'])
        self.assertEqual(1,current['sequence'])

    def test_concurrent_host_observations_have_unique_increasing_sequence(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            observations=list(pool.map(lambda _:self.protocol.host(),range(24)))
        self.assertEqual(list(range(1,25)),sorted(v['sequence'] for v in observations))
        self.assertEqual(1,len({v['session_id'] for v in observations}))

    def test_missing_pressure_provider_cannot_report_safe(self):
        self.assertEqual(dict(clock_healthy=True,reconciled=True,pressure_safe=False),self.protocol.host()['health'])
        configured=AgentProtocol(self.journal,self.driver,self.root/'locks',lambda ref,allocation:self.unit,self.gate,
                                 pressure_safe=lambda:True)
        self.assertTrue(configured.host()['health']['pressure_safe'])
        self.healthy=False;self.reconciled=False
        self.assertFalse(configured.host()['health']['clock_healthy'])
        self.assertFalse(configured.host()['health']['reconciled'])

    def test_truthy_untyped_health_does_not_grant_safety(self):
        self.gate.clock_healthy=lambda:1
        configured=AgentProtocol(self.journal,self.driver,self.root/'locks',lambda ref,allocation:self.unit,self.gate,
                                 pressure_safe=lambda:'safe')
        self.assertFalse(configured.host()['health']['pressure_safe'])
        self.assertFalse(configured.host()['health']['clock_healthy'])

    def test_health_response_does_not_grow_with_retained_stop_history(self):
        from dataclasses import replace
        from lakeon_compute_agent.model import canonical
        for n in range(260):
            identity=replace(self.unit.identity,allocation_id='old-'+str(n))
            self.journal.revoke(identity)
            self.journal.complete_stop(identity,'a'*64)
        health=self.protocol.health()
        self.assertEqual({'host','session_id','sequence','health'},set(health))
        self.assertLess(len(canonical(health).encode()),2048)
        self.assertEqual(260,len(self.protocol.host()['allocations']))
