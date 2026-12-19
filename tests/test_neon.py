from dataclasses import replace
import unittest

from lakeon_compute_agent.model import AllocationSpec, ComputeIdentity
from lakeon_compute_agent.neon import NeonLaunch, NeonError, configure, verify_observation
from lakeon_compute_agent.resources import ResourceLimits
from lakeon_compute_agent.supervisor import execution_digest


class NeonTest(unittest.TestCase):
    def setUp(self):
        self.launch = NeonLaunch(ComputeIdentity('canary-1', 'inc-1', 'host', 'boot', 1),
                                 62000, 62000, '/opt/lakeon-compute', '/var/lib/lakeon-canary/work',
                                 '/var/lib/lakeon-canary/config.json', 56500, 36500, 36501, 36502,
                                 ResourceLimits(1000, 1024**3, 2*1024**3, 128))
        self.allocation = AllocationSpec(self.launch.identity, '1'*32, '2'*32, 'PRIMARY',
                                         'canary-owner', 'overcommitted', 'v1',
                                         execution_digest(self.launch.unit_spec()))

    def source(self):
        return {'spec': {'mode': 'Primary', 'tenant_id': '1'*32, 'timeline_id': '2'*32,
                         'cluster': {'settings': [{'name': 'shared_buffers', 'value': '128MB', 'vartype': 'string'}]}},
                'compute_ctl_config': {}}

    def test_fixed_native_argv_and_local_socket(self):
        unit = self.launch.unit_spec()
        self.assertEqual('/opt/lakeon-compute/bin/compute_ctl', unit.argv[0])
        self.assertIn('--dev', unit.argv)
        self.assertIn('postgresql://cloud_admin@localhost:56500/postgres?host=/var/lib/lakeon-canary/work/socket', unit.argv)
        self.assertIn('/var/lib/lakeon-canary/config.json', unit.argv)
        self.assertEqual(self.launch.identity, unit.identity)

    def test_ports_and_paths_rejected_before_execution(self):
        for changes in [{'pg_port': 80}, {'pg_port': True}, {'external_http_port': 56500},
                        {'work_directory': '/var/lib/../etc'}, {'artifacts_directory': 'relative'}]:
            with self.assertRaises(ValueError):
                replace(self.launch, **changes)

    def test_config_is_copied_and_bound_to_storage_identity(self):
        source = self.source()
        result = configure(source, self.allocation, self.launch)
        settings = {s['name']: s['value'] for s in result['spec']['cluster']['settings']}
        self.assertEqual('', settings['listen_addresses'])
        self.assertEqual('/var/lib/lakeon-canary/work/socket', settings['unix_socket_directories'])
        self.assertEqual('56500', settings['port'])
        self.assertEqual('128MB', settings['shared_buffers'])
        self.assertEqual(1, len(source['spec']['cluster']['settings']))
        bad = self.source()
        bad['spec']['timeline_id'] = '3'*32
        with self.assertRaises(NeonError):
            configure(bad, self.allocation, self.launch)

    def test_duplicate_identity_and_execution_digest_mismatch_rejected(self):
        bad = self.source()
        bad['spec']['cluster']['settings'] += [
            {'name': 'neon.tenant_id', 'value': '1'*32}, {'name': 'neon.tenant_id', 'value': '3'*32}]
        with self.assertRaises(NeonError):
            configure(bad, self.allocation, self.launch)
        with self.assertRaises(NeonError):
            configure(self.source(), self.allocation, replace(self.launch, pg_port=56501))

    def observation(self):
        return dict(tenant_id='1'*32, timeline_id='2'*32, port='56500',
                    unix_socket_directories=self.launch.socket_directory, listen_addresses='',
                    default_transaction_read_only='off')

    def test_sql_readiness_requires_exact_storage_and_socket_identity(self):
        verify_observation(self.observation(), self.allocation, self.launch)
        for key, bad in [('tenant_id', '3'*32), ('timeline_id', '3'*32), ('port', '56501'),
                         ('unix_socket_directories', '/tmp'), ('listen_addresses', '*'),
                         ('default_transaction_read_only', 'on')]:
            with self.assertRaises(NeonError):
                verify_observation({**self.observation(), key: bad}, self.allocation, self.launch)

    def test_ready_requires_same_process_before_and_after_sql(self):
        from lakeon_compute_agent.neon import start_ready
        class Journal:
            def inspect(self, allocation_id):
                return {'state': 'STARTING'}
        class Driver:
            def __init__(self): self.values = iter(['original', 'replacement'])
            def inspect(self, unit): return next(self.values)
        class Supervisor:
            journal = Journal()
            driver = Driver()
            def start(self, allocation, unit): return 'original'
        with self.assertRaises(NeonError) as error:
            start_ready(Supervisor(), self.allocation, self.launch,
                        lambda sql, timeout: self.observation(), timeout_seconds=1)
        self.assertEqual('PG_PROCESS_CHANGED', error.exception.code)

    def test_ready_returns_only_after_identity_and_journal_checks(self):
        from lakeon_compute_agent.neon import start_ready
        class Journal:
            def inspect(self, allocation_id): return {'state': 'STARTING'}
        class Driver:
            def inspect(self, unit): return 'original'
        class Supervisor:
            journal = Journal()
            driver = Driver()
            def start(self, allocation, unit): return 'original'
        result = start_ready(Supervisor(), self.allocation, self.launch,
                             lambda sql, timeout: self.observation(), timeout_seconds=1)
        self.assertEqual('original', result)
        Supervisor.journal.inspect = lambda allocation_id: {'state': 'REVOKED'}
        with self.assertRaises(NeonError) as error:
            start_ready(Supervisor(), self.allocation, self.launch,
                        lambda sql, timeout: self.observation(), timeout_seconds=1)
        self.assertEqual('PG_START_REVOKED', error.exception.code)

    def test_storage_mode_must_match_allocation(self):
        source = self.source()
        source['spec']['mode'] = 'Replica'
        with self.assertRaises(NeonError):
            configure(source, self.allocation, self.launch)

    def test_readiness_timeout_does_not_stop_or_release_allocation(self):
        from lakeon_compute_agent.neon import start_ready
        class Journal:
            def inspect(self, allocation_id): return {'state': 'STARTING'}
        class Driver:
            def inspect(self, unit): return 'original'
        class Supervisor:
            journal = Journal()
            driver = Driver()
            def start(self, allocation, unit): return 'original'
            def stop(self, unit): raise AssertionError('Timeout must not release')
        def unavailable(sql, timeout):
            raise NeonError('PG_NOT_READY')
        with self.assertRaises(NeonError) as error:
            start_ready(Supervisor(), self.allocation, self.launch, unavailable, timeout_seconds=0.001)
        self.assertEqual('PG_READY_TIMEOUT', error.exception.code)

    def test_functional_canary_rebuild_uses_fresh_pgdata_and_cache_directory(self):
        import functional_neon_canary_linux as canary
        first = canary.launch_description(replace(self.launch.identity, incarnation='inc-1'))
        second = canary.launch_description(replace(self.launch.identity, incarnation='inc-2'))
        self.assertNotEqual(first.work_directory, second.work_directory)
        self.assertNotEqual(first.socket_directory, second.socket_directory)
        self.assertFalse(first.work_directory.startswith(second.work_directory+'/'))
        self.assertFalse(second.work_directory.startswith(first.work_directory+'/'))

    def test_canary_evidence_is_written_atomically_with_private_permissions(self):
        import functional_neon_canary_linux as canary
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'record.json'
            canary.save(path, {'state': 'REVOKED'})
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            self.assertIn('REVOKED', path.read_text())
            self.assertFalse(path.with_suffix('.json.next').exists())

    def test_canary_retry_requires_exact_stopped_journal_revision(self):
        import functional_neon_canary_linux as canary
        canary.validate_retry([], None)
        stopped = [{'state': 'STOPPED', 'revision': 3}]
        with self.assertRaises(RuntimeError):
            canary.validate_retry(stopped, None)
        with self.assertRaises(RuntimeError):
            canary.validate_retry(stopped, 2)
        with self.assertRaises(RuntimeError):
            canary.validate_retry([{'state':'REVOKED','revision':3}], 3)
        canary.validate_retry(stopped, 3)

    def test_trusted_pinned_image_postgres_path_is_optional_and_fenced(self):
        old=self.launch.unit_spec()
        self.assertEqual('/opt/lakeon-compute/v17/bin/postgres',old.argv[old.argv.index('--pgbin')+1])
        actual=replace(self.launch,postgres_binary='/usr/local/bin/postgres')
        self.assertEqual('/usr/local/bin/postgres',actual.unit_spec().argv[old.argv.index('--pgbin')+1])
        self.assertNotEqual(execution_digest(old),execution_digest(actual.unit_spec()))
        self.assertEqual(execution_digest(old),execution_digest(replace(self.launch,postgres_binary='').unit_spec()))
        with self.assertRaises(ValueError):replace(self.launch,postgres_binary='../bin/postgres')
