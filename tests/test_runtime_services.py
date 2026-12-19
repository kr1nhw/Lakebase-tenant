import copy
import unittest
from lakeon_compute_agent.private_launch import service_environment, bwrap_argv


class RuntimeServicesTests(unittest.TestCase):
    def setUp(self):
        self.services=dict(api_version=1,audit_endpoint='collector.cluster.local:9881',
                           exporter=dict(endpoint='https://obs.example.org',bucket='private-example',region='region-a',
                                         access_key='fixtureAccess',secret_key='fixtureSecret'))

    def test_only_fixed_child_variables_and_descriptor_are_passed(self):
        env=service_environment(self.services)
        self.assertEqual('fixtureSecret',env['AWS_SECRET_ACCESS_KEY'])
        self.assertEqual('true',env['LBFS_INDEX_EXPORT_ENABLED'])
        args=bwrap_argv(['/usr/bin/bwrap','--clearenv','--','/usr/local/bin/compute_ctl'],17)
        self.assertEqual(['/usr/bin/bwrap','--clearenv','--args','17','--','/usr/local/bin/compute_ctl'],args)
        self.assertNotIn('fixtureSecret',str(args))
        self.assertNotIn('fixtureAccess',str(args))

    def test_unknown_keys_external_options_and_delimiter_injection_rejected(self):
        for group,key,value in [('root','env',{}),('exporter','secret_key','x\0--setenv'),('exporter','endpoint','http://bad.site'),
                                ('exporter','endpoint','https://user@site.net'),('root','audit_endpoint','127.0.0.1:65536')]:
            with self.subTest(key=key):
                body=copy.deepcopy(self.services)
                (body if group=='root' else body[group])[key]=value
                with self.assertRaises(ValueError): service_environment(body)
