import unittest
from types import SimpleNamespace
from unittest.mock import patch
from lakeon_compute_agent.identities import ensure_identities, verify_traversal

class Directory:
    def __init__(self):
        self.users = {}
        self.groups = {}
        self.commands = []
        self.shadow = {}
        self.memberships = {}
        self.files = {'/etc/nsswitch.conf': 'passwd: files systemd\nsubid: files\n',
                      '/etc/subuid': '', '/etc/subgid': ''}
        self.auto_delegate = False

    def read(self, path):
        return self.files[path]

    def enforce(self, provision=False, base=200000, count=2):
        with patch('os.getgrouplist', side_effect=self.getgrouplist):
            ensure_identities(base, count, provision, self, self, self)

    def getgrouplist(self, name, gid):
        return [self.users[name].pw_gid, *self.memberships.get(name, [])]

    def seed(self, uid):
        # Exercise the normal user/group creation path using the host fixture.
        self.enforce(provision=True, base=uid, count=1)
        self.commands.clear()
    def getpwnam(self,name):return self.users[name]
    def getpwuid(self,uid):return next((row for row in self.users.values() if row.pw_uid==uid),None) or self.missing()
    def getgrnam(self,name):return self.groups[name]
    def getgrgid(self,gid):return next((row for row in self.groups.values() if row.gr_gid==gid),None) or self.missing()
    def missing(self):raise KeyError()
    def run(self,argv,**kwargs):
        name=argv[-1]
        if argv[:2] == ['/usr/bin/getent', 'shadow']:
            row = self.shadow.get(name)
            return SimpleNamespace(returncode=0 if row else 2, stdout=row or '', stderr='')
        self.commands.append(argv)
        if argv[0]=='groupadd':
            self.groups[name]=SimpleNamespace(gr_name=name,gr_gid=int(argv[argv.index('--gid')+1]),gr_mem=[])
        else:
            self.users[name]=SimpleNamespace(pw_name=name,pw_uid=int(argv[argv.index('--uid')+1]),pw_gid=int(argv[argv.index('--gid')+1]),
                pw_passwd='x',pw_dir=argv[argv.index('--home-dir')+1],pw_shell=argv[argv.index('--shell')+1],pw_gecos=argv[argv.index('--comment')+1])

            password = argv[argv.index('--password')+1] if '--password' in argv else '!'
            self.shadow[name] = f'{name}:{password}:20775::::::\n'
            if self.auto_delegate and ('--system' not in argv or '--add-subids-for-system' in argv):
                for path in ('/etc/subuid', '/etc/subgid'):
                    self.files[path] += f'{name}:500000:65536\n'

class IdentityTests(unittest.TestCase):
    def test_provision_is_explicit_and_idempotent_for_exact_reserved_identities(self):
        directory=Directory()
        with self.assertRaises(Exception):directory.enforce()
        self.assertEqual([],directory.commands)
        directory.enforce(provision=True)
        self.assertEqual(4,len(directory.commands))
        directory.enforce(provision=True)
        directory.enforce()
        self.assertEqual(4,len(directory.commands))
    def test_any_late_uid_gid_or_name_collision_prevents_all_creation(self):
        for kind in ('uid','gid','name','shell','home'):
            with self.subTest(kind=kind):
                directory=Directory()
                if kind in ('uid','name','shell','home'):
                    name='unrelated' if kind=='uid' else 'lakeon-compute-200001'
                    directory.users[name]=SimpleNamespace(pw_name=name,pw_uid=200001 if kind!='name' else 5,pw_gid=200001,
                        pw_dir='/home/real' if kind=='home' else '/nonexistent',pw_shell='/bin/bash' if kind=='shell' else '/usr/sbin/nologin',pw_gecos='Lakeon compute runtime')
                else:directory.groups['unrelated']=SimpleNamespace(gr_name='unrelated',gr_gid=200001,gr_mem=[])
                with self.assertRaises(Exception):directory.enforce(provision=True)
                self.assertEqual([],directory.commands)
    def test_shadow_lock_required_on_adoption_and_preflight(self):
        name = 'lakeon-compute-200001'
        for record in (f'{name}:sentinel-password-field:20775::::::\n',
                       f'{name}::20775::::::\n', '', 'other:!:20775::::::\n'):
            for provision in (False, True):
                with self.subTest(provision=provision):
                    directory = Directory()
                    directory.seed(200001)
                    directory.shadow[name] = record
                    with self.assertRaisesRegex(RuntimeError, '^HOST_PASSWORD_LOCK_UNVERIFIED$'):
                        directory.enforce(provision=provision, base=200000 if provision else 200001,
                                          count=2 if provision else 1)
                    self.assertEqual([], directory.commands)

    def test_active_passwd_field_cannot_bypass_a_locked_shadow_record(self):
        directory = Directory()
        directory.seed(200001)
        directory.users['lakeon-compute-200001'].pw_passwd = 'sentinel-password-field'
        with self.assertRaisesRegex(RuntimeError, '^HOST_PASSWORD_LOCK_UNVERIFIED$'):
            directory.enforce(provision=True)
        self.assertEqual([], directory.commands)

    def test_extra_effective_nss_group_rejected_on_adoption_and_preflight(self):
        for provision in (False, True):
            with self.subTest(provision=provision):
                directory = Directory()
                directory.seed(200001)
                directory.memberships['lakeon-compute-200001'] = [27]
                with self.assertRaisesRegex(RuntimeError, 'HOST_GROUP_MEMBERSHIP_UNVERIFIED'):
                    directory.enforce(provision=provision, base=200000 if provision else 200001,
                                      count=2 if provision else 1)
                self.assertEqual([], directory.commands)

    def test_delegated_range_spanning_reserved_ids_blocks_creation_and_preflight(self):
        for path in ('/etc/subuid', '/etc/subgid'):
            for provision in (True, False):
                with self.subTest(path=path, provision=provision):
                    directory = Directory()
                    if not provision:
                        directory.enforce(provision=True)
                        directory.commands.clear()
                    directory.files[path] = 'other:199999:3\n'
                    with self.assertRaisesRegex(RuntimeError, 'RESERVED_SUBID_COLLISION'):
                        directory.enforce(provision)
                    self.assertEqual([], directory.commands)

    def test_ordinary_files_default_and_adjacent_ranges_are_supported(self):
        directory = Directory()
        directory.files['/etc/nsswitch.conf'] = 'passwd: files systemd\n# subid: external\n'
        directory.files['/etc/subuid'] = 'other:199999:1\nother:200002:2\n'
        directory.enforce(provision=True)
        directory.enforce()

    def test_external_or_ambiguous_subid_sources_fail_before_mutation(self):
        for policy in ('SuBiD: sss', 'subid: files sss', 'subid: files\nsubid: sss'):
            with self.subTest(policy=policy):
                directory = Directory()
                directory.files['/etc/nsswitch.conf'] = policy
                with self.assertRaisesRegex(RuntimeError, 'SUBID_SOURCE_UNVERIFIED'):
                    directory.enforce(provision=True)
                self.assertEqual([], directory.commands)

    def test_unverifiable_subid_ranges_fail_before_mutation(self):
        for entry in ('owner:199999:invalid', 'owner:0610000:02', 'owner:4294967294:20'):
            with self.subTest(entry=entry):
                directory = Directory()
                directory.files['/etc/subgid'] = entry
                with self.assertRaisesRegex(RuntimeError, 'SUBID_RANGE_UNVERIFIED'):
                    directory.enforce(provision=True)
                self.assertEqual([], directory.commands)

    def test_allocation_cannot_hold_an_unrelated_subordinate_range(self):
        for owner in ('lakeon-compute-200001', '200001', 'nss-alias'):
            with self.subTest(owner=owner):
                directory = Directory()
                if owner == 'nss-alias':
                    directory.seed(200001)
                    directory.users[owner] = directory.users['lakeon-compute-200001']
                directory.files['/etc/subgid'] = f'{owner}:500000:1\n'
                with self.assertRaisesRegex(RuntimeError, 'RESERVED_SUBID_COLLISION'):
                    directory.enforce(provision=True)
                self.assertEqual([], directory.commands)

    def test_provision_creates_no_delegation_on_a_host_with_automatic_ranges(self):
        directory = Directory()
        directory.auto_delegate = True
        directory.enforce(provision=True)
        self.assertEqual('', directory.files['/etc/subuid'])
        self.assertEqual('', directory.files['/etc/subgid'])

    def test_child_traversal_failure_is_closed_and_does_not_probe_journal(self):
        with patch('subprocess.run',return_value=SimpleNamespace(returncode=1)) as run:
            with self.assertRaises(Exception):verify_traversal('/var/lib/lakeon-compute-work','/opt/lakeon/compute-runtime/d/rootfs',200000)
            kwargs=run.call_args.kwargs
            self.assertEqual(200000,kwargs['user'])
            self.assertEqual([],kwargs['extra_groups'])
            self.assertNotIn('journal',' '.join(run.call_args.args[0]))
            self.assertTrue(callable(kwargs['preexec_fn']))
