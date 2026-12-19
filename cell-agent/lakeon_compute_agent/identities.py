"""Operator-only reserved host identities. Never creates accounts on serve paths."""
import grp
import os
import pwd
import re
import subprocess
from .sandbox import no_new_privileges
from .systemd_driver import NativeHost

COMMENT='Lakeon compute runtime'


def _verify_credentials(host, name, uid):
    # Keyed getent follows the effective shadow NSS policy on Python 3.11+
    # (including versions without spwd). Never propagate its output.
    result = host.run(['/usr/bin/getent', 'shadow', name], check=False)
    rows = result.stdout.splitlines()
    fields = rows[0].split(':') if len(rows) == 1 else []
    if (result.returncode or len(fields) != 9 or fields[0] != name
            or not (fields[1].startswith('!') or fields[1] == '*')):
        raise RuntimeError('HOST_PASSWORD_LOCK_UNVERIFIED')
    if set(os.getgrouplist(name, uid)) != {uid}:
        raise RuntimeError('HOST_GROUP_MEMBERSHIP_UNVERIFIED')


def _verify_subids(host, pwd_db, reserved):
    # libsubid defaults to files when there is no subid entry. Enumeration
    # from external plugins is not supported by this provisioning command.
    sources = []
    for line in host.read('/etc/nsswitch.conf').splitlines():
        key, separator, value = line.partition(':')
        if separator and key.strip().lower() == 'subid':
            sources.append(re.split(r'\s+#', value, maxsplit=1)[0].split())
    if sources and sources != [['files']]:
        raise RuntimeError('SUBID_SOURCE_UNVERIFIED')

    owners = {str(uid) for uid in reserved} | {f'lakeon-compute-{uid}' for uid in reserved}
    for path in ('/etc/subuid', '/etc/subgid'):
        try:
            contents = host.read(path)
        except FileNotFoundError:
            # The files provider has no grants without its database.
            continue
        for line in contents.splitlines():
            if not line.strip() or (line.startswith('#') and ':' not in line):
                continue
            # shadow accepts base-0 numbers. Reject noncanonical forms instead
            # of accidentally interpreting an octal start/count as decimal.
            match = re.fullmatch(r'([^:\s]+):(0|[1-9][0-9]{0,9}):([1-9][0-9]{0,9})', line)
            if not match:
                raise RuntimeError('SUBID_RANGE_UNVERIFIED')
            owner, start, count = match.groups()
            start = int(start)
            stop = start + int(count)
            if stop > 2**32:
                raise RuntimeError('SUBID_RANGE_UNVERIFIED')
            if owner in owners or (start < reserved.stop and reserved.start < stop):
                raise RuntimeError('RESERVED_SUBID_COLLISION')
            # shadow also honors another login name resolving to the same UID.
            try:
                owner_uid = pwd_db.getpwnam(owner).pw_uid
            except KeyError:
                continue
            if owner_uid in reserved:
                raise RuntimeError('RESERVED_SUBID_COLLISION')


def ensure_identities(uid_base,count,provision=False,pwd_db=pwd,grp_db=grp,host=None):
    if type(uid_base) is not int or not 100000<=uid_base<=2**31-541 or type(count) is not int or not 0<=count<=540:
        raise RuntimeError('DEDICATED_UID_RANGE_REQUIRED')
    if not count:
        return
    host=host or NativeHost()
    def lookup(method,key):
        try:return method(key)
        except KeyError:return None
    def inspect(uid):
        name='lakeon-compute-'+str(uid)
        by_name=lookup(pwd_db.getpwnam,name)
        by_uid=lookup(pwd_db.getpwuid,uid)
        group_name=lookup(grp_db.getgrnam,name)
        group_gid=lookup(grp_db.getgrgid,uid)
        for account in (by_name,by_uid):
            if account is not None and (account.pw_name!=name or account.pw_uid!=uid or account.pw_gid!=uid
                    or account.pw_dir!='/nonexistent' or account.pw_shell!='/usr/sbin/nologin' or account.pw_gecos!=COMMENT):
                raise RuntimeError('RESERVED_IDENTITY_COLLISION')
        for group in (group_name,group_gid):
            if group is not None and (group.gr_name!=name or group.gr_gid!=uid or set(group.gr_mem)-{name}):
                raise RuntimeError('RESERVED_GROUP_COLLISION')
        if (by_name is None)!=(by_uid is None) or (group_name is None)!=(group_gid is None):
            raise RuntimeError('HOST_IDENTITY_LOOKUP_INCONSISTENT')
        if by_name is not None:
            if by_name.pw_passwd != 'x' or by_uid.pw_passwd != 'x':
                raise RuntimeError('HOST_PASSWORD_LOCK_UNVERIFIED')
            _verify_credentials(host, name, uid)
        return name,by_name,group_name
    # Validate the entire range before the first mutation. A late collision must
    # not leave accounts created earlier in this operator invocation.
    reserved = range(uid_base, uid_base + count)
    _verify_subids(host, pwd_db, reserved)
    for uid in reserved:
        name,account,group=inspect(uid)
        if not provision and (account is None or group is None):
            raise RuntimeError('HOST_IDENTITIES_NOT_PROVISIONED')
    if provision:
        for uid in reserved:
            name,account,group=inspect(uid)  # NSS may have changed after pre-scan.
            if group is None: host.run(['groupadd','--gid',str(uid),name])
            if account is None:
                host.run(['useradd','--system','--uid',str(uid),'--gid',str(uid),'--no-user-group','--no-create-home',
                          '--no-log-init','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',
                          '--comment',COMMENT,'--password','!',name])
            name,account,group=inspect(uid)
            if account is None or group is None: raise RuntimeError('IDENTITY_PROVISION_INCOMPLETE')
        _verify_subids(host, pwd_db, reserved)


def verify_traversal(work_root,runtime_rootfs,uid):
    # Only tenant-visible roots are inspected. The journal must remain private.
    program=('import os,sys; from pathlib import Path; '
             'roots=[Path(value) for value in sys.argv[1:]]; '
             'sys.exit(0 if all(root.is_dir() and all(os.access(path,os.X_OK) '
             'for path in (root,*root.parents)) for root in roots) else 1)')
    result=subprocess.run(['/usr/bin/python3','-I','-c',program,work_root,runtime_rootfs],
                          user=uid,group=uid,extra_groups=[],capture_output=True,timeout=5,
                          preexec_fn=no_new_privileges)
    if result.returncode: raise RuntimeError('TENANT_ROOT_TRAVERSAL_DENIED')
