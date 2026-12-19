"""Fixed unprivileged host wrapper. Keep per-instance credentials out of argv and systemd."""
import fcntl
import json
import os
import re
import stat
import sys
from urllib.parse import urlsplit


def service_environment(value):
    if (not isinstance(value,dict) or set(value)!={'api_version','audit_endpoint','exporter'}
            or type(value['api_version']) is not int or value['api_version']!=1):
        raise ValueError('INVALID_RUNTIME_SERVICES')
    audit=value['audit_endpoint']
    if not isinstance(audit,str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}:[1-9][0-9]{0,4}',audit) or int(audit.rsplit(':',1)[1])>65535:
        raise ValueError('INVALID_AUDIT_ENDPOINT')
    exporter=value['exporter']
    env={'AUDIT_LOGGING_ENDPOINT':audit,'LBFS_INDEX_EXPORT_ENABLED':'false'}
    if exporter is None:
        return env
    if not isinstance(exporter,dict) or set(exporter)!={'endpoint','bucket','region','access_key','secret_key'}:
        raise ValueError('INVALID_EXPORTER')
    if any(not isinstance(v,str) or not re.fullmatch(r'[!-~]{1,512}',v) for v in exporter.values()):
        raise ValueError('INVALID_EXPORTER')
    url=urlsplit(exporter['endpoint'])
    if (url.scheme!='https' or not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment
            or url.path not in ('','/') or url.port not in (None,443) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}',url.hostname)
            or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',exporter['bucket']) or not re.fullmatch(r'[a-zA-Z0-9-]{1,64}',exporter['region'])):
        raise ValueError('INVALID_EXPORTER_DESTINATION')
    return dict(env,LBFS_INDEX_EXPORT_ENABLED='true',LBFS_INDEX_OBS_ENDPOINT=exporter['endpoint'],
                LBFS_INDEX_OBS_BUCKET=exporter['bucket'],AWS_REGION=exporter['region'],
                AWS_ACCESS_KEY_ID=exporter['access_key'],AWS_SECRET_ACCESS_KEY=exporter['secret_key'])


def bwrap_argv(argv,fd):
    # `--clearenv` is accepted but no longer required: sandbox.py emits it only
    # when the installed bubblewrap understands it (0.4.0, on Rocky 8, does not),
    # and the child environment is already pinned by the launcher's fixed execve
    # environment plus this argv's own --setenv list. If present it must still
    # precede the `--` separator.
    if argv[0]!='/usr/bin/bwrap' or argv.count('--')!=1:
        raise ValueError('INVALID_SANDBOX')
    separator=argv.index('--')
    if '--clearenv' in argv and argv.index('--clearenv')>=separator:
        raise ValueError('INVALID_SANDBOX')
    return argv[:separator]+['--args',str(fd)]+argv[separator:]


def sealed_options(env):
    payload=b''.join(part.encode()+b'\0' for key,value in env.items() for part in ('--setenv',key,value))
    if hasattr(os,'memfd_create'):
        fd=os.memfd_create('lakeon-child-options',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
        if os.write(fd,payload)!=len(payload):
            raise ValueError('INCOMPLETE_RUNTIME_SERVICES')
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
        os.lseek(fd,0,os.SEEK_SET)
        os.set_inheritable(fd,True)
        return fd
    r_fd,w_fd=os.pipe()
    try:
        if os.write(w_fd,payload)!=len(payload):
            raise ValueError('INCOMPLETE_RUNTIME_SERVICES')
    finally:
        os.close(w_fd)
    os.set_inheritable(r_fd,True)
    return r_fd


def main():
    with os.fdopen(os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>8192 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_uid!=os.getuid():
            raise ValueError('INVALID_RUNTIME_SERVICES_FILE')
        env=service_environment(json.load(stream))
    fd=sealed_options(env)
    argv=bwrap_argv(sys.argv[2:],fd)
    os.execve(argv[0],argv,{'PATH':'/usr/bin:/bin'})


if __name__=='__main__':
    try: main()
    except Exception:
        sys.exit('NATIVE_PRIVATE_LAUNCH_FAILED')
