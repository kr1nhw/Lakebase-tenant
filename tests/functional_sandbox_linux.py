"""Root-run native sandbox probe against a complete approved runtime rootfs.

Usage: PYTHONPATH=compute-agent python3 tests/functional_sandbox_linux.py /rootfs
No cloud operations. Creates only temporary local work and bwrap namespaces.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from lakeon_compute_agent.sandbox import no_new_privileges


def run_probe(argv):
    result=subprocess.run(argv,user=200001,group=200001,extra_groups=[],capture_output=True,
                          text=True,timeout=15,preexec_fn=no_new_privileges)
    if result.returncode:
        # This fixture invokes fixed bwrap argv without any config/credentials.
        raise RuntimeError(f'Native unprivileged sandbox gate failed: returncode={result.returncode}, stderr={result.stderr[:4096]!r}')
    return result


def main():
    if sys.platform!='linux' or os.geteuid()!=0:
        raise RuntimeError('Run as root on approved Linux host')
    rootfs=str(Path(sys.argv[1]).resolve(strict=True))
    host_pid=os.getpid()
    with tempfile.TemporaryDirectory(prefix='lakeon-sandbox-') as directory:
        work=Path(directory)
        os.chmod(work,0o755)
        secret=work/'host-secret'
        secret.write_text('not-visible')
        # Different UID, clean mount/PID/IPC/network namespaces and no host root
        # bind: the host secret must be absent and the outer PID inaccessible.
        argv=['/usr/bin/bwrap','--unshare-pid','--unshare-ipc','--unshare-uts','--unshare-net',
              '--ro-bind',rootfs,'/','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--cap-drop','ALL','--',
              '/bin/sh','-c',f'set -eu; test ! -e {secret}; test ! -e /proc/{host_pid}; test "$(id -u)" != 0']
        run_probe(argv)
    print('PASS: unprivileged mount/PID/IPC/network sandbox, private host file and PID exclusion')

if __name__=='__main__': main()
