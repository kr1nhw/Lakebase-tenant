"""Fixed privileged launcher for one endpoint process tree (D1).

Invoked only by `cgroup_driver.CgroupDriver`. It joins the endpoint's cgroup
subtree and its network namespace first, then permanently drops to the endpoint
UID and execs the sandbox argv in place, so the sandboxed tree keeps the pid the
agent recorded. The process is deliberately NOT tied to the agent's lifetime
(no PR_SET_PDEATHSIG): the agent may re-exec itself in place for a hot reload
while these trees keep running.

Both joins must happen while still privileged and before the exec: bubblewrap
cannot be asked to enter an existing network namespace (it can only create a new
one), and the cgroup files are root-writable only.

Arguments are positional and never come from RPC:
    cgroup_launch.py <cgroup.procs> <uid> <gid> <netns|-> -- <argv...>
"""
import ctypes
import os
import sys

CLONE_NEWNET = 0x40000000


def _no_new_privileges():
    # PR_SET_NO_NEW_PRIVS: sticky, and it must be set while still privileged.
    if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) != 0:
        raise RuntimeError('NO_NEW_PRIVILEGES_REQUIRED')


def _join_netns(fd_number):
    """Enter the endpoint namespace through a file descriptor, not a path.

    The agent opens /run/netns/<name> in its own mount namespace (where the
    bind mount created by `ip netns add` lives) and passes the descriptor here
    with pass_fds. Resolving the path again in this process returned a plain
    empty file on some setups and setns answered EINVAL; an inherited fd cannot
    be resolved to the wrong object.
    """
    if fd_number < 0:
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setns(ctypes.c_int(fd_number), ctypes.c_int(CLONE_NEWNET)) != 0:
        raise RuntimeError('NETWORK_NAMESPACE_JOIN_FAILED')
    os.close(fd_number)


def main():
    # sys.argv == [script, cgroup.procs, uid, gid, netns-fd, '--', argv0, ...]
    if len(sys.argv) < 7 or sys.argv[5] != '--':
        sys.exit('CGROUP_LAUNCH_ARGUMENT_ERROR')
    procs, uid, gid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    netns = -1 if sys.argv[4] == '-' else int(sys.argv[4])
    argv = sys.argv[6:]
    if not argv or uid < 1 or gid < 1:
        sys.exit('CGROUP_LAUNCH_ARGUMENT_ERROR')
    os.umask(0o077)
    # Join before dropping privileges: cgroup.procs is root-writable only, and
    # a process that moved itself afterwards could escape the plan ceilings.
    with open(procs, 'w') as stream:
        stream.write('0')
    _join_netns(netns)
    _no_new_privileges()
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    if os.getuid() != uid or os.getgid() != gid or os.getgroups():
        raise RuntimeError('PRIVILEGE_DROP_FAILED')
    os.execve(argv[0], argv, {'PATH': '/usr/bin:/bin'})


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Only our own fixed error codes are printed: this stream is the
        # endpoint's start.err, never a place for paths or credentials.
        sys.exit('CGROUP_LAUNCH_FAILED:' + type(error).__name__ + ':' + str(error)[:120])
