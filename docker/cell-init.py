#!/usr/bin/env python3
"""Minimal PID-1 reaper for the shared compute cell container.

Forwards termination signals to the cell-agent child, reaps orphaned zombies
from sandboxed endpoints, and exits with the child's status.
"""
import errno
import os
import signal
import sys


def main():
    args = sys.argv[1:]
    if args and args[0] == '--':
        args = args[1:]
    if not args:
        sys.stderr.write('usage: cell-init -- <command> [args...]\n')
        return 2

    child_pid = os.fork()
    if child_pid == 0:
        os.execvp(args[0], args)

    def forward(signum, _frame):
        try:
            os.kill(child_pid, signum)
        except ProcessLookupError:
            pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(sig, forward)

    while True:
        try:
            pid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            return 0
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if pid == child_pid:
            if os.WIFEXITED(status):
                return os.WEXITSTATUS(status)
            if os.WIFSIGNALED(status):
                return 128 + os.WTERMSIG(status)
            return 1


if __name__ == '__main__':
    sys.exit(main())
