"""Bounded local HTTP client executed inside an endpoint's network namespace.

Called as a short-lived subprocess (`<python> -m lakeon_compute_agent.netns_http`)
so `setns(CLONE_NEWNET)` never alters the parent cell-agent's network namespace.
Talks exclusively to 127.0.0.1 inside the target netns.
"""
from __future__ import annotations

import ctypes
import http.client
import json
import os
import subprocess
import sys

CLONE_NEWNET = 0x40000000


class NetnsHttpError(RuntimeError):
    """Raised when an HTTP call inside an endpoint network namespace fails."""


def _enter_netns(netns_path: str) -> None:
    fd = os.open(netns_path, os.O_RDONLY)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.setns(fd, CLONE_NEWNET) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
    finally:
        os.close(fd)


def request_in_netns(netns_path: str, method: str, path: str, port: int = 55434,
                     body: bytes | None = None, timeout: float = 5.0) -> tuple[int, bytes]:
    _enter_netns(netns_path)
    conn = http.client.HTTPConnection('127.0.0.1', int(port), timeout=float(timeout))
    try:
        headers = {'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
            headers['Content-Length'] = str(len(body))
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read(2 * 1024 * 1024)
        return resp.status, data
    finally:
        conn.close()


def netns_request(netns_path: str, method: str, path: str, port: int = 55434,
                  body=None, timeout: float = 5.0) -> tuple[int, bytes]:
    """Run an HTTP request inside `netns_path` via an isolated subprocess."""
    if isinstance(body, (dict, list)):
        payload = json.dumps(body, separators=(',', ':')).encode('utf-8')
    elif isinstance(body, str):
        payload = body.encode('utf-8')
    elif isinstance(body, (bytes, bytearray)):
        payload = bytes(body)
    else:
        payload = b''

    env = dict(os.environ)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    existing = env.get('PYTHONPATH', '')
    if pkg_parent not in existing.split(':'):
        env['PYTHONPATH'] = f'{pkg_parent}:{existing}' if existing else pkg_parent

    try:
        proc = subprocess.run(
            [sys.executable, '-m', 'lakeon_compute_agent.netns_http',
             str(netns_path), str(method), str(path), str(int(port)), f'{float(timeout):.3f}'],
            input=payload if method in ('POST', 'PUT', 'PATCH') else None,
            capture_output=True,
            timeout=max(1.0, float(timeout) + 2.0),
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise NetnsHttpError(f'netns HTTP timeout ({method} {path})') from exc
    except OSError as exc:
        raise NetnsHttpError(f'netns HTTP exec failed: {exc}') from exc

    stdout = proc.stdout.decode('utf-8', 'replace').strip()
    if not stdout:
        stderr = proc.stderr.decode('utf-8', 'replace').strip()
        raise NetnsHttpError(f'netns HTTP empty output (rc={proc.returncode}): {stderr[:200]}')
    try:
        parsed = json.loads(stdout)
    except ValueError as exc:
        raise NetnsHttpError(f'netns HTTP invalid JSON: {stdout[:200]}') from exc
    if proc.returncode != 0 or int(parsed.get('status', 0)) == 0:
        raise NetnsHttpError(str(parsed.get('error') or f'rc={proc.returncode}'))
    return int(parsed['status']), str(parsed.get('body', '')).encode('utf-8')


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 5:
        sys.stderr.write('usage: netns_http <netns_path> <method> <path> <port> <timeout>\n')
        return 2
    netns_path, method, path, port_s, timeout_s = args
    body = sys.stdin.buffer.read() if method in ('POST', 'PUT', 'PATCH') else None
    try:
        status, data = request_in_netns(netns_path, method, path, int(port_s), body, float(timeout_s))
        out = json.dumps({'status': status, 'body': data.decode('utf-8', 'replace')}).encode('utf-8')
        sys.stdout.buffer.write(out)
        return 0
    except Exception as exc:
        out = json.dumps({'status': 0, 'error': str(exc)}).encode('utf-8')
        sys.stdout.buffer.write(out)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
