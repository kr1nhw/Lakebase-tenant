"""Bounded local HTTP client for compute_ctl inside an endpoint's network namespace.

Prefers direct root-netns HTTP over the veth peer address (`meta skuid 0 ... dport 55434`)
so `cell-agent` avoids spawning a Python subprocess on the critical `start-fast` path,
falling back automatically to an isolated `setns(CLONE_NEWNET)` subprocess if direct
routing is unavailable.
"""
from __future__ import annotations

import ctypes
import errno
import http.client
import json
import os
import subprocess
import sys

CLONE_NEWNET = 0x40000000


class NetnsHttpError(RuntimeError):
    """Raised when an HTTP call inside an endpoint network namespace fails."""


def _encode_body(body) -> bytes:
    if isinstance(body, (dict, list)):
        return json.dumps(body, separators=(',', ':')).encode('utf-8')
    if isinstance(body, str):
        return body.encode('utf-8')
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    return b''


def _http_call(host: str, port: int, method: str, path: str,
               payload: bytes | None, timeout: float) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, int(port), timeout=float(timeout))
    try:
        headers = {'Accept': 'application/json'}
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            headers['Content-Length'] = str(len(payload))
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read(2 * 1024 * 1024)
        return resp.status, data
    finally:
        conn.close()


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
    return _http_call('127.0.0.1', int(port), method, path, body, float(timeout))


def slot_http_request(netns_path: str, method: str, path: str, port: int = 55434,
                      body=None, timeout: float = 5.0,
                      direct_host: str | None = None) -> tuple[int, bytes]:
    """Execute HTTP call directly over veth when possible, falling back to setns subprocess."""
    payload = _encode_body(body) if method in ('POST', 'PUT', 'PATCH') else None
    if direct_host:
        try:
            return _http_call(direct_host, int(port), method, path, payload, float(timeout))
        except ConnectionRefusedError as exc:
            # Route is reachable; compute_ctl HTTP server is simply not listening yet.
            raise NetnsHttpError(f'direct HTTP connection refused ({method} {path})') from exc
        except OSError as exc:
            if getattr(exc, 'errno', None) == errno.ECONNREFUSED:
                raise NetnsHttpError(f'direct HTTP connection refused ({method} {path})') from exc
            # Fall through to netns subprocess if host output firewall has not yet been upgraded.
        except http.client.HTTPException as exc:
            raise NetnsHttpError(f'direct HTTP protocol error ({method} {path}): {exc}') from exc
    return netns_request(netns_path, method, path, port=port, body=payload, timeout=timeout)


def netns_request(netns_path: str, method: str, path: str, port: int = 55434,
                  body=None, timeout: float = 5.0) -> tuple[int, bytes]:
    """Run an HTTP request inside `netns_path` via an isolated subprocess."""
    payload = _encode_body(body)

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
