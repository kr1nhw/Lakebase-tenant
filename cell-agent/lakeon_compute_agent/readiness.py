"""A7: readiness over a persistent libpq connection instead of a psql fork.

`start_ready` polls until PostgreSQL answers, so the previous implementation
forked a whole `psql` process (and re-read the system catalogs) on every poll,
every ~100 ms, for every waking endpoint. With 280 endpoints waking together
that is hundreds of thousands of forks. This transport keeps one connection
per endpoint socket directory and reconnects only when the connection broke.

The connection is opened with the agent's privileges rather than the endpoint
UID: PostgreSQL permits a superuser process to connect over a `0700` socket
directory owned by another UID, and the endpoint's own control is the socket
path plus the PG role in the connection string, not the OS user.
"""
import json
import os
import threading
import time

# A connection is only worth keeping while a readiness wait is actually running.
IDLE_TTL_SECONDS = 30.0
# Readiness polls may not outlive the caller's deadline by more than this.
CONNECT_TIMEOUT_SECONDS = 2


class ReadinessError(RuntimeError):
    """Transient connection/startup failure: the endpoint is not ready yet."""

    def __init__(self, code='PG_NOT_READY'):
        self.code = code
        super().__init__(code)


def driver_module():
    """Return an available libpq binding, or None when only psql is installed."""
    for name in ('psycopg', 'psycopg2'):
        try:
            return __import__(name)
        except ImportError:
            continue
    return None


def available():
    return driver_module() is not None


class LibpqReadiness:
    """One cached connection per endpoint socket directory."""

    def __init__(self, now=time.monotonic, module=None):
        self._now = now
        self._module = module if module is not None else driver_module()
        self._lock = threading.RLock()
        self._connections = {}

    @property
    def kind(self):
        return 'libpq:' + (getattr(self._module, '__name__', '') or 'none')

    def _connect(self, launch, timeout):
        module = self._module
        if module is None:
            raise ReadinessError('LIBPQ_UNAVAILABLE')
        connect_timeout = max(1, min(int(timeout) or 1, CONNECT_TIMEOUT_SECONDS))
        try:
            if hasattr(module, 'connect') and module.__name__ == 'psycopg':
                connection = module.connect(
                    host=launch.socket_directory, port=55433, user='cloud_admin',
                    dbname='postgres', connect_timeout=connect_timeout, autocommit=True)
            else:
                connection = module.connect(
                    host=launch.socket_directory, port=55433, user='cloud_admin',
                    dbname='postgres', connect_timeout=connect_timeout)
                connection.set_session(autocommit=True)
        except Exception:
            raise ReadinessError('PG_NOT_READY') from None
        return connection

    def _borrow(self, launch, timeout):
        key = launch.socket_directory
        with self._lock:
            entry = self._connections.get(key)
            if entry is not None:
                connection, used_at = entry
                if self._now() - used_at > IDLE_TTL_SECONDS or _closed(connection):
                    self._discard(key)
                    entry = None
            if entry is None:
                connection = self._connect(launch, timeout)
                self._connections[key] = (connection, self._now())
            else:
                connection = entry[0]
                self._connections[key] = (connection, self._now())
            return key, connection

    def _discard(self, key):
        entry = self._connections.pop(key, None)
        if entry is None:
            return
        try:
            entry[0].close()
        except Exception:
            pass

    def query(self, launch, sql, timeout):
        """Run one fixed readiness query; never accepts caller-supplied SQL."""
        if not isinstance(sql, str) or not sql:
            raise ReadinessError('FIXED_QUERY_REQUIRED')
        key, connection = self._borrow(launch, timeout)
        try:
            cursor = connection.cursor()
            try:
                if hasattr(cursor, 'execute') and connection.__class__.__module__.startswith('psycopg'):
                    # psycopg3 executes lazily: the poll happens in fetchone().
                    cursor.execute(sql)
                    row = cursor.fetchone()
                else:
                    cursor.execute(sql)
                    row = cursor.fetchone()
            finally:
                try:
                    cursor.close()
                except Exception:
                    pass
        except Exception:
            # A broken connection is discarded so the next poll starts clean.
            with self._lock:
                self._discard(key)
            raise ReadinessError('PG_NOT_READY') from None
        if row is None or not row:
            raise ReadinessError('PG_NOT_READY')
        value = row[0]
        if isinstance(value, (dict, list)):
            return value
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            raise ReadinessError('PG_NOT_READY') from None

    def close(self, socket_directory=None):
        """Drop one endpoint's connection, or all of them once the wait is over."""
        with self._lock:
            if socket_directory is None:
                for key in list(self._connections):
                    self._discard(key)
            else:
                self._discard(socket_directory)

    def close_idle(self):
        with self._lock:
            for key in [k for k, (_, used_at) in self._connections.items()
                        if self._now() - used_at > IDLE_TTL_SECONDS]:
                self._discard(key)


def _closed(connection):
    closed = getattr(connection, 'closed', None)
    if isinstance(closed, bool):
        return closed
    return getattr(connection, 'closed', 0) != 0


def psql_query(launch, sql, timeout, allowed_sql):
    """The guaranteed fallback: one bounded psql process per poll."""
    import subprocess
    from .neon import NeonError
    allowed = frozenset((allowed_sql,)) if isinstance(allowed_sql, str) else frozenset(allowed_sql)
    if sql not in allowed:
        raise NeonError('FIXED_QUERY_REQUIRED')
    argv = ['/usr/bin/psql', '-X', '-w', '-A', '-t', '-h', launch.socket_directory, '-p', '55433',
            '-U', 'cloud_admin', '-d', 'postgres', '-c', sql]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                user=launch.uid, group=launch.gid, extra_groups=[],
                                env={'PATH': '/usr/bin', 'PGCONNECT_TIMEOUT': '1'})
        if result.returncode:
            raise NeonError('PG_NOT_READY')
        return json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise NeonError('PG_NOT_READY') from None


def transport(launch, allowed_sql, prefer=None):
    """Return the query(sql, timeout) closure the supervisor's readiness expects.

    `allowed_sql` may be one statement or a collection of them: the cell also
    needs a fixed drain query (how many backends sit mid-transaction), and both
    are host-owned constants, never caller-supplied SQL.
    """
    from .neon import NeonError
    allowed = frozenset((allowed_sql,)) if isinstance(allowed_sql, str) else frozenset(allowed_sql)
    module = driver_module()
    if prefer == 'psql' or module is None:
        return (lambda sql, timeout: psql_query(launch, sql, timeout, allowed)), 'psql'
    libpq = LibpqReadiness(module=module)

    def query(sql, timeout):
        if sql not in allowed:
            raise NeonError('FIXED_QUERY_REQUIRED')
        try:
            return libpq.query(launch, sql, timeout)
        except ReadinessError as error:
            libpq.close(launch.socket_directory)
            raise NeonError(error.code) from None
    return query, libpq.kind


__all__ = ['LibpqReadiness', 'ReadinessError', 'available', 'driver_module',
           'psql_query', 'transport', 'IDLE_TTL_SECONDS']
