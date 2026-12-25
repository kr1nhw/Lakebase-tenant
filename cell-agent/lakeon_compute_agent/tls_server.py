"""Explicitly constructed, bounded mTLS server. Importing never opens a listener."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import http.client
import json
import os
import re
import select
import ssl
import socket
import threading
import time

from .protocol import MAX_BODY, ProtocolError, _object
from .journal import JournalError
from .supervisor import SupervisorError
from .systemd_driver import DriverError
from .neon import NeonError


def server_context(cert_path,key_path,ca_path):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca_path))
    context.load_cert_chain(str(cert_path),str(key_path))
    return context


class PeerPolicy:
    def __init__(self,approved_fingerprints,now=time.time):
        if not callable(approved_fingerprints) or not callable(now):
            raise ValueError('Live approved certificate inventory required')
        self.approved,self.now=approved_fingerprints,now

    def check(self,der,certificate):
        try:
            approved=self.approved()
            if (not isinstance(approved,(set,frozenset)) or not approved
                    or any(not isinstance(x,str) or not re.fullmatch('[0-9a-f]{64}',x) for x in approved)
                    or not der or hashlib.sha256(der).hexdigest() not in approved):
                raise ValueError('Certificate not enrolled')
            uris=[v for kind,v in certificate.get('subjectAltName',()) if kind=='URI']
            if uris!=['spiffe://lakeon/control-plane']:
                raise ValueError('Wrong certificate role')
            if not ssl.cert_time_to_seconds(certificate['notBefore']) <= self.now() < ssl.cert_time_to_seconds(certificate['notAfter']):
                raise ValueError('Certificate outside validity window')
        except (ValueError,TypeError,KeyError,AttributeError) as error:
            raise ProtocolError('CONTROL_PLANE_CERTIFICATE_NOT_APPROVED',403) from error


class _HeaderBudget:
    def __init__(self,raw):self.raw,self.used=raw,0
    def readline(self,size=-1):
        limit=16385-self.used
        if limit<=0:raise http.client.LineTooLong('headers')
        value=self.raw.readline(min(size,limit) if size>=0 else limit)
        self.used+=len(value)
        if self.used>16384:raise http.client.LineTooLong('headers')
        return value
    def __getattr__(self,name):return getattr(self.raw,name)


class AgentHTTPServer(HTTPServer):
    # SO_REUSEADDR so a restart rebinds immediately while the previous
    # generation's connections sit in TIME_WAIT. It never lets two live
    # listeners share the port, which is the property that matters.
    allow_reuse_address=True
    request_queue_size=128

    def __init__(self,address,context,protocol,peer_policy,max_connections=64,ingress_timeout=5,keepalive_timeout=15):
        ip=ipaddress.ip_address(address[0])
        allowed=[ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8')]
        if ip.version!=4 or not any(ip in network for network in allowed):
            raise ValueError('Explicit private IPv4 listener required')
        if not isinstance(peer_policy,PeerPolicy):
            raise ValueError('Enrolled certificate policy required')
        if context.protocol!=ssl.PROTOCOL_TLS_SERVER or context.verify_mode!=ssl.CERT_REQUIRED or context.minimum_version<ssl.TLSVersion.TLSv1_2:
            raise ValueError('Strict mutual TLS required')
        if type(max_connections) is not int or not 1<=max_connections<=256:
            raise ValueError('Bounded connection budget required')
        if type(ingress_timeout) not in (int,float) or not 0.1<=ingress_timeout<=10:
            raise ValueError('Bounded absolute ingress deadline required')
        self.ingress_timeout=ingress_timeout
        self.keepalive_timeout=max(1.0, float(keepalive_timeout))
        self.max_connections=max_connections
        self.context,self.protocol,self.peer_policy=context,protocol,peer_policy
        self.slots=threading.BoundedSemaphore(max_connections)
        overflow_cap=min(64, max(4, max_connections // 2))
        self._overflow_slots=threading.BoundedSemaphore(overflow_cap)
        self._executor=ThreadPoolExecutor(max_workers=max_connections, thread_name_prefix='cell-rpc')
        self._overflow_executor=ThreadPoolExecutor(max_workers=overflow_cap, thread_name_prefix='cell-rpc-q')
        super().__init__(address,_Handler)

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._executor.shutdown(wait=False)
            self._overflow_executor.shutdown(wait=False)

    def get_request(self):
        connection,address=super().get_request()
        connection.settimeout(5)
        try:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return connection,address

    def process_request(self,request,address):
        if self.slots.acquire(blocking=False):
            try:
                self._executor.submit(self.process_request_thread, request, address)
            except BaseException:
                self.slots.release()
                self.shutdown_request(request)
                raise
            return
        if not self._overflow_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self._overflow_executor.submit(self._queued_request_thread, request, address)
        except BaseException:
            self._overflow_slots.release()
            self.shutdown_request(request)
            raise

    def _queued_request_thread(self, request, address):
        try:
            wait_budget=min(1.5, float(self.ingress_timeout))
            if self.slots.acquire(timeout=wait_budget):
                self.process_request_thread(request, address)
            else:
                self._reject_busy(request)
                self.shutdown_request(request)
        except Exception:
            self.handle_error(request, address)
            self.shutdown_request(request)
        finally:
            self._overflow_slots.release()

    def _reject_busy(self, request):
        timer=None
        try:
            with self.context.wrap_socket(request,server_side=True,do_handshake_on_connect=False) as secured:
                def expire():
                    try:secured.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                timer=threading.Timer(min(1.5, float(self.ingress_timeout)), expire)
                timer.daemon=True
                timer.start()
                secured.do_handshake()
                self.peer_policy.check(secured.getpeercert(binary_form=True),secured.getpeercert())
                body=b'{"error":"AGENT_BUSY"}'
                serving=getattr(self.protocol,'session_id',None)
                session_hdr=(f'X-Lakeon-Agent-Session: {serving}\r\n'.encode() if serving else b'')
                resp=(b'HTTP/1.1 503 Service Unavailable\r\n'
                      + session_hdr
                      + b'Content-Type: application/json\r\n'
                      + f'Content-Length: {len(body)}\r\n'.encode()
                      + b'Connection: close\r\n\r\n'
                      + body)
                secured.sendall(resp)
        except Exception:
            pass
        finally:
            if timer is not None:
                timer.cancel()

    def process_request_thread(self,request,address):
        try:
            self.finish_request(request,address)
        except Exception:
            self.handle_error(request,address)
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def finish_request(self,request,address):
        # The deadline covers total handshake+headers+body time, not just idle reads.
        with self.context.wrap_socket(request,server_side=True,do_handshake_on_connect=False) as secured:
            deadline=time.monotonic()+self.ingress_timeout
            def expire():
                try:secured.shutdown(socket.SHUT_RDWR)
                except OSError:pass
            timer=threading.Timer(self.ingress_timeout,expire)
            timer.daemon=True
            timer.start()
            try:
                secured.do_handshake()
                # Reject unenrolled leaves before reading any HTTP header bytes.
                self.peer_policy.check(secured.getpeercert(binary_form=True),secured.getpeercert())
                self.RequestHandlerClass(secured,address,self,ingress_deadline=deadline,ingress_timer=timer,expire_fn=expire)
            finally:timer.cancel()

    def handle_error(self,request,address):
        pass  # Never log exception bodies, peer credentials, request paths or config.

# An operator may opt in to a local traceback for the generic 503 path. It is
# off by default and never changes the response the peer sees: the wire stays
# error-code-only, and nothing about the request reaches the log.
DEBUG = os.environ.get('CELL_DEBUG') == '1'


class _Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    server_version='LakeonComputeAgent'
    sys_version=''

    def __init__(self,*args,ingress_deadline,ingress_timer,expire_fn=None):
        self.ingress_deadline,self.ingress_timer=ingress_deadline,ingress_timer
        self._expire_fn=expire_fn
        self._requests_handled=0
        super().__init__(*args)

    def _finish_ingress(self):
        if time.monotonic()>=self.ingress_deadline:
            raise ProtocolError('INGRESS_DEADLINE_EXCEEDED',408)
        if self.ingress_timer is not None:
            self.ingress_timer.cancel()

    def setup(self):
        super().setup()
        self._raw_rfile=self.rfile
        self.rfile=_HeaderBudget(self._raw_rfile)

    def handle_one_request(self):
        if self._requests_handled > 0:
            self.rfile = _HeaderBudget(self._raw_rfile)
            # Wait up to keepalive_timeout for the next request to begin without
            # arming the strict ingress timer until bytes are actually readable.
            try:
                if getattr(self.connection, 'pending', lambda: 0)() == 0:
                    readable, _, _ = select.select([self.connection], [], [], self.server.keepalive_timeout)
                    if not readable:
                        self.close_connection = True
                        return
            except (OSError, ValueError):
                self.close_connection = True
                return
            self.connection.settimeout(max(1.0, float(self.server.ingress_timeout)))
            self.ingress_deadline = time.monotonic() + self.server.ingress_timeout
            if self._expire_fn is not None:
                self.ingress_timer = threading.Timer(self.server.ingress_timeout, self._expire_fn)
                self.ingress_timer.daemon = True
                self.ingress_timer.start()
        self._requests_handled += 1
        try:
            super().handle_one_request()
        finally:
            if self.ingress_timer is not None:
                self.ingress_timer.cancel()

    def log_message(self,*args):pass

    def _should_keep_alive(self, status):
        if status >= 400:
            return False
        if getattr(self, 'request_version', 'HTTP/1.0') < 'HTTP/1.1':
            return False
        conn_hdr = (self.headers.get('Connection') or '').lower() if hasattr(self, 'headers') and self.headers else 'close'
        if 'close' in conn_hdr:
            return False
        slots = getattr(self.server, 'slots', None)
        total = getattr(slots, '_initial_value', 1)
        free = getattr(slots, '_value', 0)
        # Shed idle keep-alive sockets automatically under heavy burst or tiny test budgets.
        return total >= 4 and free * 4 >= total

    def _reply(self,status,value):
        data=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
        keep_alive=self._should_keep_alive(status)
        self.send_response(status)
        serving=getattr(self.server.protocol,'session_id',None)
        if serving is not None: self.send_header('X-Lakeon-Agent-Session',serving)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        if keep_alive:
            self.send_header('Connection','keep-alive')
            self.send_header('Keep-Alive',f'timeout={int(self.server.keepalive_timeout)}')
        else:
            self.send_header('Connection','close')
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        self.close_connection = not keep_alive

    def _handle(self):
        try:
            der=self.connection.getpeercert(binary_form=True)
            certificate=self.connection.getpeercert()
            def peer_check():
                self.server.peer_policy.check(der,certificate)
                requested=self.headers.get_all('X-Lakeon-Agent-Session')
                if requested is not None and requested!=[getattr(self.server.protocol,'session_id',None)]:
                    raise ProtocolError('AGENT_SESSION_CHANGED')
            self.server.peer_policy.check(der,certificate)
            match=re.fullmatch(r'/v1/allocations/([A-Za-z0-9_.:-]{1,128})(/stop|/ready|/prepare|/prepared|/cancel-unprepared|/start-fast|/resume-fast)?',self.path)
            endpoint=re.fullmatch(r'/v1/endpoints/([A-Za-z0-9_.:-]{1,128})/(hibernate|reconfigure|park-s2|unpark-s2)',self.path)
            if self.command=='GET':
                self._finish_ingress()
                peer_check()
                if self.path=='/v1/host/health':value=self.server.protocol.health()
                elif self.path=='/v1/host':value=self.server.protocol.host()
                elif self.path=='/v1/host/reconciliation':value=self.server.protocol.reconciliation_view()
                elif self.path=='/v1/host/resources':
                    value=self.server.protocol.resource_snapshot()
                elif self.path=='/v1/cell/resources':
                    value=self.server.protocol.cell_resources()
                elif self.path=='/v1/cell/drain/status':
                    value=self.server.protocol.drain_status()
                elif self.path=='/v1/cell/health':
                    # Fixed-size boolean plus session/sequence: safe to poll.
                    value=dict(**self.server.protocol.health(),cell=self.server.protocol.cell_summary())
                elif self.path=='/v1/cell/status':
                    value=self.server.protocol.cell_status()
                elif match and match[2]=='/prepared':value=self.server.protocol.catalog.get(match[1])
                elif match and not match[2]:value=self.server.protocol.inspect(match[1])
                else:raise ProtocolError('ENDPOINT_NOT_FOUND',404)
            else:
                reconcile=self.path=='/v1/host/reconcile' and self.command=='POST'
                # G0.14 cell-level commands: drain and hot reload.
                cell_command=self.path in ('/v1/cell/drain','/v1/cell/reload') and self.command=='POST'
                if not reconcile and not cell_command and not endpoint and (
                        not match or ((self.command=='PUT') != (match[2] is None))):
                    raise ProtocolError('ENDPOINT_NOT_FOUND',404)
                if endpoint and self.command!='POST':
                    raise ProtocolError('ENDPOINT_NOT_FOUND',404)
                lengths=self.headers.get_all('Content-Length',[])
                transfer_encoding=self.headers.get_all('Transfer-Encoding',[])
                if (transfer_encoding or len(lengths)!=1
                        or not re.fullmatch('[0-9]{1,8}',lengths[0])):
                    # Identical duplicate lengths are still rejected; bounded discard
                    # makes that rejection reliable on Linux/OpenSSL with unread TLS input.
                    if (not transfer_encoding and lengths and len(set(lengths))==1
                            and re.fullmatch('[0-9]{1,8}',lengths[0])
                            and int(lengths[0])<=MAX_BODY+1):
                        self.rfile.read(int(lengths[0]))
                    raise ProtocolError('INVALID_CONTENT_LENGTH',400)
                length=int(lengths[0])
                if not 0<length<=MAX_BODY:
                    # Drain only a bounded one-byte overflow under the absolute deadline.
                    # Otherwise unread TLS input can reset/truncate the small 413 response.
                    if length==MAX_BODY+1:self.rfile.read(length)
                    raise ProtocolError('BODY_TOO_LARGE',413)
                body=self.rfile.read(length)
                if len(body)!=length:raise ProtocolError('INCOMPLETE_BODY',400)
                self._finish_ingress()
                # Reading a valid, bounded request before sending a session rejection
                # prevents TCP close with unread TLS records from discarding the 409.
                peer_check()
                if reconcile:
                    value=self.server.protocol.reconcile(json.loads(body,object_pairs_hook=_object),peer_check)
                elif cell_command and self.path=='/v1/cell/drain':
                    value=self.server.protocol.drain(body,peer_check)
                elif cell_command and self.path=='/v1/cell/reload':
                    value=self.server.protocol.reload(body,peer_check)
                elif endpoint and endpoint[2]=='hibernate':
                    value=self.server.protocol.hibernate(endpoint[1],body,peer_check)
                elif endpoint and endpoint[2]=='reconfigure':
                    value=self.server.protocol.reconfigure(endpoint[1],body,peer_check)
                elif endpoint and endpoint[2]=='park-s2':
                    value=self.server.protocol.park_s2(endpoint[1],body,peer_check)
                elif endpoint and endpoint[2]=='unpark-s2':
                    value=self.server.protocol.unpark_s2(endpoint[1],body,peer_check)
                elif match[2]=='/cancel-unprepared':
                    value=self.server.protocol.cancel_unprepared(match[1],body,peer_check)
                elif match[2]=='/prepare':
                    value=self.server.protocol.prepare(match[1],body,peer_check)
                elif match[2]=='/start-fast':
                    value=self.server.protocol.start_fast(match[1],body,peer_check)
                elif match[2]=='/resume-fast':
                    value=self.server.protocol.resume_fast(match[1],body,peer_check)
                elif match[2]=='/prepared':raise ProtocolError('ENDPOINT_NOT_FOUND',404)
                else:
                    action='START' if self.command=='PUT' else ('READY' if match[2]=='/ready' else 'STOP')
                    value=self.server.protocol.execute(action,match[1],body,peer_check=peer_check)
            if match and match[2] in ('/prepare','/prepared'):
                value={key:item for key,item in value.items() if key!='audit_mount_version'}
            self._reply(200,value)
        except ProtocolError as error:self._reply(error.status,dict(error=error.code))
        except (JournalError,SupervisorError,NeonError) as error:self._reply(409,dict(error=error.code))
        except DriverError as error:
            payload=dict(error='RUNTIME_OBSERVATION_UNCERTAIN')
            if getattr(error,'code',None): payload['code']=error.code
            if getattr(error,'detail',None): payload['detail']=error.detail
            self._reply(502,payload)
        except Exception:
            if DEBUG:
                import traceback,sys
                traceback.print_exc(file=sys.stderr)
            self._reply(503,dict(error='AGENT_OPERATION_FAILED'))

    do_GET=_handle
    do_PUT=_handle
    do_POST=_handle
