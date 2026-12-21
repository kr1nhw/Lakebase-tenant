"""Explicitly constructed, bounded mTLS server. Importing never opens a listener."""
import hashlib
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
import re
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


class AgentHTTPServer(ThreadingHTTPServer):
    daemon_threads=True
    block_on_close=False
    # SO_REUSEADDR so a restart rebinds immediately while the previous
    # generation's connections sit in TIME_WAIT. It never lets two live
    # listeners share the port, which is the property that matters.
    allow_reuse_address=True

    def __init__(self,address,context,protocol,peer_policy,max_connections=16,ingress_timeout=5):
        ip=ipaddress.ip_address(address[0])
        allowed=[ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8')]
        if ip.version!=4 or not any(ip in network for network in allowed):
            raise ValueError('Explicit private IPv4 listener required')
        if not isinstance(peer_policy,PeerPolicy):
            raise ValueError('Enrolled certificate policy required')
        if context.protocol!=ssl.PROTOCOL_TLS_SERVER or context.verify_mode!=ssl.CERT_REQUIRED or context.minimum_version<ssl.TLSVersion.TLSv1_2:
            raise ValueError('Strict mutual TLS required')
        if type(max_connections) is not int or not 1<=max_connections<=64:
            raise ValueError('Bounded connection budget required')
        if type(ingress_timeout) not in (int,float) or not 0.1<=ingress_timeout<=10:
            raise ValueError('Bounded absolute ingress deadline required')
        self.ingress_timeout=ingress_timeout
        self.context,self.protocol,self.peer_policy=context,protocol,peer_policy
        self.slots=threading.BoundedSemaphore(max_connections)
        super().__init__(address,_Handler)

    def get_request(self):
        connection,address=super().get_request()
        connection.settimeout(5)
        return connection,address

    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()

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
                self.RequestHandlerClass(secured,address,self,ingress_deadline=deadline,ingress_timer=timer)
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

    def __init__(self,*args,ingress_deadline,ingress_timer):
        self.ingress_deadline,self.ingress_timer=ingress_deadline,ingress_timer
        super().__init__(*args)

    def _finish_ingress(self):
        if time.monotonic()>=self.ingress_deadline:
            raise ProtocolError('INGRESS_DEADLINE_EXCEEDED',408)
        self.ingress_timer.cancel()

    def setup(self):
        super().setup()
        self.rfile=_HeaderBudget(self.rfile)

    def log_message(self,*args):pass

    def _reply(self,status,value):
        data=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
        self.send_response(status)
        serving=getattr(self.server.protocol,'session_id',None)
        if serving is not None: self.send_header('X-Lakeon-Agent-Session',serving)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Connection','close')
        self.end_headers()
        self.wfile.write(data)
        self.close_connection=True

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
            match=re.fullmatch(r'/v1/allocations/([A-Za-z0-9_.:-]{1,128})(/stop|/ready|/prepare|/prepared|/cancel-unprepared|/start-fast)?',self.path)
            endpoint=re.fullmatch(r'/v1/endpoints/([A-Za-z0-9_.:-]{1,128})/(hibernate|reconfigure)',self.path)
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
                elif match[2]=='/cancel-unprepared':
                    value=self.server.protocol.cancel_unprepared(match[1],body,peer_check)
                elif match[2]=='/prepare':
                    value=self.server.protocol.prepare(match[1],body,peer_check)
                elif match[2]=='/start-fast':
                    value=self.server.protocol.start_fast(match[1],body,peer_check)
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
