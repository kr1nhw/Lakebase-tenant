"""Controlled root-only two-instance networking gate; never run with live Agent.

Usage: PYTHONPATH=compute-agent python3 tests/functional_network_linux.py host.json
Uses slots250/251 only for temporary local namespaces and tables. The manifest
must describe a route-audited /24; no public networking or policy changes occur.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import struct
import sys
import time
import uuid
from lakeon_compute_agent.model import ComputeIdentity
from lakeon_compute_agent.sandbox import Sandbox


def check_cluster_dns(server):
    name = b''.join(bytes([len(label)])+label for label in b'kubernetes.default.svc.cluster.local'.split(b'.'))+b'\x00'
    for protocol in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        query_id = int.from_bytes(os.urandom(2), 'big')
        packet = struct.pack('!6H', query_id, 0x0100, 1, 0, 0, 0)+name+struct.pack('!HH', 1, 1)
        with socket.socket(socket.AF_INET, protocol) as client:
            client.settimeout(2)
            client.connect((server, 53))
            if protocol == socket.SOCK_DGRAM:
                client.sendall(packet)
                reply = client.recv(4096)
            else:
                client.sendall(struct.pack('!H', len(packet))+packet)
                with client.makefile('rb') as data:
                    size = struct.unpack('!H', data.read(2))[0]
                    reply = data.read(size)
                    if len(reply) != size:
                        raise RuntimeError('Truncated TCP DNS response')
        response_id, flags, _, answers, _, _ = struct.unpack('!6H', reply[:12])
        if response_id != query_id or not flags & 0x8000 or flags & 15 or not answers:
            raise RuntimeError(f'Invalid {protocol.name} DNS answer from {server}')


def main():
    if sys.platform!='linux' or os.geteuid()!=0: raise RuntimeError('Linux root required')
    manifest=json.loads(Path(sys.argv[1]).read_text())
    client_ip='10.251.253.2'
    client_gateway='10.251.253.1'
    client_network='10.251.253.0/30'
    import ipaddress
    routes=json.loads(subprocess.check_output(['ip','-j','route','show','table','all']))
    if any(route.get('dst','default')!='default' and ipaddress.ip_network(client_network).overlaps(ipaddress.ip_network(route['dst'],strict=False)) for route in routes):
        raise RuntimeError('Functional source subnet overlaps host routes')
    # Only the disposable test listener is added to these temporary allocations.
    # Its second DNAT alias deliberately has no corresponding egress permission.
    if any(r['address']==client_ip for r in manifest['egress']):
        raise RuntimeError('Test service address overlaps approved inventory')
    manifest=dict(manifest,pg_sources=[manifest['private_address']+'/32',client_ip+'/32'],
                  egress=[*manifest['egress'],dict(address=client_ip,protocol='tcp',port=29100)])
    sandbox=Sandbox(manifest)
    identities=[ComputeIdentity('functional-'+uuid.uuid4().hex,'test',manifest['host']['host_id'],manifest['host']['boot_id'],manifest['host']['agent_epoch']) for _ in range(2)]
    servers=[]
    nonce=uuid.uuid4().hex[:10]
    client_ns='lakeon-functional-source-'+nonce
    client_veth='lfs'+nonce
    client_peer='lfp'+nonce
    fixture_table='lakeon_test_'+nonce
    alias_installed=False
    def run(argv):subprocess.run(argv,check=True,capture_output=True,timeout=5)
    try:
        run(['ip','netns','add',client_ns])
        run(['ip','link','add',client_veth,'type','veth','peer','name',client_peer])
        run(['ip','link','set',client_peer,'netns',client_ns])
        run(['ip','addr','add',client_gateway+'/30','dev',client_veth])
        run(['ip','link','set',client_veth,'up'])
        for argv in (['ip','addr','add',client_ip+'/30','dev',client_peer],['ip','link','set',client_peer,'up'],['ip','link','set','lo','up'],['ip','route','add','default','via',client_gateway]):
            run(['ip','netns','exec',client_ns]+argv)
        for index,identity in enumerate(identities):
            sandbox.prepare(identity,250+index,29000+index)
            ns=sandbox.names(identity,250+index)[0]
            program='import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",55433)); s.listen();\nwhile True:\n c,a=s.accept(); c.sendall(b"ok"); c.close()'
            servers.append(subprocess.Popen(['ip','netns','exec',ns,'/usr/bin/python3','-c',program],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        deadline=time.monotonic()+5
        while True:
            try:
                with socket.create_connection((manifest['private_address'],29000),timeout=.5) as connection:
                    assert connection.recv(2)==b'ok'
                break
            except OSError:
                if time.monotonic()>deadline: raise RuntimeError('Approved local OUTPUT mapping failed')
                time.sleep(.05)
        from lakeon_compute_agent.systemd_driver import NativeHost
        monitor = NativeHost()
        namespace = '/run/netns/' + sandbox.names(identities[0],250)[0]
        assert monitor.namespace_listener(namespace,55433)
        positive='import socket,sys; s=socket.create_connection((sys.argv[1],29000),timeout=2); assert s.recv(2)==b"ok"'
        run(['ip','netns','exec',client_ns,'/usr/bin/python3','-c',positive,manifest['private_address']])
        # Local OUTPUT must not permit an unapproved source directly to a child.
        target=sandbox.names(identities[1],251)[-1]
        denied=socket.socket()
        denied.settimeout(1)
        denied.bind(('127.0.0.1',0))
        try:
            denied.connect((target,55433))
            raise AssertionError('Unapproved local OUTPUT reached child')
        except (TimeoutError,ConnectionRefusedError,OSError): pass
        finally: denied.close()
        ns=sandbox.names(identities[0],250)[0]
        probe='import socket,sys; s=socket.socket(); s.settimeout(1)\ntry: s.connect((sys.argv[1],int(sys.argv[2])))\nexcept OSError: sys.exit(0)\nsys.exit(1)'
        for address,port in ((target,55433),('169.254.169.254',80),(manifest['private_address'],22)):
            result=subprocess.run(['ip','netns','exec',ns,'/usr/bin/python3','-c',probe,address,str(port)],timeout=3)
            if result.returncode: raise AssertionError('Cross-instance/metadata/host-management isolation failed')
        for dns in manifest['dns_servers']:
            subprocess.run(['ip','netns','exec',ns,sys.executable,str(Path(__file__).resolve()),'--dns',dns],
                           check=True,timeout=8)
        server='import socket; s=socket.socket(); s.bind(("'+client_ip+'",29100)); s.listen()\nwhile True:\n c,_=s.accept(); c.sendall(b"owned-fixture"); c.close()'
        servers.append(subprocess.Popen(['ip','netns','exec',client_ns,sys.executable,'-c',server],
                                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        deadline = time.monotonic()+3
        while True:
            try:
                with socket.create_connection((client_ip,29100),timeout=0.5) as peer:
                    if peer.recv(32) != b'owned-fixture':
                        raise RuntimeError('Synthetic service returned the wrong identity')
                break
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Synthetic listener failed to start')
                time.sleep(0.05)
        veth=sandbox.names(identities[0],250)[1]
        sandbox.rules(f'''table ip {fixture_table} {{
          chain test_service {{ type nat hook prerouting priority -105; policy accept;
            iifname "{veth}" ip daddr {client_ip} tcp dport 29101 dnat to {client_ip}:29100; }}
        }}''')
        alias_installed=True
        direct='import socket,sys; s=socket.create_connection((sys.argv[1],29100),timeout=2); assert s.recv(32)==b"owned-fixture"'
        run(['ip','netns','exec',ns,sys.executable,'-c',direct,client_ip])
        # The unapproved alias reaches the same approved IP/port after DNAT.
        # Filtering by the post-translation tuple would incorrectly connect.
        alias='import socket,sys; s=socket.socket(); s.settimeout(1)\ntry: s.connect((sys.argv[1],29101))\nexcept TimeoutError: sys.exit(0)\nsys.exit(1)'
        run(['ip','netns','exec',ns,sys.executable,'-c',alias,client_ip])
        # Force usable IPv6 addressing on both ends, then prove that a real
        # host listener remains unreachable even with neighbor discovery bypassed.
        first_ns,first_veth,first_peer,*_=sandbox.names(identities[0],250)
        host6='fd42:6c61:6b65:1::1'
        child6='fd42:6c61:6b65:1::2'
        run(['ip','-6','addr','add',host6+'/64','dev',first_veth,'nodad'])
        run(['ip','netns','exec',first_ns,'ip','-6','addr','add',child6+'/64','dev',first_peer,'nodad'])
        host_mac=Path('/sys/class/net/'+first_veth+'/address').read_text().strip()
        peer_mac=json.loads(subprocess.check_output(['ip','netns','exec',first_ns,'ip','-j','link','show','dev',first_peer],text=True))[0]['address']
        run(['ip','netns','exec',first_ns,'ip','-6','neigh','replace',host6,'lladdr',host_mac,'nud','permanent','dev',first_peer])
        run(['ip','-6','neigh','replace',child6,'lladdr',peer_mac,'nud','permanent','dev',first_veth])
        with socket.socket(socket.AF_INET6) as listener6:
            listener6.bind((host6,29002))
            listener6.listen()
            probe6='import socket,sys; s=socket.socket(socket.AF_INET6); s.settimeout(1)\ntry: s.connect((sys.argv[1],29002))\nexcept OSError: sys.exit(0)\nsys.exit(1)'
            run(['ip','netns','exec',first_ns,'/usr/bin/python3','-c',probe6,host6])
        servers[0].terminate()
        servers[0].wait(timeout=5)
        assert not monitor.namespace_listener(namespace,55433)
        assert monitor.namespace_listener('/run/netns/' + sandbox.names(identities[1],251)[0],55433)
        print('PASS: approved UDP/TCP cluster DNS, direct fixture and denied DNAT alias; IPv6 namespace-to-host listener denied; approved remote FORWARD and host OUTPUT mapping; unapproved OUTPUT, cross-instance FORWARD, metadata and host-management denied')
    finally:
        if alias_installed:
            run(['nft','delete','table','ip',fixture_table])
        for process in servers:
            process.terminate()
            process.wait(timeout=5)
        for index,identity in enumerate(identities):
            sandbox.cleanup(identity,250+index)
        subprocess.run(['ip','netns','delete',client_ns],capture_output=True,timeout=5)
        subprocess.run(['ip','link','delete',client_veth],capture_output=True,timeout=5)

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--dns':
        check_cluster_dns(sys.argv[2])
    else:
        main()
