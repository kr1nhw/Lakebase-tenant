"""Live Python server fixture for Java's transport tests, never a deployment entrypoint."""
from dataclasses import asdict,replace
import json
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tls_fixture import generate_pki
from test_supervisor import process_fixtures,RecordingDriver
from lakeon_compute_agent.journal import AgentJournal
from lakeon_compute_agent.model import ComputeIdentity
from lakeon_compute_agent.protocol import AgentProtocol,CommandGate,ProtocolError
from lakeon_compute_agent.neon import NeonLaunch
from lakeon_compute_agent.supervisor import execution_digest
from lakeon_compute_agent.tls_server import AgentHTTPServer,PeerPolicy,server_context

root=Path(sys.argv[1]);pins=generate_pki(root)
host,unit,allocation=process_fixtures()
host=replace(host,max_slots=2)
# Optional test-only RDS allocation identity; no production enrollment or listener.
if (root/'allocation.json').exists():
    identity=ComputeIdentity(**json.loads((root/'allocation.json').read_text()))
    unit=replace(unit,identity=identity)
    allocation=replace(allocation,identity=identity)
launch=NeonLaunch(unit.identity,65534,65534,'/opt/neon','/var/lib/native','/var/lib/native/config.json',
                  56500,36500,36501,36502,unit.limits,listen_address='192.168.3.122')
unit=launch.unit_spec()
allocation=replace(allocation,spec_digest=execution_digest(unit))
def query(sql,timeout):
    if (root/'allocation.json').exists():
        with (root/'actions').open('a') as log:log.write('SQL\n')
    return dict(tenant_id=allocation.neon_tenant_id,timeline_id=allocation.neon_timeline_id,
                port=str(launch.pg_port),unix_socket_directories=launch.socket_directory,
                listen_addresses=launch.listen_address,default_transaction_read_only='off')
(root/'state').mkdir(mode=0o700);(root/'locks').mkdir(mode=0o700)
AgentJournal.initialize(root/'state'/'journal.sqlite',host)
journal=AgentJournal(root/'state'/'journal.sqlite',host)
driver=RecordingDriver(journal);driver.inspect=lambda spec:'process-receipt'
protocol=AgentProtocol(journal,driver,root/'locks',lambda ref,allocation:unit,
                       CommandGate(host,lambda:int(time.time()*1000),lambda:True,lambda:True),
                       readiness_resolver=lambda allocation:(launch,query),pressure_safe=lambda:True)
fault=sys.argv[2] if len(sys.argv)>2 else ''
original=protocol.execute
def execute(*args,**kwargs):
    if (root/'allocation.json').exists():
        with (root/'actions').open('a') as log:log.write(args[0]+' '+args[1]+'\n')
    if args[0]=='READY' and fault in ('reconcile-not-ready','unsafe-rejection'):
        raise ProtocolError('HOST_NOT_RECONCILED_OR_CLOCK_UNHEALTHY' if fault=='reconcile-not-ready' else 'PRIVATE-FIXTURE-VALUE')
    try:
        value=original(*args,**kwargs)
    except ProtocolError as error:
        if fault in ('gate-recovers','gate-then-stall') and args[0]=='READY' and error.code=='HOST_NOT_RECONCILED_OR_CLOCK_UNHEALTHY':
            protocol.gate.reconciled=lambda:True
        raise
    if args[0]=='START' and fault in ('gate-recovers','gate-remains','gate-then-stall'):
        protocol.gate.reconciled=lambda:False
    if fault=='gate-then-stall' and args[0]=='READY':time.sleep(4)  # Delay the valid second READY response.
    if fault=='wrong-ready-port' and args[0]=='READY':value['pg']['pg_port']=80
    if fault=='wrong-ready-storage' and args[0]=='READY':value['pg']['tenant_id']='3'*32
    if fault=='wrong-identity':value['identity']['boot_id']='unexpected-boot'
    if fault=='invalid-proof' and value['state']=='STOPPED':value['evidence_digest']='invalid'
    if fault=='invalid-evidence-type':value['evidence_digest']=False
    if fault=='oversized':value['padding']='x'*(1024*1024+1)
    if fault=='delayed':time.sleep(0.8)
    return value
protocol.execute=execute
original_host=protocol.host
def host_observation():
    value=original_host()
    if fault=='invalid-host-health':value['health']['pressure_safe']='safe'
    if fault=='oversized-epoch':value['host']['agent_epoch']=18446744073709551617
    return value
protocol.host=host_observation
original_health=protocol.health
def host_health():
    value=original_health()
    if fault=='invalid-host-health':value['health']['pressure_safe']='safe'
    return value
protocol.health=host_health

server=AgentHTTPServer(('127.0.0.1',0),server_context(root/'server.crt',root/'server.key',root/'ca.crt'),protocol,
                       PeerPolicy(lambda:frozenset([pins['client']])))
(root/'ready.json').write_text(json.dumps(dict(url='https://127.0.0.1:'+str(server.server_address[1]),session_id=protocol.session_id,allocation=asdict(allocation))))
server.serve_forever()
