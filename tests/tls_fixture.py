"""Ephemeral test PKI, no deployment credentials."""
import hashlib
from pathlib import Path
import ssl
import subprocess


def generate_pki(root):
    root=Path(root)
    def run(*args):
        subprocess.run(['openssl',*args],cwd=root,capture_output=True,check=True,timeout=15)
    run('req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=Test Agent CA',
        '-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign',
        '-addext','subjectKeyIdentifier=hash',
        '-keyout','ca.key','-out','ca.crt')
    ski_aki='subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
    for name,extension in [
            ('server',ski_aki+'subjectAltName=IP:127.0.0.1,URI:spiffe://lakeon/compute-agent/host-a\nextendedKeyUsage=serverAuth\n'),
            ('client',ski_aki+'subjectAltName=URI:spiffe://lakeon/control-plane\nextendedKeyUsage=clientAuth\n'),
            ('other',ski_aki+'subjectAltName=URI:spiffe://lakeon/control-plane\nextendedKeyUsage=clientAuth\n'),
            ('wrong-role',ski_aki+'subjectAltName=URI:spiffe://lakeon/compute-agent/host-b\nextendedKeyUsage=clientAuth\n')]:
        run('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+name,'-keyout',name+'.key','-out',name+'.csr')
        (root/(name+'.ext')).write_text(extension)
        run('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial',
            '-days','2','-extfile',name+'.ext','-out',name+'.crt')
    return {name:hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/(name+'.crt')).read_text())).hexdigest()
            for name in ('server','client','other','wrong-role')}
