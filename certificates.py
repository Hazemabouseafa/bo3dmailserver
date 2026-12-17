"""One-way TLS export. No web API and no Hostinger credentials."""
import base64,json,os,subprocess,time
from pathlib import Path

def openssl(args,data):
    return subprocess.run(['openssl']+args,input=data,check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL).stdout

def export(src,out,host):
    if not host.startswith('mail.') or '*' in host:raise ValueError('invalid MAIL_HOST')
    stores=json.loads(src.read_bytes())
    for store in stores.values():
        for e in store.get('Certificates') or []:
            names=e.get('domain',{})
            if names.get('main')!=host or any(s!=host for s in names.get('sans') or []):continue
            crt=base64.b64decode(e['certificate'],validate=True)
            key=base64.b64decode(e['key'],validate=True)
            openssl(['x509','-checkend','1800','-noout'],crt)
            if b'does match' not in openssl(['x509','-checkhost',host,'-noout'],crt):continue
            if openssl(['x509','-pubkey','-noout'],crt)!=openssl(['pkey','-pubout'],key):continue
            for name,b in [('key.pem',key),('fullchain.pem',crt),('ready',host.encode())]:
                f=out/name
                if not f.exists() or f.read_bytes()!=b:
                    tmp=out/(name+'.tmp')
                    tmp.write_bytes(b)
                    tmp.replace(f)
            return True
    return False
if __name__=='__main__':
    os.umask(0o077)
    last=None
    while True:
        try:
            state='ready' if export(Path('/input/acme.json'),Path('/out'),os.environ['MAIL_HOST']) else 'waiting for dedicated MAIL_HOST certificate'
        except Exception as e:state='check acme.json: '+type(e).__name__
        if state!=last:print(state,flush=True)
        last=state
        time.sleep(60 if state=='ready' else 10)
