"""Only run on disposable hosted CI. No incoming ports, DNS changes or external mail."""
import os,json,base64,tempfile,subprocess as sp,time
from pathlib import Path
import yaml

def smoke():
    assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
    config=yaml.safe_load(Path('docker-compose.yaml').read_text())
    with tempfile.TemporaryDirectory() as temp:
        t=Path(temp)
        host='mail.example.com'
        sp.run(['openssl','req','-x509','-nodes','-newkey','rsa:2048','-days','1',
                '-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,
                '-keyout',str(t/'key'),'-out',str(t/'cert')],check=True,stderr=sp.DEVNULL)
        enc=lambda f:base64.b64encode((t/f).read_bytes()).decode()
        (t/'acme.json').write_text(json.dumps({'letsencrypt':{'Certificates':[dict(domain=dict(main=host),certificate=enc('cert'),key=enc('key'))]}}))
        services=config['services']
        services['mailserver'].pop('ports')
        services['certificates']['volumes'][0]=str(t/'acme.json')+':/input/acme.json:ro'
        f=t/'test.yaml'
        f.write_text(yaml.safe_dump(config))
        def dc(*args,script=None,check=True):
            return sp.run(['docker','compose','--project-directory',str(Path.cwd()),'-p','cmci','-f',str(f),*args],text=True,input=script,check=check)
        def inside(service,script):
            dc('exec','-T',service,'python3','-',script=script)
        try:
            dc('up','-d','--build','--wait','--wait-timeout','180')
            inside('panel',"""import app
s=app.rpc({'action':'status'})
assert not s['configured'] and s['tls'], s
""")
            inside('mailserver',"""import sys,secrets
sys.path.insert(0,'/opt/cm')
import agent
agent.dns_get=lambda t,n:['8.8.8.8']
agent.perform(dict(action='install',domain='example.com',ip='8.8.8.8',user='admin',password=secrets.token_urlsafe(24)))
""")
            inside('panel',"""import app,time
for _ in range(90):
    s=app.rpc({'action':'status'})
    if 'mail' in s['services'] and 'web' in s['services']:break
    time.sleep(2)
else:raise RuntimeError('mail or web failed to start')
assert 'admin@example.com' in s['boxes']
assert 'example.com' in s['records']
assert app.rpc(dict(action='quota',domain='example.com',user='admin',quota='250'))['ok']
for _ in range(30):
    time.sleep(1)
    s=app.rpc({'action':'status'})
    if not s['job']['busy']:break
assert not s['job']['error'] and s['boxes']['admin@example.com'], s['job']
""")
            dc('exec','-T','webmail','php','-r',"""$h='mail.example.com'; if(!@fsockopen($h,993,$e,$s,5)) exit(1);""")
            dc('restart','mailserver')
            time.sleep(12)
            inside('panel',"""import app
assert 'admin@example.com' in app.rpc({'action':'status'})['boxes']
""")
        except Exception:
            dc('logs','--tail','60',check=False)
            raise
        finally:
            dc('down','--volumes',check=False)
if __name__=='__main__':smoke()
