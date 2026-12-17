import os, json, socket, ssl, smtplib, imaplib, re, ipaddress, time
import urllib.request, urllib.error
from pathlib import Path
ROOT=Path('/var/lib/coolmail')
STATE=ROOT/'settings.json'
CONFIG=Path('/tmp/docker-mailserver')
TLS=Path('/srv/tls/ready')
token=''
def require(ok,msg):
    if not ok: raise ValueError(msg)

def write(path,data):
    tmp = path.with_suffix(path.suffix+'.new')
    tmp.write_bytes(data if isinstance(data,bytes) else data.encode())
    tmp.replace(path)

def settings(domain,ip,user):
    domain=domain.lower().strip().rstrip('.')
    require(isinstance(user,str) and len(domain)<249 and '.' in domain and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in domain.split('.')) and domain.split('.')[-1].isalpha(),'Invalid domain')
    addr=ipaddress.IPv4Address(ip)
    require(addr.is_global and not addr.is_multicast,'Public IPv4 required')
    require(re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}',user),'Invalid mailbox name')
    return dict(domain=domain,ip=str(addr),user=user)


def deployment():
    name=os.environ.get('MAIL_HOST','')
    require(name and name!='mail.invalid','Set MAIL_HOST in Coolify runtime variables')
    require(os.environ.get('PUBLIC_IPV4'),'Set PUBLIC_IPV4 in Coolify runtime variables')
    cfg=settings(name.removeprefix('mail.'),os.environ['PUBLIC_IPV4'],'admin')
    require(name=='mail.'+cfg['domain'],'Use a lowercase MAIL_HOST like mail.example.com')
    if STATE.exists():
        saved=json.loads(STATE.read_text())
        require(saved['domain']==cfg['domain'],'Restore original MAIL_HOST for existing mail data')
        cfg['user']=saved['user']
    return cfg

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args): return None

def api(record=None):
    url='https://developers.hostinger.com/api/dns/v1/zones/'+domain
    data=None
    if record:
        url+='/records'
        data=json.dumps(dict(zip(('type','name','content'),record))).encode()
    req=urllib.request.Request(url,data,{'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json'})
    with urllib.request.build_opener(NoRedirect).open(req,timeout=25) as res:
        if not record: return json.load(res)

def match_vps(machines):
    matches=[(vm['id'],a['id'],a.get('ptr') or '') for vm in machines
             for a in vm.get('ipv4') or [] if a['address']==ip]
    require(len(matches)==1,'Expected exactly one Hostinger VPS matching '+ip)
    vm,addr,old=matches[0]
    require(all(type(x) is int and x>0 for x in (vm,addr)),'Unexpected Hostinger IDs')
    return vm,addr,old

def ptr():
    def request(path='',body=None):
        r=urllib.request.Request('https://developers.hostinger.com/api/vps/v1/virtual-machines'+path,
            body,{'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json'})
        with urllib.request.build_opener(NoRedirect).open(r,timeout=25) as response:
            return json.load(response)
    vm,addr,old=match_vps(request())
    if old.lower().rstrip('.')==host:
        print('Hostinger already has this PTR. Allow time for public DNS.')
        return
    print('VPS',vm,'IPv4',ip,'PTR:',old or '(none)','->',host)
    print('This affects every service using this IPv4.')
    require(match_vps(request())==(vm,addr,old),'VPS details changed, retry')
    write(ROOT/('ptr-%d.json'%time.time_ns()),json.dumps(dict(vm=vm,ip=ip,old=old,new=host)))
    action=request('/%d/ptr/%d'%(vm,addr),json.dumps({'domain':host}).encode())
    print('PTR request submitted. Check hPanel and wait for DNS before activate.',action.get('id',''))

def values(zone,t,n):
    result=[]
    for group in zone:
        name=group['name'].lower().rstrip('.')
        if name in ('',domain): name='@'
        elif name.endswith('.'+domain): name=name[:-len(domain)-1]
        if group['type'].upper()==t and name==n:
            for r in group['records']:
                require(not r.get('is_disabled'),'Disabled DNS entry: '+n)
                result.append(re.sub(r'"\s*"','',r['content'].strip().strip('"')).rstrip('.') if t!='TXT' else re.sub(r'"\s*"','',r['content'].strip().strip('"')))
    return result

def plan(zone,records):
    missing=[]
    for t,n,c in records:
        v=values(zone,t,n)
        if n!='@': require(not values(zone,'CNAME',n),'CNAME conflict: '+n)
        if t=='A': require(not values(zone,'AAAA',n),'Check existing IPv6 on mail first')
        if t=='TXT' and n=='@': v=[x for x in v if x.lower().startswith('v=spf1')]
        if v==[c]: continue
        if n=='_dmarc' and len(v)==1 and v[0].lower().startswith('v=dmarc1'): continue
        require(not v,'Existing '+t+' '+n+' conflicts. Review manually, no automatic replacement.')
        missing.append((t,n,c))
    return missing

def dns(records):
    require(token,"Missing API token")
    zone=api()
    require(isinstance(zone,list),'Unexpected DNS response')
    todo=plan(zone,records)
    if todo:
        write(ROOT/('zone-%d.json'%time.time_ns()),json.dumps(zone))
        print('Adding:',[(t,n) for t,n,c in todo])
        for row in todo:
            if plan(api(),[row]): api(row)

def verify():
    ctx=ssl.create_default_context()
    # Use the internal mail listener and verify the public mail hostname.
    with imaplib.IMAP4_SSL(host,993,ssl_context=ctx,timeout=10): pass
    for port in (25,587):
        with smtplib.SMTP(host,port,timeout=12) as smtp:
            smtp.starttls(context=ctx)
    return True

def dkim():
    value=''.join(re.findall(r'"([^"]+)"',dkfile.read_text()))
    require('p=' in value and len(value)>300,'Unexpected DKIM file')
    return value

def records():
    return [('TXT','mail._domainkey',dkim()),('TXT','@','v=spf1 ip4:'+ip+' ~all'),
            ('TXT','_dmarc','v=DMARC1; p=none;'),('MX','@','10 '+host)]

