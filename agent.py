"""Private Linux broker. No TCP listener, no arbitrary command endpoint."""
import os,sys,json,subprocess as sp, socket, socketserver, shutil, re, time, threading, urllib.error
from pathlib import Path
import mail as m
from mail import ROOT,STATE,CONFIG,TLS,require,write
SOCK=Path('/bridge/control.sock')
lock=threading.Lock()
job={'busy':False,'msg':'','error':False}
def read(p):
    return p.read_text() if p.exists() else ''
def reachable(target,port):
    try:
        with socket.create_connection((target,port),timeout=1):return True
    except OSError:return False
def accounts():
    q=dict(x.split(':',1) for x in read(CONFIG/'dovecot-quotas.cf').splitlines() if ':' in x)
    return {a:q.get(a,'') for x in read(CONFIG/'postfix-accounts.cf').splitlines()
            if '|' in x and '@' in (a:=x.split('|')[0]) and not a.startswith('#')}
def key(d): return CONFIG/'opendkim/keys'/d/'mail.txt'
def conf():return m.deployment()
def snapshot():
    cfg=conf()
    boxes=accounts()
    ds=sorted({a.split('@')[-1] for a in boxes})
    if cfg and cfg['domain'] not in ds: ds.insert(0,cfg['domain'])
    ip=cfg['ip']
    info=dict(job=job,first=cfg.get("user",""),ip=ip,primary=cfg.get('domain',''),domains=ds,boxes=boxes,
              free=round(shutil.disk_usage('/var/mail').free/2**30,1),
              ram=round(int(re.search(r'MemAvailable:\s+(\d+)',Path('/proc/meminfo').read_text())[1])/1048576,1))
    if cfg:
        info['configured']=STATE.exists()
        info['tls']=read(TLS)=='mail.'+cfg['domain']
        info['services']=[]
        if reachable('127.0.0.1',993) and reachable('127.0.0.1',587):info['services'].append('mail')
        if reachable('webmail',80):info['services'].append('web')
        info['tests']=json.loads(read(ROOT/'tests.json') or '{}')
        info['records']={}
        for d in ds:
            if key(d).exists():
                value=''.join(re.findall(r'"([^"]+)"',read(key(d))))
                info['records'][d]=[['TXT','mail._domainkey',value],['TXT','@','v=spf1 ip4:'+ip+' ~all'],['TXT','_dmarc','v=DMARC1; p=none;'],['MX','@','10 mail.'+cfg['domain']]]
    return info

def setup(*args,pw=None,initial=False):
    sp.run(['setup',*args],input=(pw+'\n')*2 if pw else '',text=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL,check=True,timeout=480)

def validate_pw(p):
    require(isinstance(p,str) and 14<=len(p)<=100 and p.isprintable() and p==p.strip(),'استخدم كلمة مرور من 14 إلى 100 حرف بدون مسافات في الأطراف')
    return p
def dns_get(t,n):
    out=sp.run(['dig','@1.1.1.1','+short','+time=3','+tries=1',t,n],text=True,capture_output=True,timeout=6)
    return [re.sub(r'"\s*"','',x.strip('"')).rstrip('.') if t!='TXT' else re.sub(r'"\s*"','',x.strip('"')) for x in out.stdout.splitlines() if not x.startswith(';')]
def ptr_ok():
    try:return socket.gethostbyaddr(m.ip)[0].lower().rstrip('.')==m.host
    except OSError:return False
def test(d):
    tests=json.loads(read(ROOT/'tests.json') or '{}')
    t={'PTR':ptr_ok(),'A':dns_get('A',m.host)==[m.ip]}
    for typ,n,c in m.records():
        v=dns_get(typ,d if n=='@' else n+'.'+d)
        k='MX' if typ=='MX' else {'@':'SPF','_dmarc':'DMARC','mail._domainkey':'DKIM'}[n]
        if k=='DMARC': t[k]=len(v)==1 and v[0].lower().startswith('v=dmarc1')
        else:t[k]=c in v
    try:m.verify(); t['TLS']=True
    except Exception:t['TLS']=False
    try:
        with socket.create_connection(('gmail-smtp-in.l.google.com',25),8):t['SMTP']=True
    except OSError:t['SMTP']=False
    tests[d]=dict(checks=t,at=int(time.time()))
    write(ROOT/'tests.json',json.dumps(tests))
    return 'اكتمل الفحص. راجع النتائج في صفحة النطاقات.'
def perform(x):
    a=x['action']
    cfg=conf()
    m.token=x.get('token','').strip()
    if not STATE.exists():cfg=m.settings(cfg['domain'],cfg['ip'],x.get('user','admin'))
    m.ip=cfg['ip']; primary=cfg['domain']; m.first=cfg['user']; m.host='mail.'+primary
    d=m.settings(x.get('domain',primary),m.ip,x.get('user','admin'))['domain']
    m.domain=d; m.dkfile=key(d)
    require(a=='install' or STATE.exists(),'ثبّت الخادم أولًا')
    boxes=accounts()
    ds={b.split('@')[-1] for b in boxes}|{primary}
    require(d in ds or a=='domain','أضف النطاق أولًا')
    addr=x.get('user','admin')+'@'+d
    if a=='install':
        require(d==primary and addr==m.first+'@'+primary,'استخدم بيانات التثبيت الأول')
        pw=validate_pw(x['password'])
        require(not STATE.exists(),'تم إعداد الخادم من قبل')
        require(x.get('ip')==m.ip,'راجع PUBLIC_IPV4')
        if m.token:
            m.dns([('A','mail',m.ip)])
        require(dns_get('A',m.host)==[m.ip],'انتظر انتشار سجل A ثم أعد التثبيت بنفس البيانات')
        job['msg']='تجهيز الحساب ومفتاح توقيع البريد'
        if boxes:require(addr in boxes,'أعد المحاولة باسم الحساب الأول نفسه')
        if addr not in boxes:setup('email','add',addr,pw=pw,initial=True)
        if not m.dkfile.exists():setup('config','dkim','keysize','2048','domain',d,initial=True)
        m.dkim()
        write(STATE,json.dumps(cfg))
        return 'بدأ تشغيل البريد. جرّب تسجيل الدخول قبل تفعيل الاستقبال.'
    require(STATE.exists(),'ثبّت الخادم أولًا')
    if a=='test':return test(d)
    if a=='ptr':
        require(m.token and x.get('confirm')==m.host,'اكتب اسم الخادم وأدخل مفتاح Hostinger')
        require(dns_get('A',m.host)==[m.ip],'تحقق من سجل A للخادم الأساسي')
        m.ptr()
        return 'راجع PTR في hPanel وانتظر انتشار التغيير.'
    if a=='publish':
        require(x.get('confirm')==d and m.token,'راجع اسم النطاق ومفتاح Hostinger')
        require(ptr_ok() and dns_get('A',m.host)==[m.ip],'راجع A و PTR أولًا')
        m.verify()
        with socket.create_connection(('gmail-smtp-in.l.google.com',25),8):pass
        m.dns(m.records())
        return 'تمت مراجعة السجلات وإضافة الناقص. افحصها بعد الانتشار.'
    if a in ('domain','add','password'):
        pw=validate_pw(x['password'])
        if a=='password':
            require(addr in boxes,'الحساب غير موجود')
            setup('email','update',addr,pw=pw)
        else:
            if addr not in boxes:setup('email','add',addr,pw=pw)
            elif a!='domain' or m.dkfile.exists():raise ValueError('الحساب موجود بالفعل')
            if not m.dkfile.exists():
                setup('config','dkim','keysize','2048','domain',','.join(sorted(ds|{d})))
                sp.run(['supervisorctl','restart','opendkim'],check=True,timeout=45)
        return 'تم حفظ الحساب. قد يستغرق تطبيق التغييرات دقيقة.'
    if a=='quota':
        require(addr in boxes and re.fullmatch(r'[1-9][0-9]{0,5}',x['quota']),'راجع الحساب والمساحة بالميجابايت')
        setup('quota','set',addr,x['quota']+'M')
        return 'تم تحديث حد التخزين.'
    raise ValueError('عملية غير معروفة')
def worker(x):
    import fcntl
    try:
        with open('/run/coolmail.lock','w') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            job['msg']=perform(x)
    except Exception as e:
        job['error']=True
        if isinstance(e,urllib.error.HTTPError):job['msg']='Hostinger HTTP '+str(e.code)+' — راجع الصلاحيات والسجلات في hPanel'
        elif type(e)==ValueError:job['msg']=str(e)[:240]
        elif isinstance(e,sp.CalledProcessError):job['msg']='فشلت عملية البريد. راجع سجل mailserver وحالة الشهادة ثم أعد المحاولة.'
        else:job['msg']=type(e).__name__+' — راجع الاتصال وحالة الخدمات'
        print('Operation failed:',x.get('action'),type(e).__name__,flush=True)
    finally:
        m.token=''
        job['busy']=False
        lock.release()
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            x=json.loads(self.rfile.readline(12000))
            if x['action']=='ping':result={'ok':True}
            elif x['action']=='status':result=snapshot()
            else:
                require(x['action'] in ('install','domain','add','password','quota','test','publish','ptr'),'Invalid action')
                require(lock.acquire(False),'انتظر انتهاء العملية الحالية')
                job.update(busy=True,error=False,msg='جارٍ تنفيذ الطلب')
                threading.Thread(target=worker,args=(x,),daemon=True).start()
                result={'ok':True}
        except Exception as e:result={'error':str(e)[:180] if type(e)==ValueError else type(e).__name__}
        self.wfile.write(json.dumps(result).encode())
if __name__=='__main__':
    os.umask(0o022)
    ROOT.chmod(0o700)
    SOCK.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(SOCK),Handler) as server:
        os.chown(SOCK,0,19438);os.chmod(SOCK,0o660)
        server.serve_forever()
