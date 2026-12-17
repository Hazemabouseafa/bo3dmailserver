import os, secrets, socket, json, time, hashlib, threading
from flask import Flask, request, jsonify, send_from_directory, abort
app=Flask(__name__,static_folder=None)
app.config['MAX_CONTENT_LENGTH']=10000
origin=os.environ.get('PANEL_ORIGIN','').rstrip('/')
if not origin.startswith('https://') or len(origin)<=8:
    raise RuntimeError('Set PANEL_ORIGIN to the dashboard HTTPS URL in Coolify runtime variables')
password=os.environ.pop('ADMIN_PASSWORD','')
if len(password)<24:raise RuntimeError('Set a random ADMIN_PASSWORD with 24 or more characters')
digest=hashlib.sha256(password.encode()).hexdigest()
del password
sessions={}
attempts=[]
guard=threading.Lock()
cookie='__Host-coolmail'
@app.after_request
def headers(res):
    res.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"})
    return res
@app.get('/')
@app.get('/<name>')
def files(name='index.html'):
    if name=='health':return 'ok'
    if name not in ('index.html','ui.js','ui.css'):abort(404)
    return send_from_directory(app.root_path,name)
def rpc(data):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect('/bridge/control.sock')
        s.sendall(json.dumps(data,ensure_ascii=False).encode()+b'\n')
        return json.load(s.makefile('rb'))
@app.post('/api')
def action():
    if request.headers.get('Origin')!=origin or not request.is_json:abort(403)
    x=request.get_json()
    if not isinstance(x,dict) or not all(isinstance(v,str) for v in x.values()):abort(400)
    a=x.get('action')
    now=time.monotonic()
    sid=request.cookies.get(cookie)
    with guard:
        if a=='login':
            attempts[:]=[t for t in attempts if t>now-120]
            if len(attempts)>=8:return jsonify(error='انتظر دقيقتين قبل المحاولة التالية'),429
            if not secrets.compare_digest(hashlib.sha256(x.get('password','').encode()).hexdigest(),digest):
                attempts.append(now)
                return jsonify(error='كلمة المرور غير صحيحة'),403
            sessions.clear()
            sid=secrets.token_urlsafe(32)
            sessions[sid]=now+3600
            res=jsonify(ok=True)
            res.set_cookie(cookie,sid,secure=True,httponly=True,samesite='Strict',max_age=3600)
            return res
        if a=='logout':
            sessions.pop(sid,None)
            res=jsonify(ok=True)
            res.delete_cookie(cookie,secure=True,httponly=True,samesite='Strict')
            return res
        if sessions.get(sid,0)<=now:return jsonify(error='سجل الدخول'),401
    try:return jsonify(rpc(x))
    except (OSError,ValueError):return jsonify(error='تعذر الاتصال بخدمة mailserver. راجع سجلاتها في Coolify'),503
