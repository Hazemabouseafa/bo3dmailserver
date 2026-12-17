from mail import STATE,TLS
import socket,subprocess,os
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(4)
    s.connect('/bridge/control.sock')
    s.sendall(b'{"action":"ping"}\n')
    if not s.recv(100):raise SystemExit(1)
if STATE.exists() and TLS.exists() and TLS.read_text()==os.environ['MAIL_HOST']:
    raise SystemExit(subprocess.call(['dms-healthcheck']))
