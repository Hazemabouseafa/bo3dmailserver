"""Preserve the DMS dumb-init entrypoint and defer startup until provisioned."""
import subprocess, time, os
from pathlib import Path
from mail import deployment, STATE, TLS
cfg=deployment()
bridge=Path('/bridge')
os.chown(bridge,0,19438)
bridge.chmod(0o750)
agent=subprocess.Popen(['python3','-Bu','/opt/cm/agent.py'])
print('Waiting for first account and dedicated TLS certificate')
while not STATE.exists() or not TLS.exists() or TLS.read_text()!=os.environ['MAIL_HOST']:
    if agent.poll() is not None:raise SystemExit(1)
    time.sleep(2)
print('Starting Docker Mailserver')
dms=subprocess.Popen(['supervisord','-c','/etc/supervisor/supervisord.conf'])
while agent.poll() is None and dms.poll() is None:time.sleep(2)
raise SystemExit(1)
