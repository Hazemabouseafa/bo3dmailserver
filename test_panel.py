"""Offline tests. Run python3 -B -m unittest -v test_panel.py."""
import unittest,os,hashlib,sys
from unittest.mock import patch
import agent,mail
os.environ['PANEL_ORIGIN']='https://panel.example.com'
os.environ.update(ADMIN_PASSWORD='unit-test'*4,MAIL_HOST='mail.example.com',PUBLIC_IPV4='8.8.8.8')
import app

class PanelTests(unittest.TestCase):
    def setUp(self):
        app.attempts.clear()
        app.sessions.clear()
        self.client=app.app.test_client()
    def post(self,a,origin=app.origin,**data):
        return self.client.post('/api',base_url=app.origin,headers={'Origin':origin},json=dict(action=a,**data))
    def test_login_logout(self):
        self.assertEqual(self.post('status').status_code,401)
        self.assertEqual(self.post('login',origin='https://elsewhere.example',password='unit-test'*4).status_code,403)
        r=self.post('login',password='unit-test'*4)
        self.assertIn('HttpOnly',r.headers['Set-Cookie'])
        self.assertIn('Secure',r.headers['Set-Cookie'])
        with patch.object(app,'rpc',return_value={'free':42}):
            self.assertEqual(self.post('status').json['free'],42)
        self.post('logout')
        self.assertEqual(self.post('status').status_code,401)
    def test_limit(self):
        for _ in range(8):self.post('login',password='invalid')
        self.assertEqual(self.post('login',password='invalid').status_code,429)
    def test_dns(self):
        mail.domain='example.com'
        mx=('MX','@','10 mail.example.com')
        zone=[dict(type='MX',name='@',records=[dict(content='10 old.example.com')])]
        self.assertRaises(ValueError,mail.plan,zone,[mx])
        self.assertEqual(mail.plan([], [mx]),[mx])
        zone[0]['records'][0]['content']=mx[2]+'.'
        self.assertEqual(mail.plan(zone,[mx]),[])
        zone=[dict(type='TXT',name='@',records=[dict(content='v=spf1 -all')])]
        self.assertRaises(ValueError,mail.plan,zone,[('TXT','@','v=spf1 mx ~all')])
    def test_inputs(self):
        for u in ['../bad','--help','aa@evil.test','a|b']:
            self.assertRaises(ValueError,mail.settings,'example.com','8.8.8.8',u)
        self.assertRaises(ValueError,agent.validate_pw,'a'*15+'\na')
    def test_password_not_in_docker_args(self):
        with patch.object(agent.sp,'run') as r:
            agent.setup('email','add','info@example.com',pw='secret-value',initial=True)
            self.assertNotIn('secret-value',str(r.call_args.args))
            self.assertEqual(r.call_args.kwargs['input'],'secret-value\nsecret-value\n')
    def test_match_vps(self):
        mail.ip='8.8.8.8'
        vm=dict(id=1,ipv4=[dict(id=2,address=mail.ip)])
        self.assertEqual(mail.match_vps([vm]),(1,2,''))
        self.assertRaises(ValueError,mail.match_vps,[vm,vm])
    def test_simulated_install_and_domain(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from contextlib import ExitStack
        with TemporaryDirectory() as tmp, ExitStack() as ctx:
            r=Path(tmp)/'coolmail'
            for obj in (mail,agent):
                ctx.enter_context(patch.multiple(obj,ROOT=r,STATE=r/'settings.json'))
            ctx.enter_context(patch.object(agent,'CONFIG',r/'config'))
            r.mkdir()
            ctx.enter_context(patch.object(mail,'dkim',return_value='valid'))
            ctx.enter_context(patch.object(agent.sp,'run'))
            ctx.enter_context(patch.object(agent,'dns_get',return_value=['8.8.8.8']))
            setup=ctx.enter_context(patch.object(agent,'setup'))
            agent.perform(dict(action='install',domain='example.com',user='info',ip='8.8.8.8',password='test-long-password'))
            self.assertEqual(setup.call_args_list[0].args,('email','add','info@example.com'))
            self.assertEqual(agent.conf()['domain'],'example.com')
            self.assertTrue((r/'settings.json').exists())
            agent.perform(dict(action='domain',domain='another.test',user='new',password='test-long-password'))
            self.assertEqual(setup.call_args.args[-1],'another.test,example.com')
    def test_tls_export(self):
        import certificates, subprocess, tempfile, json, base64
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            host='mail.example.com'
            subprocess.run(['openssl','req','-x509','-nodes','-newkey','rsa:2048','-days','1',
                '-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,
                '-keyout','key','-out','cert'],cwd=tmp,check=True,stderr=subprocess.DEVNULL)
            enc=lambda n:base64.b64encode((folder/n).read_bytes()).decode()
            src=folder/'acme.json'
            record={'domain':{'main':host},'certificate':enc('cert'),'key':enc('key')}
            src.write_text(json.dumps({'letsencrypt':{'Certificates':[record]}}))
            self.assertFalse(certificates.export(src,folder,'mail.other.test'))
            self.assertTrue(certificates.export(src,folder,host))
            self.assertEqual((folder/'key.pem').read_bytes(),(folder/'key').read_bytes())
            self.assertEqual((folder/'ready').read_text(),host)
            record['domain']['sans']=['panel.example.com']
            src.write_text(json.dumps({'letsencrypt':{'Certificates':[record]}}))
            self.assertFalse(certificates.export(src,folder,host))
    def test_observe_only(self):
        self.assertEqual(self.client.get('/agent.py').status_code,404)
        self.assertEqual(self.client.get('/health').status_code,200)
if __name__=='__main__':unittest.main()
