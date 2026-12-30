import unittest
from unittest.mock import patch
from sensor.edge import Sensor
from sensor.forward import Forward,frame
import os, tempfile


class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.events=[]
        self.host="portal.example.test"
        self.ip="2001:4860::1234"  # in-memory fixture, never contacted
        self.s=Sensor(b'x'*32,self.host,'enforce',[self.ip],[],self.events.append)

    def get(self,path,t=1,peer=None):
        return self.s.request(peer or self.ip,self.host,'GET',path,t)[1]

    def chain(self):
        first=self.get('/api/session')['access_url']
        second=self.get(first)['next']
        self.get(second)
        self.s.request(self.ip,self.host,'POST','/signin',2)

    def test_gate(self):
        self.chain()
        self.assertEqual(self.events[-1]['decision'],'start_deny')
        for ip,t,want in [(self.ip,3,403),('192.0.2.1',4,204),(self.ip,602,204)]:
            self.assertEqual(self.s.request(ip,'@check','GET','/',t)[0],want)

    def test_observe(self):
        self.s.mode='observe'
        self.chain()
        self.assertEqual(self.events[-1]['decision'],'would_deny')
        self.assertFalse(self.s.denies)

    def test_shared(self):
        import ipaddress
        self.s.exempt=[ipaddress.ip_network('::/0')]
        self.chain()
        self.assertFalse(self.s.denies)

    def test_bounded(self):
        row={'next':self.get('/api/session')['access_url']}
        for _ in range(24):
            row=self.get(row['next'])
        self.assertNotIn('next',row)

    def test_transfer(self):
        path=self.get('/api/session')['access_url']
        self.get(path,peer='192.0.2.1')
        self.assertEqual(self.events[-1]['decision'],'review_reuse')
        self.assertFalse(self.s.state)
        self.assertEqual(self.get(path,901),{})

    def test_syslog(self):
        msg=frame({'epoch':1},b'{}')
        n,body=msg.split(b' ',1)
        self.assertEqual(len(body),int(n))
        self.assertTrue(body.startswith(b'<134>1 '))

    def test_api(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(b'test');f.flush()
            with patch.dict(os.environ,{'AIIR_API':'https://sink.test/events','AIIR_TOKEN_FILE':f.name},clear=True),patch('sensor.forward.http.client.HTTPSConnection') as conn:
                conn.return_value.getresponse.return_value.status=204
                Forward().api({'id':'1'},b'{}')
                self.assertEqual(conn.return_value.request.call_args.args[:2],('POST','/events'))

    def test_wsgi(self):
        env=dict(HTTP_X_AIIR_IP=self.ip,HTTP_X_AIIR_HOST=self.host,REQUEST_METHOD='GET',PATH_INFO='/login')
        self.assertIn(b'Continue',self.s(env,lambda *a:None)[0])

class DashboardTests(unittest.TestCase):
    def test_private_panel(self):
        import base64,time
        from pathlib import Path
        from sensor.edge import create
        from sensor.monitor import panel
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,dict(
            AIIR_HOST='portal.example.test',AIIR_KEY_FILE=d+'/key',AIIR_DB=d+'/db',
            AIIR_PANEL_FILE=d+'/password'),clear=True),patch('sensor.monitor.threading.Thread.start'):
            Path(d+'/key').write_bytes(b'x'*32)
            Path(d+'/password').write_bytes(b'p'*40)
            edge=create()
            edge.emit.forward=lambda e:None
            admin=panel()
            status=[]
            def start(code,headers):status.append(code)
            admin({},start)
            self.assertEqual(status[-1],'401 Unauthorized')
            now=int(time.time())
            def visit(path,method='GET',ip='192.0.2.1'):
                return edge.request(ip,edge.host,method,path,now)
            self.assertEqual(visit('/')[1],{'access':'/login','api':'/api/session'})
            for route in ['/dashboard','/payments','/cloud','/delivery','/admin']:
                self.assertEqual(visit(route)[0],404)
            visit('/login')
            visit('/signin','POST')
            token=visit('/api/session')[1]['access_url']
            auth={'HTTP_AUTHORIZATION':'Basic '+base64.b64encode(b'analyst:'+b'p'*40).decode()}
            self.assertIn('unique cases<b>0',admin(auth,start)[0].decode())
            visit(token)
            visit(token,ip='192.0.2.2')
            page=admin(auth,start)[0].decode()
            for name in ['Login views','Sign-in attempts','Decoy links issued','unique cases','Cross-IP uses']:
                self.assertIn(name+'<b>1',page)
            self.assertIn('Distinct source IPs<b>2',page)
            self.assertNotIn(token,page)
            self.assertNotIn('192.0.2.',page)
            edge.emit.db.execute('UPDATE health SET t=0')
            edge.emit.db.commit()
            self.assertIn('Heartbeat stale',admin(auth,start)[0].decode())
            edge.emit.db.close()
