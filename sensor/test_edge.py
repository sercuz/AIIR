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
        first=self.get('/cloud')['next']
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
        row=self.get('/payments')
        for _ in range(24):
            row=self.get(row['next'])
        self.assertNotIn('next',row)

    def test_transfer(self):
        path=self.get('/cloud')['next']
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
