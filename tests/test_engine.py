import unittest,tempfile,threading,http.client,json
from aiir.engine import Lab,ROOT,APP,SCENES,HTTPServer,Handler

A,B='192.0.2.1','192.0.2.2'
class Test(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.start()
    def start(self,active=True,allowed=(A,),excluded=()):
        self.l=Lab(self.tmp.name,active,allowed,excluded)
        self.addCleanup(self.l.db.close)
    def issue(self,theme='payments'):
        return self.l.handle(A,ROOT,'GET','/'+theme,0)[1]
    def use(self,d,ip=A,t=1):
        return self.l.handle(ip,d['host'],'GET',d['path'],t)
    def sign(self,t=3,ip=A):
        return self.l.handle(ip,ROOT,'POST','/signin',t)
    def app(self,t=4,ip=A):
        return self.l.handle(ip,APP,'GET','/',t)[0]
    def sequence(self,t=3):
        self.use(self.use(self.issue())[1],t=2)
        self.sign(t)
    def test_scale(self):
        hosts=set()
        for theme in SCENES:
            d=self.issue(theme)
            for i in range(1000):
                hosts.add(d['host'])
                code,d=self.use(d)
                self.assertEqual(code,200)
        self.assertEqual(len(hosts),1000*len(SCENES))
        self.assertTrue(self.l.verify())
        self.assertEqual(self.app(),200)
    def test_duplicate(self):
        d=self.issue()
        self.use(d);self.use(d);self.sign()
        self.assertEqual(self.app(),200)
    def test_observe(self):
        self.start(False);self.sequence()
        self.assertEqual(list(self.l.export())[-1]['decision'],'would_deny')
        self.assertEqual(self.app(),200)
    def test_exempt(self):
        self.start(True,[A],[A]);self.sequence()
        self.assertEqual(self.app(),200)
    def test_unknown(self):
        self.start(True,[]);self.sequence()
        self.assertEqual(self.app(),200)
    def test_expiry_restart(self):
        self.sequence(); self.start()
        self.assertEqual(self.app(4,B),200)
        self.assertEqual(self.app(602),403)
        self.assertEqual(self.app(603),200)
    def test_reset(self):
        self.sequence();self.l.reset()
        self.assertEqual(self.app(),200)
    def test_boundary(self):
        self.sequence(301);self.assertEqual(self.app(302),200)
    def test_transfer(self):
        d=self.issue()
        self.use(d,B);self.sign(ip=A)
        events=list(self.l.export())
        self.assertTrue(events[1]['cross_peer'])
        self.assertEqual(events[0]['case'],events[1]['case'])
        self.assertEqual(self.app(),200)
        self.assertEqual(self.app(ip=B),200)
    def test_forgery_expired(self):
        d=self.issue()
        self.assertEqual(self.use(dict(d,host=ROOT))[0],404)
        self.assertEqual(self.use(dict(d,path=d['path'][:-1]+'x'))[0],404)
        self.assertEqual(self.use(d,t=900)[0],404)
    def test_audit(self):
        self.sequence()
        self.l.db.execute("UPDATE events SET body='{}' WHERE id=2")
        self.assertFalse(self.l.verify())
    def test_http(self):
        self.start(True,['127.0.0.1'])
        with HTTPServer(('127.0.0.1',0),Handler) as srv:
            def serve():
                srv.lab=Lab(self.tmp.name,True,["127.0.0.1"])
                try:srv.serve_forever()
                finally:srv.lab.db.close()
            th=threading.Thread(target=serve,daemon=True);th.start()
            def call(host,path,m='GET'):
                c=http.client.HTTPConnection(*srv.server_address,timeout=3)
                c.request(m,path,headers={'Host':host,'X-Forwarded-For':B,'Authorization':'secret-test'})
                r=c.getresponse();body=r.read();c.close()
                return r.status,body
            try:
                self.assertEqual(call(APP,'/')[0],200)
                d=json.loads(call(ROOT,'/delivery')[1])
                first=d['path']
                for i in range(2):
                    d=json.loads(call(d['host'],d['path'])[1])
                self.assertEqual(call(ROOT,'/signin?secret-test','POST')[0],401)
                self.assertEqual(call(APP,'/')[0],403)
                out=json.dumps(list(self.l.export()))
                for x in ['secret-test',first,'127.0.0.1',B]:self.assertNotIn(x,out)
            finally:srv.shutdown();th.join()
if __name__=='__main__':unittest.main(verbosity=2)
