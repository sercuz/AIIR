"""AIIR 3.0. Local synthetic network. No external calls."""
import os, secrets, time, json, hmac, hashlib, sqlite3, re, ipaddress, argparse
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

# Service name, synthetic resource, business field
def load_scenarios(path):
    scenes=json.loads(Path(path).read_text())
    if not isinstance(scenes,dict) or not scenes:
        raise ValueError("Expected a nonempty scenario map")
    for name,services in scenes.items():
        if not re.fullmatch("[a-z]{2,24}",name) or name in {"login","signin"}:
            raise ValueError("Invalid scenario name")
        names=set()
        for service,path,field in services:
            if not all(re.fullmatch("[a-z][a-z0-9-]{0,30}",item)
                       for item in [service,field,*path.split("/")]):
                raise ValueError("Invalid service")
            if field in {"host","path","state"} or service in names:
                raise ValueError("Reserved field or duplicate service")
            names.add(service)
        if len(names)<2:
            raise ValueError("At least two services required")
    return scenes

SCENES=load_scenarios(Path(__file__).with_name("scenarios.json"))
ROOT='portal.localhost'
APP='app.localhost'
def pack(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'))
def canonical(ip):
    a=ipaddress.ip_address(ip)
    return str(getattr(a,'ipv4_mapped',None) or a)

class Lab:
    def __init__(self,folder,enforce=False,dedicated=(),exceptions=()):
        folder=Path(folder)
        folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        key=folder/'key'
        if not key.exists():
            with key.open('xb') as f:
                os.chmod(key,0o600)
                f.write(secrets.token_bytes(32))
        self.secret=key.read_bytes()
        if len(self.secret)!=32: raise ValueError('invalid local key')
        self.db=sqlite3.connect(folder/'events.db')
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, body TEXT, tag TEXT);
        CREATE TABLE IF NOT EXISTS signals(peer TEXT, ts INTEGER, kind TEXT, sid TEXT);
        CREATE INDEX IF NOT EXISTS sw ON signals(ts);
        CREATE TABLE IF NOT EXISTS denies(peer TEXT PRIMARY KEY, expires INTEGER);
        """)
        self.enforce=enforce
        self.allow={self.tag('peer',canonical(x)) for x in dedicated}
        self.exempt={self.tag('peer',canonical(x)) for x in exceptions}
        if not self.verify(): raise ValueError('audit chain mismatch')
    def tag(self,*args):
        return hmac.new(self.secret,pack(args).encode(),hashlib.sha256).hexdigest()
    def verify(self):
        prev=''
        for body,tag in self.db.execute('SELECT body,tag FROM events ORDER BY id'):
            if not hmac.compare_digest(tag,self.tag('audit',prev,body)):return False
            prev=tag
        return True
    def log(self,**event):
        event['schema']=1
        row=self.db.execute('SELECT tag FROM events ORDER BY id DESC LIMIT 1').fetchone()
        body=pack(event)
        self.db.execute('INSERT INTO events(body,tag) VALUES(?,?)',(body,self.tag('audit',row[0] if row else '',body)))
    def link(self,sid,origin,theme,step,expiry):
        service,path,_=SCENES[theme][step%len(SCENES[theme])]
        host=service+'-'+self.tag('host',sid,step)[:12]+'.localhost'
        payload=f'{sid}.{origin}.{theme}.{step}.{expiry}'
        return host,'/'+path+'/'+payload+'.'+self.tag('route',host,path,payload)
    def handle(self,ip,host,method,path,now=None):
        now=int(time.time()) if now is None else now
        peer=self.tag('peer',canonical(ip))
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            return self.route(peer,host,method,path,now)
    def route(self,p,host,method,path,t):
        db=self.db
        db.execute('DELETE FROM signals WHERE ts<=?',(t-300,))
        db.execute('DELETE FROM denies WHERE expires<=?',(t,))
        eligible=p in self.allow and p not in self.exempt
        def finish(code,event,data,sid='',scene='',step=-1,moved=False,decision='observe',until=0):
            self.log(epoch=t,peer=p[:24],event=event,case=sid,scene=scene,step=step,
                     cross_peer=moved,decision=decision,expires=until,status=code)
            return code,data
        if host==APP:
            deny=db.execute('SELECT expires FROM denies WHERE peer=?',(p,)).fetchone()
            if self.enforce and eligible and deny:
                return finish(403,'protected_request',{'error':'denied'},decision='temporary_deny',until=deny[0])
            return finish(200,'protected_request',{'service':'demo','status':'ok'})
        if host==ROOT and method=='GET' and path=='/':
            return finish(200,'landing',{'workspaces':['/'+s for s in SCENES],'access':'/login'})
        if host==ROOT and method=='GET' and path=='/login':
            return finish(200,'login_view','<h1>Workspace</h1><form method="post" action="/signin"><button>Continue with SSO</button></form>')
        if host==ROOT and method=='GET' and path[1:] in SCENES and path.startswith('/'):
            sid=secrets.token_hex(12)
            theme=path[1:]
            h,u=self.link(sid,p[:24],theme,0,t+900)
            return finish(200,'issued',{'host':h,'path':u},sid,theme)
        moved=False
        sid=theme=''
        step=-1
        if host==ROOT and method=='POST' and path=='/signin':
            kind='signin'
            code,data=401,{'error':'access denied'}
        elif method=='GET' and len(path)<512:
            m=re.fullmatch(r'([a-f0-9]{24})\.([a-f0-9]{24})\.([a-z]{2,24})\.([0-9]{1,5})\.([0-9]{1,12})\.[a-f0-9]{64}',path.split('/')[-1])
            if not m or m[3] not in SCENES:return 404,{}
            sid,origin,theme,s,e=m.groups()
            step,expiry=int(s),int(e)
            h,u=self.link(sid,origin,theme,step,expiry)
            if host!=h or not path.isascii() or not hmac.compare_digest(u,path) or t>=expiry:
                return finish(404,'invalid_reference',{})
            moved=origin!=p[:24]
            kind,_,field=SCENES[theme][step%len(SCENES[theme])]
            code,data=200,{field:self.tag('object',sid,step)[:16],'state':'pending'}
            if step<99999:
                h,u=self.link(sid,origin,theme,step+1,expiry)
                data.update(host=h,path=u)
        else:return 404,{}
        db.execute('INSERT INTO signals VALUES(?,?,?,?)',(p,t,kind,sid))
        pair=db.execute("""SELECT sid FROM signals WHERE peer=? AND sid!=''
          GROUP BY sid HAVING count(DISTINCT kind)>=2 ORDER BY max(ts) DESC LIMIT 1""",(p,)).fetchone()
        login=db.execute("SELECT 1 FROM signals WHERE peer=? AND kind='signin'",(p,)).fetchone()
        decision='review_reuse' if moved else 'observe'
        until=0
        if pair and login:
            decision='review_shared_or_unknown' if not eligible else 'would_deny'
            if not sid:sid=pair[0]
            if self.enforce and eligible:
                db.execute('INSERT OR IGNORE INTO denies VALUES(?,?)',(p,t+600))
                until=db.execute('SELECT expires FROM denies WHERE peer=?',(p,)).fetchone()[0]
                decision='deny_demo_app'
                db.execute('DELETE FROM signals WHERE peer=?',(p,))
        return finish(code,kind,data,sid,theme,step,moved,decision,until)
    def reset(self):
        with self.db:
            self.db.execute('DELETE FROM denies')
            self.db.execute('DELETE FROM signals')
            self.log(epoch=int(time.time()),event='operator_reset')
    def export(self):
        if not self.verify():raise ValueError('audit chain mismatch')
        for body,tag in self.db.execute('SELECT body,tag FROM events ORDER BY id'):
            yield dict(json.loads(body),audit=tag)

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def setup(self):
        super().setup()
        self.connection.settimeout(3)
    def do_GET(self):
        if self.headers.get("Origin") not in (None, "http://portal.localhost:8788"):
            return self.send_error(403)
        host=self.headers.get('Host','').split(':')[0].lower()
        if not self.path.startswith('/') or len(self.headers.get_all('Host',[]))!=1:
            return self.send_error(400)
        code,obj=self.server.lab.handle(self.client_address[0],host,self.command,self.path.partition('?')[0])
        page=isinstance(obj,str)
        content=(obj if page else pack(obj)).encode()
        self.send_response(code)
        self.send_header('Content-Type','text/html' if page else 'application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header('Content-Length',str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    do_POST=do_GET

