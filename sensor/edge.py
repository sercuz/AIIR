"""AIIR edge sensor. Only a trusted reverse proxy may access the Unix socket."""
import hashlib, hmac, ipaddress, json, os, re, secrets, threading, time
from pathlib import Path
SERVICES = [
    ("catalog","v1/items","item"), ("reports","v1/reports","report"),
    ("archive","v1/files","file"), ("directory","v1/teams","team"),
    ("identity","v1/roles","role"), ("projects","v1/repos","repo"),
    ("build","v1/jobs","job"), ("registry","v1/images","image"),
    ("release","v1/deployments","deployment"), ("gateway","v1/routes","route"),
    ("storage","v1/buckets","bucket"), ("backup","v1/snapshots","snapshot"),
    ("vault","v1/aliases","alias"), ("billing","v1/invoices","invoice"),
    ("audit","v1/changes","change"), ("support","v1/tickets","ticket")
]


def resource(kind, workspace, number):
    """Related synthetic records share a workspace but cannot access a backend."""
    ref = f"{workspace}-{number:04d}"
    return {
        "catalog": {"sku": ref, "stock": number},
        "reports": {"format": "csv", "rows": number},
        "archive": {"name": ref+".csv", "retention_days": 30},
        "directory": {"group": "operations-"+workspace, "members": 1+number%20},
        "identity": {"scope": workspace, "permission": "reports.read"},
        "projects": {"branch": "main", "repository": "portal-"+workspace},
        "build": {"pipeline": ref, "result": "passed"},
        "registry": {"tag": "build-"+ref, "platform": "linux"},
        "release": {"revision": ref, "stage": "staging"},
        "gateway": {"method": "GET", "route_group": workspace},
        "storage": {"container": "exports-"+workspace, "objects": number},
        "backup": {"snapshot_id": ref, "encrypted": True},
        "vault": {"key_alias": "signing-"+workspace, "exportable": False},
        "billing": {"invoice_ref": ref, "status": "unpaid"},
        "audit": {"subject": workspace, "operation": "report.read"},
        "support": {"queue": "operations", "reference": ref}
    }[kind]


class Sensor:
    def __init__(self, key, host, mode="observe", eligible=(), exempt=(), emit=None):
        if len(key) < 32 or mode not in ("observe", "enforce"):
            raise ValueError("Invalid key or mode")
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",host):
            raise ValueError("Set a dedicated lowercase decoy domain")
        self.key, self.host, self.mode = key, host, mode
        self.eligible = {str(ipaddress.ip_address(x)) for x in eligible}
        self.exempt = [ipaddress.ip_network(x) for x in exempt]
        self.emit = emit or (lambda event: print(json.dumps(event),flush=True))
        self.state, self.denies = {}, {}
        self.lock = threading.Lock()
        self.gc = 0

    def sign(self, text):
        return hmac.new(self.key,text.encode(),hashlib.sha256).hexdigest()[:32]

    def trail(self, case, scene, step, expiry, owner):
        services = SERVICES
        service, path, _ = services[step % len(services)]
        route = f"/{service}/{path}/{case}.{scene}.{step}.{expiry}.{owner}"
        return route+"."+self.sign(self.host+route)

    def request(self, ip, host, method, path, now):
        addr = ipaddress.ip_address(ip)
        addr = getattr(addr,"ipv4_mapped",None) or addr
        peer = str(addr)
        with self.lock:
            if now >= self.gc:
                self.gc = now+30
                self.state = {k:v for k,v in self.state.items() if v[0]+300>now}
                self.denies = {k:v for k,v in self.denies.items() if v[0]>now}
            allowed = (peer in self.eligible and addr.is_global and
                       not any(addr in net for net in self.exempt))
            if host == "@check":
                until,case = self.denies.get(peer,(0,""))
                if allowed and self.mode=="enforce" and until>now:
                    self.record(now,peer,"protected",case,"deny",until,False,403)
                    return 403,{}
                return 204,{}
            if host != self.host:
                return 404,{}
            case,scene,action,until = "","","observe",0
            status, data, event, moved = 404,{}, "miss",False
            owner = self.sign("peer:"+peer)
            if method=="GET" and path=="/":
                event,status,data="index",200,{"access":"/login","api":"/api/session"}
            elif method=="GET" and path=="/login":
                event,status,data="login_view",200,'<h1>Workspace</h1><form method="post" action="/signin"><button>Continue with SSO</button></form>'
            elif method=="POST" and path=="/signin":
                event,status="signin",401
            elif method=="GET" and path=="/api/session":
                case,scene=secrets.token_hex(12),"portal"
                event,status,data="issued",200,{"access_url":self.trail(case,scene,0,now+900,owner)}
            elif method=="GET" and len(path)<300 and path.isascii():
                m=re.fullmatch(r"([0-9a-f]{24})\.([a-z]+)\.([0-9]{1,2})\.([0-9]{1,12})\.([0-9a-f]{32})\.[0-9a-f]{32}",path.split("/")[-1])
                if m and m[2]=="portal":
                    step,expiry=int(m[3]),int(m[4])
                    if step<24 and now<expiry and hmac.compare_digest(path,self.trail(m[1],m[2],step,expiry,m[5])):
                        case,scene,moved=m[1],m[2],m[5]!=owner
                        services=SERVICES
                        event,_,field=services[step%len(services)]
                        workspace=self.sign("workspace:"+case)[:8]
                        number=int(self.sign(path)[:6],16)%10000
                        status,data=200,{field:self.sign(path)[:16],"workspace":workspace,
                                         "record":resource(event,workspace,number)}
                        if step+4<24:
                            data["related"]=self.trail(case,scene,step+4,expiry,m[5])
                        if step<23:
                            data["next"]=self.trail(case,scene,step+1,expiry,m[5])
                        if moved:
                            action="review_reuse"
                        elif peer in self.state or len(self.state)<10000:
                            start,old,seen=self.state.get(peer,(now,case,set()))
                            if old!=case or now>=start+300:
                                start,seen=now,set()
                            seen.add(event)
                            self.state[peer]=start,case,seen
                        else:
                            action="capacity_review"
            if event=="signin" and peer in self.state:
                start,case,seen=self.state[peer]
                if now<start+300 and len(seen)>=2:
                    action="would_deny" if allowed else "review"
                    if self.mode=="enforce" and allowed and len(self.denies)<10000:
                        if self.denies.get(peer,(0,""))[0]<=now:
                            until,action=now+600,"start_deny"
                            self.denies[peer]=(until,case)
                            del self.state[peer]
            self.record(now,peer,event,case,action,until,moved,status,scene)
            return status,data

    def record(self,t,peer,event,case,decision,until,moved,status,scene=""):
        self.emit(dict(schema="aiir.edge.v1",id=secrets.token_hex(16),epoch=t,
                       source_ip=peer,event=event,case=case,decision=decision,
                       expires=until,cross_peer=moved,status=status,scene=scene,
                       sensor=self.host,mode=self.mode))

    def __call__(self,env,start_response):
        host=env.get("HTTP_X_AIIR_HOST","")
        if env.get("HTTP_X_AIIR_CHECK")=="1":
            host="@check"
        elif host!=self.host:
            host=""
        try:
            code,obj=self.request(env.get("HTTP_X_AIIR_IP",""),host,
                env["REQUEST_METHOD"],env["PATH_INFO"],int(time.time()))
        except ValueError:
            code,obj=400,{}
        html=isinstance(obj,str)
        body=b"" if code==204 else (obj if html else json.dumps(obj)).encode()
        from http import HTTPStatus
        start_response(f"{code} {HTTPStatus(code).phrase}",[
            ("Content-Type","text/html; charset=utf-8" if html else "application/json"),
            ("Cache-Control","no-store"),("Referrer-Policy","no-referrer"),
            ("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'"),
            ("Content-Length",str(len(body)))])
        return [body]


def create():
    from sensor.forward import Forward
    from sensor.monitor import Journal
    return Sensor(Path(os.environ["AIIR_KEY_FILE"]).read_bytes(),os.environ["AIIR_HOST"],
                  os.getenv("AIIR_MODE","observe"),
                  os.getenv("AIIR_DEDICATED","").split(),
                  os.getenv("AIIR_EXEMPT","").split(),Journal(Forward()) if os.getenv("AIIR_DB") else Forward())
