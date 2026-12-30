"""Bounded best-effort fanout. stdout remains the primary collection stream."""
import datetime, http.client, json, os, queue, socket, ssl, sys, threading
from pathlib import Path
from urllib.parse import urlsplit


def frame(event,body):
    stamp=datetime.datetime.fromtimestamp(event["epoch"],datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    message=f'<134>1 {stamp} - aiir - edge - '.encode()+body
    return str(len(message)).encode()+b' '+message


class Forward:
    def __init__(self):
        self.channels=[]
        if os.getenv("AIIR_API"):
            self.url=urlsplit(os.environ["AIIR_API"])
            u=self.url
            if u.scheme!="https" or not u.hostname or u.username or u.query or u.fragment:
                raise ValueError("Use a fixed HTTPS destination")
            self.token=Path(os.environ["AIIR_TOKEN_FILE"]).read_text().strip()
            if not self.token or not self.token.isprintable():
                raise ValueError("Invalid token")
            self.add(self.api)
        if os.getenv("AIIR_SYSLOG"):
            self.host=os.environ["AIIR_SYSLOG"]
            self.port=int(os.getenv("AIIR_PORT","6514"))
            self.add(self.syslog)

    def add(self,send):
        q=queue.Queue(1024)
        self.channels.append(q)
        def run():
            while True:
                item=q.get()
                try:
                    send(*item)
                except Exception as exc:
                    print("AIIR delivery failed",send.__name__,type(exc).__name__,file=sys.stderr,flush=True)
                finally:
                    q.task_done()
        threading.Thread(target=run,daemon=True).start()

    def api(self,event,body):
        c=http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,timeout=3)
        try:
            c.request("POST",self.url.path or "/",body,{"Content-Type":"application/json",
                "Authorization":"Bearer "+self.token,"Idempotency-Key":event["id"]})
            if not 200<=c.getresponse().status<300:
                raise OSError("collector rejected event")
        finally:
            c.close()

    def syslog(self,event,body):
        with socket.create_connection((self.host,self.port),timeout=3) as sock:
            with ssl.create_default_context().wrap_socket(sock,server_hostname=self.host) as tls:
                tls.sendall(frame(event,body))

    def __call__(self,event):
        body=json.dumps(event,separators=(",",":")).encode()
        print(body.decode(),flush=True)
        for q in self.channels:
            try:q.put_nowait((event,body))
            except queue.Full:print("AIIR export queue full",file=sys.stderr,flush=True)
