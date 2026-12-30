"""Run locally against an ephemeral database. No network or permanent files."""
from aiir.engine import Lab,ROOT,APP
import tempfile,json
a,b='192.0.2.1','192.0.2.2'
def demo(html=False):
    with tempfile.TemporaryDirectory() as tmp:
        engine=Lab(tmp,True,[a])
        def visit(peer,host,method,path,sec):
            return engine.handle(peer,host,method,path,1800000000+sec)[1]
        visit(a,APP,'GET','/',0)
        ticket=visit(a,ROOT,'GET','/payments',1)
        next_ticket=visit(a,ticket['host'],'GET',ticket['path'],2)
        visit(b,ticket['host'],'GET',ticket['path'],3)
        visit(a,next_ticket['host'],'GET',next_ticket['path'],4)
        visit(a,ROOT,'POST','/signin',5)
        visit(a,APP,'GET','/',6)
        visit(b,APP,'GET','/',7)
        visit(a,APP,'GET','/',605)
        records=list(engine.export())
        assert [x['status'] for x in records if x['event']=='protected_request']==[200,403,200,200]
        if html:
            from .dashboard import render
            print(render(records))
        else:
            for row in records:print(json.dumps(row))
        engine.db.close()
