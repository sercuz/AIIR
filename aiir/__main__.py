import argparse, os
from .engine import Lab, HTTPServer, Handler

def main():
    os.umask(0o077)
    ap=argparse.ArgumentParser()
    ap.add_argument('action',choices=['serve','export','reset','report','dashboard','demo','preview'])
    ap.add_argument('--state',default='.aiir')
    ap.add_argument('--demo-deny',action='store_true')
    args=ap.parse_args()
    if args.action in ('demo','preview'):
        from .replay import demo
        return demo(args.action=='preview')
    lab=Lab(args.state,args.demo_deny,['127.0.0.1'])
    if args.action=='serve':
        with HTTPServer(('127.0.0.1',8788),Handler) as server:
            server.lab=lab
            server.serve_forever()
    elif args.action=="dashboard":
        from .dashboard import render
        print(render(lab.export()))
    elif args.action=='reset' :lab.reset()
    elif args.action=='export':
        for row in lab.export():print(pack(row))
    else:
        from collections import Counter
        counts=Counter()
        for row in lab.export():
            counts[row['event']]+=1
            if row.get('cross_peer'):counts['cross_peer']+=1
            if row.get('decision','observe')!='observe':counts[row['decision']]+=1
        print(json.dumps(counts,indent=2))

if __name__=="__main__": main()
