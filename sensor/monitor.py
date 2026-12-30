"""Private activity journal and separate read-only WSGI dashboard."""
import base64
import hashlib
import hmac
from html import escape
import os
from pathlib import Path
import sqlite3
import threading
import time


def utc(epoch):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(epoch))


class Journal:
    def __init__(self, forward):
        self.forward = forward
        self.key = Path(os.environ['AIIR_KEY_FILE']).read_bytes()
        self.db = sqlite3.connect(os.environ['AIIR_DB'], check_same_thread=False,timeout=1)
        self.lock = threading.Lock()
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS hits(t INTEGER, peer TEXT, action TEXT,
            code INTEGER, moved INTEGER, verdict TEXT, ticket TEXT);
        CREATE INDEX IF NOT EXISTS bytime ON hits(t);
        CREATE TABLE IF NOT EXISTS health(id INTEGER PRIMARY KEY, t INTEGER, mode TEXT);
        """)
        self.tick()
        threading.Thread(target=self.beat,daemon=True).start()

    def tick(self):
        now = int(time.time())
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO health VALUES(1,?,?)",
                            (now,os.getenv('AIIR_MODE','observe')))
            self.db.execute("DELETE FROM hits WHERE t<?",(now-86400,))
            self.db.execute("DELETE FROM hits WHERE rowid <= (SELECT rowid FROM hits ORDER BY rowid DESC LIMIT 1 OFFSET 100000)")

    def beat(self):
        while True:
            time.sleep(15)
            try:
                self.tick()
            except sqlite3.Error:
                print('AIIR heartbeat write failed',flush=True)

    def __call__(self,e):
        self.forward(e)
        peer = hmac.new(self.key,('dashboard:'+e['source_ip']).encode(),hashlib.sha256).hexdigest()[:24]
        try:
            with self.lock,self.db:
                self.db.execute("INSERT INTO hits VALUES(?,?,?,?,?,?,?)",
                    (e['epoch'],peer,e['event'],e['status'],int(e['cross_peer']),e['decision'],e['case']))
        except sqlite3.Error:
            print('AIIR journal write failed',flush=True)


from sensor.edge import SERVICES
from urllib.parse import parse_qs
import re
import json


def render(db, selected=""):
    now=int(time.time())
    last,mode=db.execute('SELECT t,mode FROM health WHERE id=1').fetchone()
    stats=db.execute("""SELECT count(*),count(distinct peer),count(case when action='login_view' then 1 end),
        count(case when action='signin' then 1 end),count(case when action='issued' then 1 end),
        count(distinct case when action in (SELECT value FROM json_each(?)) then ticket end),
        coalesce(sum(moved),0), count(case when verdict='deny' then 1 end)
        FROM hits WHERE t>=?""",(json.dumps([x[0] for x in SERVICES]),now-86400,)).fetchone()
    labels=['Requests','Distinct source IPs','Login views','Sign-in attempts','Decoy links issued',
            'Links used · unique cases','Cross-IP uses','App denials']
    cards=''.join(f'<div>{label}<b>{value:,}</b></div>' for label,value in zip(labels,stats))
    where="t>=?"
    params=[now-86400]
    if selected:
        where+=" AND ticket=?"
        params.append(selected)
    services = {item[0] for item in SERVICES}
    counts = [(name,count) for name,count in db.execute(
        "SELECT action,count(*) FROM hits WHERE "+where+" GROUP BY action ORDER BY count(*) DESC",params)
        if name in services]
    coverage=" · ".join(f"{escape(name)} ({count})" for name,count in counts) or "No signed resources visited"
    heading="Case "+escape(selected) if selected else "Latest events"
    rows=[]
    for t,peer,event,code,moved,verdict,ticket in db.execute(
        "SELECT * FROM hits WHERE "+where+" ORDER BY rowid DESC LIMIT 50",params):
        values=[utc(t),peer[:10],event,code,'yes' if moved else '—',verdict,ticket[:10] or '—']
        label=f'<a href="?case={ticket}">{ticket[:10]}</a>' if re.fullmatch("[0-9a-f]{24}",ticket) else "—"
        rows.append('<tr>'+''.join('<td>'+escape(str(v))+'</td>' for v in values[:-1])+'<td>'+label+'</td></tr>')
    state='Reporting' if 0<=now-last<46 else 'Heartbeat stale'
    return """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1">
<meta http-equiv=refresh content=15><title>AIIR | Edge activity</title>
<style>body{background:#101216;color:#eee;font:16px system-ui;margin:5vw}header{font-weight:700;letter-spacing:.16em;color:#ff8072}
h1{font-size:clamp(28px,4vw,52px);margin-bottom:8px}p,div{color:#bdc4ce}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
div{background:#1d2027;padding:19px;border-top:2px solid #fb6959}b{display:block;font-size:34px;color:white}
a{color:#ff9489}article{overflow:auto}table{width:100%;text-align:left;white-space:nowrap}td,th{padding:12px;border-bottom:1px solid #363a41;font:14px monospace}th{color:#ff9489}</style>
<header>AIIR / PRIVATE OPERATIONS</header><h1>Edge activity</h1>""" + f"""
<p>{state} · {escape(mode)} · Last heartbeat {utc(last)} UTC · Refresh 15 s</p>
<section>{cards}</section><p>Last 24 hours · up to 100,000 retained events · IPs are not people. Issuance does not prove receipt.</p>
<h2>{heading}</h2><p><a href="/">All activity</a> · Latest 50 events · Totals above are sensor-wide</p>
<p>Decoy coverage · {len(counts)} / {len(services)} · {coverage}</p><article><table><tr><th>UTC</th><th>Peer</th><th>Action</th><th>HTTP</th><th>Cross-IP</th><th>Decision</th><th>Case</th></tr>
""" + (''.join(rows) or '<tr><td colspan=7>No events yet</td></tr>')+'</table></article></html>'


def panel():
    password=Path(os.environ['AIIR_PANEL_FILE']).read_bytes().strip()
    if len(password)<32:
        raise ValueError('Use a random dashboard password of at least 32 bytes')
    expected=b'Basic '+base64.b64encode(b'analyst:'+password)
    uri=Path(os.environ['AIIR_DB']).resolve().as_uri()+'?mode=ro'
    def app(env,start):
        headers=[('Cache-Control','no-store'),('Content-Type','text/html; charset=utf-8'),
                 ('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")]
        if not hmac.compare_digest(env.get('HTTP_AUTHORIZATION','').encode(),expected):
            start('401 Unauthorized',headers+[('WWW-Authenticate','Basic realm="AIIR"')])
            return [b'Authentication required']
        try:
            db=sqlite3.connect(uri,uri=True)
            try:
                db.execute('BEGIN')
                selected=parse_qs(env.get("QUERY_STRING","")).get("case",[""])[0]
                if selected and not re.fullmatch("[0-9a-f]{24}",selected):
                    start("400 Bad Request",headers)
                    return [b"Invalid case"]
                page=render(db,selected)
            finally:
                db.close()
        except (sqlite3.Error,TypeError):
            start('503 Service Unavailable',headers)
            return [b'Journal unavailable']
        start('200 OK',headers)
        return [page.encode()]
    return app
