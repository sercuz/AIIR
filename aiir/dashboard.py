"""Render a standalone report without scripts or remote resources."""
from datetime import datetime, timezone
from html import escape


def render(events):
    rows = list(events)
    metrics = {
        "Events": len(rows),
        "Cases": len({r["case"] for r in rows if r.get("case")}),
        "Cross-peer hits": sum(bool(r.get("cross_peer")) for r in rows),
        "App denials": sum(r.get("decision") == "temporary_deny" for r in rows),
    }
    cards = "".join(f"<div>{label}<strong>{value}</strong></div>" for label, value in metrics.items())
    timeline = []
    for r in rows[-500:]:
        cells = [
            datetime.fromtimestamp(r["epoch"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            r.get("case", "")[:10], r.get("peer", "")[:10], r.get("scene"),
            r["event"], r.get("decision"), r.get("status"),
        ]
        accent = ' class="attention"' if r.get("cross_peer") or r.get("status") == 403 else ""
        timeline.append(f"<tr{accent}>" + "".join(
            f"<td>{escape(str(v or '—'))}</td>" for v in cells) + "</tr>")
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>AIIR • Exercise review</title><style>
body{background:#101115;color:#f6f6f8;margin:5vw;font:16px system-ui}
header,.attention{color:#ff8277}header{letter-spacing:.2em;font-weight:700}
h1{font-size:clamp(28px,4vw,60px);letter-spacing:-.05em}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px}
section div{background:#1a1d23;padding:20px;border-top:2px solid #fc6557;color:#ccc}
strong{display:block;font-size:36px;color:white}article{overflow:auto}
table{border-collapse:collapse;width:100%;white-space:nowrap;text-align:left}
td,th{padding:13px;border-bottom:1px solid #35363c;font:14px monospace}
p,th{color:#b7bfca}p{margin-top:32px}</style>
<header>AIIR / LOCAL LAB</header><h1>Exercise review</h1><section>""" + cards + """</section>
<p>Latest 500 events · UTC · Case and peer IDs abbreviated · Coral marks cross-peer reuse or HTTP 403.</p>
<article><table><thead><tr><th>Time</th><th>Case</th><th>Peer</th><th>Scene</th>
<th>Event</th><th>Decision</th><th>HTTP</th></tr></thead><tbody>""" + (
        "".join(timeline) or '<tr><td colspan="7">No events yet. Run a local exercise first.</td></tr>'
    ) + "</tbody></table></article></html>"
