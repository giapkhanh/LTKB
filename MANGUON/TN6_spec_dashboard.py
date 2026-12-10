"""Local HTML dashboard from measured TN6 data, no remote dependencies."""
import html,json
from TN6_defense_alert import LABEL,masked
def render(dest,summary,rows,events):
    e=lambda s:html.escape("N/A" if s is None else str(s))
    def table(headers,data):
        return "<table><thead><tr>"+"".join(f"<th>{e(x)}</th>" for x in headers)+"</tr></thead><tbody>"+"".join("<tr>"+"".join(f"<td>{e(x)}</td>" for x in r)+"</tr>" for r in data)+"</tbody></table>"
    modes=summary["modes"]
    def bars(key,title,unit):
        scale=max([v.get(key) or 0 for v in modes.values()]+[0.001])
        return f"<article><h3>{title}</h3>"+ "".join(f'<div class="barlabel">{e(LABEL[m])}<b>{e(v.get(key))} {unit if v.get(key) is not None else ""}</b></div><div class="track"><span style="width:{100*(v.get(key) or 0)/scale:.1f}%"></span></div>' for m,v in modes.items())+"</article>"
    # Line plot based on successful samples only; missing trials have explicit gaps.
    data=[r for r in rows if r["kind"]=="resource" and r["ok"]]
    top=max([r["headers_ms"] for r in data]+[1])
    n=summary["config"]["repeat"]; colors={"direct":"#178267","tor":"#4263b3","bridge":"#aa671c"}
    plot='<svg viewBox="0 0 650 240" role="img" aria-label="Response latency by trial"><path d="M55 10V205H630" stroke="#9ba8b5" fill="none"/>'
    for k in range(5):
        y=205-k*45; plot+=f'<path d="M55 {y}H630" stroke="#e1e7ef"/><text x="48" y="{y+4}" text-anchor="end" font-size="11">{top*k/4:.0f}</text>'
    for i in range(1,n+1):
        x=60+(i-1)*560/max(1,n-1);plot+=f'<text x="{x}" y="225" text-anchor="middle" font-size="12">{i}</text>'
    for m in modes:
        prev=None
        for i in range(1,n+1):
            r=next((r for r in data if r["mode"]==m and r["trial"]==i),None)
            if not r:prev=None;continue
            x=60+(i-1)*560/max(1,n-1);y=205-180*r["headers_ms"]/top
            if prev:plot+=f'<path d="M{prev[0]} {prev[1]}L{x} {y}" stroke="{colors[m]}" stroke-width="2" fill="none"/>'
            plot+=f'<circle cx="{x}" cy="{y}" r="4" fill="{colors[m]}"/>';prev=(x,y)
    plot+='</svg><p>'+ " | ".join(f'<span style="color:{colors[m]}">{LABEL[m]}</span>' for m in modes)+'</p>'
    overview=table(["Mode","SOCKS","Bridge","Route pre/post","IP (masked)","Valid requests","Live alerts"],[[LABEL[m],v.get("socks"),v.get("use_bridges"),f"{v.get('pre_ok')} / {v.get('post_ok')}",v.get("ip_before"),f"{v['success']}/{v['attempts']}",v["alerts"]] for m,v in modes.items()])
    tests=table(["TC","Mode","Status","Evidence"],[[x[k] for k in ("tc","mode","status","evidence")] for x in summary["tests"]])
    ev=table(["UTC","TC","Mode","Level","Event","Evidence","Source"],[[x[k] for k in ("utc","tc","mode","level","code","detail","source")] for x in events])
    raw=table(["UTC","Mode","Group","Trial","HTTP","Headers ms","Full load s","OK","Error"],[[x[k] for k in ("utc","mode","kind","trial","http_status","headers_ms","load_s","ok","error")] for x in rows])
    doc="""<!doctype html><html lang="vi"><meta charset="utf-8"><title>TN6 | Tor Network Monitor</title><style>
body{font:14px system-ui;color:#182638;background:#f3f6fa;max-width:1200px;margin:28px auto;padding:0 18px}h1{font-size:30px}h2{border-bottom:1px solid #ccd7e4;padding-bottom:8px}section,article{background:white;padding:16px;border:1px solid #d9e1ec;border-radius:8px;margin:16px 0}table{width:100%;border-collapse:collapse;font-size:13px}td,th{border:1px solid #dce3ea;padding:8px;text-align:left;overflow-wrap:anywhere}th{background:#e8edf5}.charts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.charts article{margin:0}.barlabel{display:flex;justify-content:space-between;margin-top:10px}.track{height:13px;background:#e8edf5;border-radius:3px}.track span{display:block;height:100%;background:#4263b3;border-radius:3px}a{margin-right:16px;color:#174e9b}input{padding:8px;width:40%}small{color:#526273}svg{width:100%;max-height:220px}</style>
<h1>TN6 | Tor Network Monitor</h1><p>Completed run • recorded data only • no external dashboard resources</p>
<p><a href="samples.csv" download>Export CSV</a><a href="summary.json" download>Export JSON</a><a href="alerts.jsonl" download>Event log</a><a href="SHA256SUMS.txt" download>SHA-256</a></p>"""
    doc+=f'<section id="overview"><h2>Overview</h2>{overview}<small>Route checks before and after a group; not proof for every circuit.</small></section>'
    doc+='<section id="comparison"><h2>Performance comparison</h2><div class="charts">'+bars("headers_mean_ms","Response latency","ms")+bars("load_mean_s","Resource load","s")+bars("success_pct","Success rate","%")+bars("alerts","Live alerts","")+'</div><h3>Latency by trial (ms)</h3>'+plot+'<small>'+e(summary["metric_note"])+'</small></section>'
    doc+='<section id="security"><h2>Security Monitoring</h2><p>Controlled tests and synthetic inputs are identified separately from live alerts.</p>'+ev+'</section>'
    doc+='<section id="cases"><h2>TC01–TC12</h2>'+tests+'</section><section id="history"><h2>Run log</h2><input id="filter" placeholder="Filter time, mode, status or test code"><div id="records">'+raw+'</div></section>'
    doc+="""<script>document.getElementById('filter').addEventListener('input',e=>{let q=e.target.value.toLowerCase();document.querySelectorAll('#records tbody tr,#cases tbody tr,#security tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q))})</script></html>"""
    (dest/"dashboard.html").write_text(doc,encoding="utf-8")
