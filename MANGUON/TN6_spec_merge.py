"""Combine the primary run and one normal-mode retry; preserve provenance."""
import csv,hashlib,json,sys
from datetime import datetime,timezone
from TN6_defense_alert import ROOT,save
from TN6_spec_dashboard import render
def load(id):
    if not id.replace("T","").replace("Z","").isdigit(): raise ValueError("Invalid run id")
    p=ROOT/"AUTO_RUN"/"TN6_SPEC"/id
    for line in (p/"SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        h,n=line.split("  ",1); q=(p/n).resolve()
        assert q.is_relative_to(p.resolve()) and hashlib.sha256(q.read_bytes()).hexdigest()==h,n
    return p,json.loads((p/"summary.json").read_text(encoding="utf-8"))
def lines(p,n):
    return [json.loads(x) for x in (p/n).read_text(encoding="utf-8").splitlines() if x]
def main():
    a,b=map(load,sys.argv[1:3])
    assert a[1]["config"]==b[1]["config"]
    dest=ROOT/"AUTO_RUN"/"TN6_SPEC"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ");dest.mkdir()
    s=a[1].copy();s["modes"]=dict(a[1]["modes"]);s["modes"]["tor"]=b[1]["modes"]["tor"]
    s["source_runs"]={"direct":a[0].name,"bridge":a[0].name,"tor":b[0].name}
    s["excluded_attempts"]=[{"source":a[0].name,"mode":"tor","summary":a[1]["modes"]["tor"],"events":[e for e in lines(a[0],"alerts.jsonl") if e["mode"]=="tor"]}]
    s["tests"]=[t for t in a[1]["tests"] if t["mode"] not in ("tor","comparison")]+[t for t in b[1]["tests"] if t["mode"]=="tor"]
    s["tests"].append(dict(utc=datetime.now(timezone.utc).isoformat(),tc="TC08",mode="comparison",status="PASS" if all(v.get("pre_ok") and v.get("post_ok") for v in s["modes"].values()) else "PARTIAL",evidence="Comparison uses separate normal retry; original failure retained"))
    rows=[r for r in lines(a[0],"raw.jsonl") if r["mode"]!="tor"]+lines(b[0],"raw.jsonl")
    events=[e for e in lines(a[0],"alerts.jsonl") if e["mode"]!="tor"]+[e for e in lines(b[0],"alerts.jsonl") if e["mode"]=="tor"]
    for data in (rows,events,s["tests"]):
        for x in data: x["source_run"]=s["source_runs"].get(x["mode"],a[0].name)
    save(dest/"summary.json",s);save(dest/"config.json",s["config"])
    for n,records in (("raw.jsonl",rows),("alerts.jsonl",events),("tests.jsonl",s["tests"])):
        (dest/n).write_text("".join(json.dumps(x,ensure_ascii=False)+"\n" for x in records),encoding="utf-8")
    with (dest/"samples.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    for n in ("integrity_test.json","integrity_probe.txt"):
        (dest/n).write_bytes((a[0]/n).read_bytes())
    render(dest,s,rows,events)
    p=dest/"dashboard.html";t=p.read_text(encoding="utf-8")
    note=f'<p><b>Run provenance:</b> Direct and Bridge: {a[0].name}; Tor Normal retry: {b[0].name}. Initial Normal route verification failed; original data retained. Measurements were sequential.</p>'
    p.write_text(t.replace('<section id="overview">','<section id="overview">'+note),encoding="utf-8")
    names=[p.name for p in sorted(dest.iterdir()) if p.is_file()]
    (dest/"SHA256SUMS.txt").write_text("".join(hashlib.sha256((dest/n).read_bytes()).hexdigest()+"  "+n+"\n" for n in names),encoding="ascii")
    print(dest.name,flush=True)
if __name__=="__main__":main()
