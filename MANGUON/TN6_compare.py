"""Merge completed TN6 runs without altering their original evidence."""
import csv, hashlib, html, json, sys
from datetime import datetime, timezone
from pathlib import Path
from TN6_defense_alert import ROOT, MODES, dashboard, save

def read_jsonl(p):
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
def load(run_id):
    if not run_id.isascii() or not run_id.replace("T","").replace("Z","").isdigit():
        raise ValueError("Specify only a TN6 run directory name")
    root=ROOT/"AUTO_RUN"/"TN6"/run_id
    for line in (root/"SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        digest,name=line.split("  ",1)
        p=(root/name).resolve()
        if not p.is_relative_to(root.resolve()) or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:
            raise ValueError("Input evidence integrity failed: "+name)
    return root,json.loads((root/"summary.json").read_text(encoding="utf-8")),read_jsonl(root/"raw.jsonl"),read_jsonl(root/"alerts.jsonl")

def main():
    if len(sys.argv)!=3:
        raise SystemExit("Usage: TN6_compare.py INITIAL_RUN_ID BRIDGE_RETRY_ID")
    a,b=map(load,sys.argv[1:])
    if a[1]["config"]!=b[1]["config"]: raise ValueError("Configurations differ")
    summary={"config":a[1]["config"],"historical":a[1]["historical"],"modes":{},"source_runs":{},"excluded_attempts":[]}
    rows=[]; events=[]
    for mode in MODES:
        src=b if mode=="bridge" else a
        source_id=src[0].name
        summary["modes"][mode]=src[1]["modes"][mode]
        summary["source_runs"][mode]=source_id
        rows.extend(dict(r,source_run=source_id) for r in src[2] if r["mode"]==mode)
        events.extend(dict(e,source_run=source_id) for e in src[3] if e["mode"]==mode)
    summary["excluded_attempts"].append({"mode":"bridge","run":a[0].name,"summary":a[1]["modes"]["bridge"],
                                         "alerts":[e for e in a[3] if e["mode"]=="bridge"]})
    dest=ROOT/"AUTO_RUN"/"TN6_COMPARISON"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest.mkdir(parents=True)
    save(dest/"summary.json",summary)
    for name,records in (("raw.jsonl",rows),("alerts.jsonl",events)):
        (dest/name).write_text("".join(json.dumps(r,ensure_ascii=False)+"\n" for r in records),encoding="utf-8")
    fields=["source_run","utc","mode","group","trial","url","http_status","elapsed_s","ok","is_tor","ip","error"]
    with (dest/"samples.csv").open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
    dashboard(dest,summary,rows,events)
    p=dest/"dashboard.html"; s=p.read_text(encoding="utf-8")
    note="<h2>Provenance / retry</h2><p>Direct and Tor Normal: "+html.escape(a[0].name)+"; Bridge retry: "+html.escape(b[0].name)+". Separate sequential runs, not simultaneous. Initial Bridge attempt preserved in original run and summary.json.</p>"
    p.write_text(s.replace("<h2>Comparison</h2>",note+"<h2>Comparison</h2>"),encoding="utf-8")
    names=["summary.json","raw.jsonl","alerts.jsonl","samples.csv","dashboard.html"]
    (dest/"SHA256SUMS.txt").write_text("".join(hashlib.sha256((dest/n).read_bytes()).hexdigest()+"  "+n+"\n" for n in names),encoding="ascii")
    print(dest)
if __name__=="__main__": main()
