"""TN6: bounded, defensive Tor connection monitoring; no traffic attack."""
import argparse, csv, hashlib, html, json, re, socket, statistics, subprocess, sys, time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "AUTO_RUN"))
from run_isolated import TOR, LYRE, BRIDGE, control

CHECK = "https://check.torproject.org/api/ip"
TARGET = "https://example.com/"
ALLOW = frozenset((CHECK, TARGET))
MODES = ("direct", "tor", "bridge")
LABEL = {"direct":"Direct", "tor":"Tor Normal", "bridge":"Tor Bridge"}
def utc():
    return datetime.now(timezone.utc).isoformat()
def save(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
def masked(ip):
    if not ip: return ""
    return ip.rsplit(".",1)[0]+".xxx" if "." in ip else "(IPv6 masked)"
def config(args):
    if not (1 <= args.repeat <= 5 and 3 <= args.timeout <= 30 and 1 <= args.interval <= 10 and 0.1 <= args.slow <= args.timeout):
        raise ValueError("Bounds: repeat 1..5; timeout 3..30s; interval 1..10s; slow 0.1..timeout")
    return {"allowlist": sorted(ALLOW), "repeat":args.repeat, "timeout_s":args.timeout,
            "min_interval_s":args.interval, "slow_s":args.slow, "max_failure_streak":2,
            "redirects":False, "concurrency":1, "max_requests_per_mode":args.repeat+2}
class Monitor:
    def __init__(self, dest, cfg):
        self.dest, self.cfg, self.rows, self.events = dest, cfg, [], []
        self.last = None
    def event(self, mode, code, detail, severity="WARN", evidence="live"):
        e={"utc":utc(),"mode":mode,"code":code,"severity":severity,"detail":detail,"evidence":evidence}
        self.events.append(e)
        with (self.dest/"alerts.jsonl").open("a",encoding="utf-8") as f: f.write(json.dumps(e,ensure_ascii=False)+"\n")
        print(f"[{severity}] {mode}: {code} {detail}",flush=True)
    def request(self, mode, group, url, port, trial):
        if url not in ALLOW:
            self.event(mode,"ALLOWLIST_BLOCK","URL not permitted","HIGH")
            raise ValueError("URL outside allowlist")
        if self.last is not None:
            time.sleep(max(0,self.cfg["min_interval_s"]-(time.monotonic()-self.last)))
        self.last=time.monotonic()
        row={"utc":utc(),"mode":mode,"group":group,"trial":trial,"url":url,"http_status":None,
             "elapsed_s":None,"ok":False,"is_tor":None,"ip":None,"error":None}
        t=time.perf_counter()
        try:
            with requests.Session() as s:
                s.trust_env=False
                if port:
                    proxy=f"socks5h://127.0.0.1:{port}"
                    s.proxies={"http":proxy,"https":proxy}
                with s.get(url, timeout=self.cfg["timeout_s"],allow_redirects=False,stream=True) as r:
                    row["http_status"]=r.status_code
                    if group=="route":
                        if r.status_code==200:
                            data=r.json()
                            row["is_tor"],row["ip"]=data.get("IsTor"),data.get("IP")
                        row["ok"]=r.status_code==200 and row["is_tor"] is (mode!="direct") and bool(row["ip"])
                    else:
                        # Read a small, bounded response prefix; measure through first body chunk.
                        next(r.iter_content(chunk_size=1024),b"")
                        row["ok"]=200<=r.status_code<300
        except requests.RequestException as exc:
            row["error"]=type(exc).__name__
        except ValueError as exc:
            row["error"]=type(exc).__name__
        row["elapsed_s"]=round(time.perf_counter()-t,4)
        self.rows.append(row)
        with (self.dest/"raw.jsonl").open("a",encoding="utf-8") as f: f.write(json.dumps(row,ensure_ascii=False)+"\n")
        print(f"[{mode}] {group} #{trial}: {'OK' if row['ok'] else 'FAIL'} {row['elapsed_s']:.3f}s",flush=True)
        if group=="route" and not row["ok"]:
            self.event(mode,"ROUTE_UNVERIFIED","IsTor or IP check failed; no fallback","HIGH")
        elif not row["ok"]:
            self.event(mode,"HTTP_FAILURE",str(row["error"] or row["http_status"]))
        if group=="availability" and row["elapsed_s"]>self.cfg["slow_s"]:
            self.event(mode,"SLOW_RESPONSE",f"{row['elapsed_s']:.3f}s > {self.cfg['slow_s']}s")
        return row

def free_ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1",0)); b.bind(("127.0.0.1",0))
        return a.getsockname()[1],b.getsockname()[1]

@contextmanager
def isolated(mode, dest):
    if mode=="direct":
        yield None, {"verified":True,"use_bridges":None,"socks":None,"note":"Direct session, trust_env=False"}
        return
    if not TOR.is_file() or (mode=="bridge" and not LYRE.is_file()):
        raise RuntimeError("Existing Tor/lyrebird executable missing")
    port,cp=free_ports()
    folder=dest/mode; folder.mkdir()
    data=folder/"data"; data.mkdir()
    cookie=data/"control_auth_cookie"
    lines=[f'DataDirectory "{data.as_posix()}"',f"SocksPort 127.0.0.1:{port}",
           f"ControlPort 127.0.0.1:{cp}","CookieAuthentication 1","ClientOnly 1",
           "AvoidDiskWrites 1","Log notice stdout",f"UseBridges {int(mode=='bridge')}"]
    if mode=="bridge":
        if any(c.isspace() for c in LYRE.as_posix()):
            raise RuntimeError("Transport path contains whitespace; use the project's existing space-free path")
        lines += [f'ClientTransportPlugin obfs4 exec {LYRE.as_posix()}',"Bridge "+BRIDGE]
    rc=folder/"torrc"; rc.write_text("\n".join(lines)+"\n",encoding="utf-8")
    logpath=folder/"tor.log"
    with logpath.open("w",encoding="utf-8") as log:
        proc=subprocess.Popen([str(TOR),"-f",str(rc)],cwd=str(folder),stdout=log,stderr=subprocess.STDOUT,
                              creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        try:
            end=time.monotonic()+75
            state={}
            while time.monotonic()<end:
                if proc.poll() is not None: raise RuntimeError(f"Tor exited {proc.returncode}")
                if cookie.is_file() and "Bootstrapped 100%" in logpath.read_text(encoding="utf-8",errors="replace"):
                    cmds=["GETCONF UseBridges","GETINFO status/bootstrap-phase","GETINFO net/listeners/socks"]
                    state=control(cp,cookie,cmds)
                    if (f"UseBridges={int(mode=='bridge')}" in state[cmds[0]]
                        and "PROGRESS=100" in state[cmds[1]]
                        and f"127.0.0.1:{port}" in state[cmds[2]]):
                        break
                time.sleep(1)
            else: raise RuntimeError("Tor bootstrap/control verification failed within 75s")
            evidence={"verified":True,"use_bridges":mode=="bridge","socks":f"127.0.0.1:{port}","control":state}
            save(folder/"preflight.json",evidence)
            print(f"[{mode}] bootstrap 100%, UseBridges={int(mode=='bridge')}, SOCKS={port}",flush=True)
            yield port,evidence
        finally:
            if proc.poll() is None:
                try: control(cp,cookie,["SIGNAL SHUTDOWN"])
                except Exception: pass
                try: proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try: proc.wait(timeout=6)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

def historical():
    out={}
    for m in MODES:
        p=(ROOT/"results"/m/"TN3.json") if m=="direct" else (ROOT/"AUTO_RUN"/m/"TN3.json")
        if p.is_file():
            x=json.loads(p.read_text(encoding="utf-8-sig"))
            out[m]={"source":str(p.relative_to(ROOT)),"mean_s":x.get("mean_s",x.get("avg_s"))}
    return out

def dashboard(dest, summary, rows, events):
    esc=lambda s:html.escape(str(s))
    def table(headers, data):
        return "<table><thead><tr>"+"".join("<th>"+esc(x)+"</th>" for x in headers)+"</tr></thead><tbody>"+ "".join("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in r)+"</tr>" for r in data)+"</tbody></table>"
    modes=summary["modes"]
    result=table(["Mode","Route pre/post","Success","Mean (s)","Alerts","Historical mean (s)"],
      [[LABEL[m],str(v.get("pre_ok"))+" / "+str(v.get("post_ok")),f"{v['success']}/{v['attempts']}",v["mean_s"],v["alerts"],summary["historical"].get(m,{}).get("mean_s")] for m,v in modes.items()])
    alerts=table(["UTC","Mode","Severity","Code","Detail","Evidence"],[[e[k] for k in ("utc","mode","severity","code","detail","evidence")] for e in events])
    samples=table(["Mode","Group","Trial","HTTP","Seconds","IP (masked)","OK"],[[r["mode"],r["group"],r["trial"],r["http_status"],r["elapsed_s"],masked(r["ip"]),r["ok"]] for r in rows])
    content="""<!doctype html><html lang="vi"><meta charset="utf-8"><title>TN6 - Tor monitoring</title>
<style>body{font:15px system-ui;max-width:1100px;margin:36px auto;padding:0 16px;color:#182637;background:#f5f7fb}h1{font-size:30px}table{border-collapse:collapse;width:100%;background:white;margin:12px 0 25px}th,td{padding:10px;text-align:left;border:1px solid #dce2ea;overflow-wrap:anywhere}th{background:#e8edf5}a{margin-right:16px;color:#164f97}.note{background:white;padding:14px;border-left:4px solid #496b9b}</style>
<h1>TN6 | Tor connection monitoring</h1><p class="note">Live data; route checks bracket the samples, not proof of each circuit. Alerts are operational indicators, not proof of an attack. Historical times are descriptive, not equivalent measurement conditions.</p>
<p><a href="samples.csv" download>Export CSV</a><a href="summary.json" download>Export JSON</a><a href="alerts.jsonl" download>Alerts</a><a href="SHA256SUMS.txt" download>SHA-256</a></p><h2>Comparison</h2>"""+result+"<h2>Alerts</h2>"+alerts+"<h2>Raw samples (IP masked)</h2>"+samples+"</html>"
    (dest/"dashboard.html").write_text(content,encoding="utf-8")

def finish(mon, selected, states):
    dest=mon.dest
    (dest/"raw.jsonl").touch(exist_ok=True); (dest/"alerts.jsonl").touch(exist_ok=True)
    fields=["utc","mode","group","trial","url","http_status","elapsed_s","ok","is_tor","ip","error"]
    with (dest/"samples.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(mon.rows)
    summary={"created_utc":utc(),"config":mon.cfg,"historical":historical(),"modes":{}}
    for m in selected:
        rr=[r for r in mon.rows if r["mode"]==m and r["group"]=="availability"]
        good=[r["elapsed_s"] for r in rr if r["ok"]]
        summary["modes"][m]={**states.get(m,{}),"attempts":len(rr),"success":len(good),
          "mean_s":round(statistics.mean(good),4) if good else None,
          "alerts":sum(e["mode"]==m for e in mon.events)}
    save(dest/"summary.json",summary)
    dashboard(dest,summary,mon.rows,mon.events)
    names=["config.json","raw.jsonl","alerts.jsonl","samples.csv","summary.json","dashboard.html"]
    names += [str(p.relative_to(dest)) for p in dest.glob("*/preflight.json")]
    (dest/"SHA256SUMS.txt").write_text("".join(hashlib.sha256((dest/n).read_bytes()).hexdigest()+"  "+n.replace("\\","/")+"\n" for n in names),encoding="ascii")
    print("Dashboard:",dest/"dashboard.html",flush=True)
    return summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=(*MODES,"all"),default="all")
    p.add_argument("--repeat",type=int,default=3)
    p.add_argument("--timeout",type=float,default=15)
    p.add_argument("--interval",type=float,default=2)
    p.add_argument("--slow",type=float,default=3)
    p.add_argument("--self-test",action="store_true")
    args=p.parse_args(); cfg=config(args)
    if args.self_test:
        assert CHECK in ALLOW and TARGET in ALLOW and "https://invalid.example/" not in ALLOW
        assert masked("1.2.3.4")=="1.2.3.xxx"
        assert free_ports()[0]!=0
        print("Self-test OK: bounds, allowlist, redaction, port allocation")
        return 0
    selected=MODES if args.mode=="all" else (args.mode,)
    dest=ROOT/"AUTO_RUN"/"TN6"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest.mkdir(parents=True); save(dest/"config.json",cfg)
    print(json.dumps(cfg,indent=2),flush=True)
    mon=Monitor(dest,cfg); states={}
    try:
        for mode in selected:
            st={"pre_ok":False,"post_ok":False}; states[mode]=st
            try:
                with isolated(mode,dest) as (port,evidence):
                    st["preflight"]=evidence
                    st["pre_ok"]=mon.request(mode,"route",CHECK,port,1)["ok"]
                    if not st["pre_ok"]: continue
                    streak=0
                    for i in range(1,cfg["repeat"]+1):
                        row=mon.request(mode,"availability",TARGET,port,i)
                        streak=0 if row["ok"] else streak+1
                        if streak>=cfg["max_failure_streak"]:
                            mon.event(mode,"FAILURE_STREAK","Stopped group after 2 consecutive failures","HIGH")
                            break
                    st["post_ok"]=mon.request(mode,"route",CHECK,port,2)["ok"]
            except Exception as exc:
                st["error"]=type(exc).__name__+": "+str(exc)
                mon.event(mode,"PREFLIGHT_FAILED",st["error"],"HIGH")
    finally:
        summary=finish(mon,selected,states)
    return 0 if all(v["pre_ok"] and v["post_ok"] and v["success"]==cfg["repeat"] for v in summary["modes"].values()) else 1

if __name__=="__main__":
    raise SystemExit(main())
