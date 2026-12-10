"""Bounded TN6 engine for Sentinel. Writes only this project's results."""
import csv, hashlib, ipaddress, json, socket, statistics, sys, threading, time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
import requests

HOME=Path(__file__).resolve().parent
sys.path.insert(0,str(HOME.parent/"MANGUON"))
from TN6_defense_alert import isolated, historical
from TN6_spec_dashboard import render

CHECK="https://check.torproject.org/api/ip"
TARGET="https://example.com/"
ALLOW=frozenset((CHECK,TARGET))
MODES=("direct","tor","bridge")
LABEL={"direct":"Direct","tor":"Tor Normal","bridge":"Tor Bridge"}
LOCK=threading.Lock()
def utc(): return datetime.now(timezone.utc).isoformat()
def save(p,x): p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding="utf-8")
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def mask(ip):
    if not ip: return None
    try:
        a=ipaddress.ip_address(ip)
        return str(a).rsplit(".",1)[0]+".xxx" if a.version==4 else "(IPv6 masked)"
    except ValueError: return "(invalid IP)"

@dataclass(frozen=True)
class Config:
    repeat:int=3
    timeout:float=15
    interval:float=2
    slow:float=3
    def __post_init__(self):
        if not (1<=self.repeat<=5 and 3<=self.timeout<=30 and 1<=self.interval<=10 and .1<=self.slow<=self.timeout):
            raise ValueError("Invalid configuration bounds")
    def export(self):
        return dict(allowlist=sorted(ALLOW),repeat=self.repeat,timeout_s=self.timeout,min_interval_s=self.interval,slow_s=self.slow,max_failure_streak=2,redirects=False,concurrency=1,max_requests_per_mode=self.repeat+2)

def validate_url(url):
    if url not in ALLOW: raise ValueError("ALLOWLIST_BLOCK")
def new_session(port,mode):
    s=requests.Session(); s.trust_env=False
    if mode=="direct":
        if port is not None: s.close(); raise ValueError("Direct must not have proxy")
    else:
        if not isinstance(port,int) or not 1<=port<=65535: s.close(); raise ValueError("Verified loopback SOCKS port required")
        p=f"socks5h://127.0.0.1:{port}"; s.proxies={"http":p,"https":p}
    return s

class Run:
    def __init__(self,cfg,notify=None,base=None):
        self.cfg=cfg; self.notify=notify or (lambda x:None); self.rows=[];self.events=[];self.tests=[];self.states={};self.last=None
        self.dest=(base or HOME/"results")/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        self.dest.mkdir(parents=True); save(self.dest/"config.json",cfg.export())
    def append(self,name,x):
        with (self.dest/name).open("a",encoding="utf-8") as f: f.write(json.dumps(x,ensure_ascii=False)+"\n")
    def tell(self,x):
        print(x,flush=True); self.notify(x)
    def event(self,mode,tc,code,detail,level="WARN",source="live"):
        e=dict(utc=utc(),mode=mode,tc=tc,code=code,detail=detail,level=level,source=source)
        self.events.append(e);self.append("alerts.jsonl",e);self.tell(f"[{level}] {mode} {tc} {code}: {detail}")
    def test(self,tc,mode,status,evidence):
        t=dict(utc=utc(),tc=tc,mode=mode,status=status,evidence=evidence)
        self.tests.append(t);self.append("tests.jsonl",t);self.tell(f"[{tc}] {mode}: {status} - {evidence}")
    def pace(self):
        if self.last is not None: time.sleep(max(0,self.cfg.interval-(time.monotonic()-self.last)))
        self.last=time.monotonic()
    def slow_rule(self,mode,elapsed,source="live"):
        if elapsed>self.cfg.slow:
            self.event(mode,"TC11","SLOW_RESPONSE",f"{elapsed:.3f}s > {self.cfg.slow}s",source=source)
            return True
        return False
    def request(self,mode,port,url,kind,trial,source="live"):
        try: validate_url(url)
        except ValueError:
            self.event(mode,"TC10","ALLOWLIST_BLOCK","Rejected before connection","HIGH",source)
            raise
        self.pace()
        row=dict(utc=utc(),mode=mode,kind=kind,trial=trial,url=url,http_status=None,ip=None,is_tor=None,headers_ms=None,load_s=None,elapsed_s=None,ok=False,error=None,source=source)
        start=time.perf_counter()
        try:
            with new_session(port,mode) as s:
                with s.get(url,timeout=(self.cfg.timeout,self.cfg.timeout),allow_redirects=False,stream=True) as r:
                    row["headers_ms"]=round((time.perf_counter()-start)*1000,3)
                    row["http_status"]=r.status_code
                    body=bytearray()
                    for chunk in r.iter_content(4096):
                        body.extend(chunk)
                        if len(body)>65536: raise ValueError("response exceeds 64 KiB")
                    row["load_s"]=round(time.perf_counter()-start,6)
                    if kind=="route":
                        j=json.loads(body); row["is_tor"]=j.get("IsTor"); ip=j.get("IP")
                        try: row["ip"]=str(ipaddress.ip_address(ip))
                        except (ValueError,TypeError): pass
                        row["ok"]=r.status_code==200 and bool(row["ip"]) and row["is_tor"] is (mode!="direct")
                    else: row["ok"]=200<=r.status_code<300
        except (requests.RequestException,ValueError,TypeError,AttributeError) as e: row["error"]=type(e).__name__
        row["elapsed_s"]=round(time.perf_counter()-start,6)
        self.rows.append(row);self.append("raw.jsonl",row)
        if kind=="route" and not row["ok"]: self.event(mode,"TC03","ROUTE_UNVERIFIED","Route rejected; no fallback","HIGH",source)
        if kind=="resource":
            if not row["ok"]: self.event(mode,"TC07","HTTP_FAILURE",str(row["error"] or row["http_status"]),source=source)
            self.slow_rule(mode,row["elapsed_s"],source)
        self.tell(f"[{mode}] {kind} {trial}: {'OK' if row['ok'] else 'FAIL'} {row['elapsed_s']:.3f}s")
        return row
    def mode(self,mode):
        state=dict(verified=False,pre_ok=False,post_ok=False)
        self.states[mode]=state
        self.tell(f"Starting {LABEL[mode]}: verifying service and route")
        try:
            with isolated(mode,self.dest) as (port,evidence):
                state.update(evidence)
                state["verified"]=False
                with new_session(port,mode) as s:
                    expected=None if mode=="direct" else f"socks5h://127.0.0.1:{port}"
                    valid=not s.trust_env and s.proxies.get("https")==expected
                self.test("TC04",mode,"PASS" if valid else "FAIL",f"Proxy {expected}; trust_env=False; configuration only, not packet-level DNS proof")
                if not valid: return
                a=self.request(mode,port,CHECK,"route",1)
                state.update(pre_ok=a["ok"],ip_before=mask(a["ip"]),is_tor=a["is_tor"])
                self.test("TC02",mode,"PASS" if a["ip"] else "FAIL","Valid public IP syntax" if a["ip"] else "No IP")
                if not a["ok"]:
                    self.test("TC03",mode,"FAIL","Initial verification failed; resource group skipped")
                    return
                streak=0
                for i in range(1,self.cfg.repeat+1):
                    r=self.request(mode,port,TARGET,"resource",i)
                    streak=0 if r["ok"] else streak+1
                    if streak>=2:
                        self.event(mode,"TC07","FAILURE_STREAK","Stopped after two consecutive failures","HIGH");break
                b=self.request(mode,port,CHECK,"route",2)
                state.update(post_ok=b["ok"],ip_after=mask(b["ip"]),verified=a["ok"] and b["ok"])
                self.test("TC03",mode,"PASS" if state["verified"] else "FAIL","Pre/post route verified" if state["verified"] else "Postflight failed; samples retained but unverified")
                rr=[r for r in self.rows if r["mode"]==mode and r["kind"]=="resource" and r["source"]=="live"];good=[r for r in rr if r["ok"]]
                self.test("TC01",mode,"PASS" if len(good)==self.cfg.repeat else "FAIL",f"{len(good)}/{self.cfg.repeat} successful requests")
                for tc,metric in (("TC05","headers_ms"),("TC06","load_s")):
                    self.test(tc,mode,"PASS" if good else "NO_DATA",f"{len(good)} valid {metric} measurements")
                self.test("TC07",mode,"PASS" if rr else "NO_DATA",f"Statistics computed from {len(rr)} attempts; not a stability guarantee")
        except Exception as e:
            state["error"]=type(e).__name__
            self.event(mode,"TC03","PREFLIGHT_FAILED",type(e).__name__,"HIGH");self.test("TC03",mode,"FAIL","Service verification failed")
        finally:
            # Make skipped measurement cases explicit instead of silently omitting them.
            existing={t["tc"] for t in self.tests if t["mode"]==mode}
            for tc in ("TC01","TC02","TC03","TC04","TC05","TC06","TC07"):
                if tc not in existing: self.test(tc,mode,"SKIPPED","Prior verification failed")
    def faults(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1",0)); port=reserve.getsockname()[1]
            r=self.request("controlled",port,CHECK,"route",1,"controlled")
            blocked=not r["ok"]
            self.event("controlled","TC09","PROXY_UNAVAILABLE" if blocked else "UNEXPECTED_PROXY_RESPONSE",str(r["error"] or r["http_status"]),"HIGH","controlled")
            self.test("TC09","controlled","PASS" if blocked and r["error"] else "FAIL","Bound non-listening loopback SOCKS; no fallback")
        try: self.request("controlled",None,"https://invalid.example/","resource",1,"controlled")
        except ValueError: self.test("TC10","controlled","PASS","Allowlist blocked before session creation")
        else: self.test("TC10","controlled","FAIL","Unexpected acceptance")
        hit=self.slow_rule("controlled",self.cfg.slow+1,"synthetic")
        self.test("TC11","controlled","PASS" if hit else "FAIL","Synthetic threshold input; excluded from live metrics")
    def finalize(self,compare=True):
        if compare:
            ok=len(self.states)==3 and all(v["verified"] for v in self.states.values())
            self.test("TC08","comparison","PASS" if ok else "PARTIAL","Verified comparison across three modes" if ok else "Incomplete route verification or selected subset")
        p=self.dest/"integrity_probe.txt";p.write_bytes(b"TN6 original\n");h=digest(p);unchanged=digest(p)==h
        p.write_bytes(b"TN6 modified\n");changed=digest(p)!=h
        save(self.dest/"integrity_test.json",dict(original_sha256=h,unchanged_match=unchanged,modified_detected=changed))
        self.test("TC12","controlled","PASS" if unchanged and changed else "FAIL","Modified test copy detected")
        stats={}
        for mode,st in self.states.items():
            rr=[r for r in self.rows if r["mode"]==mode and r["kind"]=="resource" and r["source"]=="live"]
            g=[r for r in rr if r["ok"]];vals=[r["load_s"] for r in g]
            stats[mode]=dict(st,attempts=len(rr),success=len(g),success_pct=round(len(g)*100/len(rr),2) if rr else None,headers_mean_ms=round(statistics.mean(r["headers_ms"] for r in g),3) if g else None,load_mean_s=round(statistics.mean(vals),6) if g else None,load_std_s=round(statistics.stdev(vals),6) if len(vals)>1 else None,alerts=sum(e["source"]=="live" and e["mode"]==mode for e in self.events))
        for n in ("raw.jsonl","alerts.jsonl","tests.jsonl"): (self.dest/n).touch(exist_ok=True)
        summary=dict(created_utc=utc(),config=self.cfg.export(),modes=stats,tests=self.tests,historical=historical(),metric_note="HTTP headers time includes connection, TLS and server; not ICMP RTT. Full resource is bounded to 64 KiB.")
        save(self.dest/"summary.json",summary)
        fields=["utc","mode","kind","trial","url","http_status","ip","is_tor","headers_ms","load_s","elapsed_s","ok","error","source"]
        with (self.dest/"samples.csv").open("w",newline="",encoding="utf-8-sig") as f:
            w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(self.rows)
        # The legacy static exporter expects only live samples and known modes.
        render(self.dest,summary,[r for r in self.rows if r["source"]=="live"],self.events)
        names=["config.json","summary.json","raw.jsonl","alerts.jsonl","tests.jsonl","samples.csv","integrity_probe.txt","integrity_test.json","dashboard.html"]
        names.extend(str(p.relative_to(self.dest)).replace("\\","/") for pattern in ("*/preflight.json","*/tor.log") for p in self.dest.glob(pattern))
        (self.dest/"SHA256SUMS.txt").write_text("".join(digest(self.dest/n)+"  "+n+"\n" for n in names),encoding="ascii")
        self.tell(f"SHA-256: {len(verify_manifest(self.dest))} files verified")
        return self.dest
def verify_manifest(dest):
    dest=Path(dest).resolve();out={}
    for line in (dest/"SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        h,n=line.split("  ",1);p=(dest/n).resolve()
        out[n]=p.is_relative_to(dest) and p.is_file() and digest(p)==h
    if not out or not all(out.values()): raise ValueError("Integrity verification failed")
    return out
def execute(cfg,modes=MODES,notify=None,faults=True):
    if any(m not in MODES for m in modes) or len(set(modes))!=len(modes): raise ValueError("Invalid mode selection")
    if not LOCK.acquire(blocking=False): raise RuntimeError("Another run is active")
    try:
        r=Run(cfg,notify)
        if faults:r.faults()
        for mode in modes:r.mode(mode)
        return r.finalize(compare=bool(modes))
    finally: LOCK.release()
def load(dest):
    dest=Path(dest);verify_manifest(dest)
    def lines(n):return [json.loads(l) for l in (dest/n).read_text(encoding="utf-8").splitlines() if l]
    return json.loads((dest/"summary.json").read_text(encoding="utf-8")),lines("raw.jsonl"),lines("alerts.jsonl")
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--mode",choices=(*MODES,"all","faults"),default="all")
    p.add_argument("--repeat",type=int,default=3);p.add_argument("--timeout",type=float,default=15);p.add_argument("--interval",type=float,default=2);p.add_argument("--slow",type=float,default=3)
    a=p.parse_args();m=MODES if a.mode=="all" else () if a.mode=="faults" else (a.mode,)
    dest=execute(Config(a.repeat,a.timeout,a.interval,a.slow),m)
    print("RESULT",dest)
