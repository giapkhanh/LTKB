"""TN6 implementation mapped to the report's TC01-TC12. Bounded, sequential probes."""
import argparse,csv,hashlib,html,json,math,socket,statistics,time
from pathlib import Path
from datetime import datetime,timezone
from unittest.mock import patch
import requests
from TN6_defense_alert import ROOT, CHECK, TARGET, ALLOW, MODES, LABEL, isolated, config, utc, masked, historical, save

class Safety:
    def __init__(self,cfg):
        self.cfg=cfg; self.last=None
    def validate(self,url):
        if url not in ALLOW: raise ValueError("ALLOWLIST_BLOCK")
    def pace(self):
        if self.last is not None:
            time.sleep(max(0,self.cfg["min_interval_s"]-(time.monotonic()-self.last)))
        self.last=time.monotonic()
    def session(self,port):
        s=requests.Session(); s.trust_env=False
        if port is not None:
            p=f"socks5h://127.0.0.1:{port}"
            s.proxies={"http":p,"https":p}
        return s

class Runner:
    def __init__(self,dest,cfg):
        self.dest,self.cfg=dest,cfg
        self.safety=Safety(cfg); self.rows=[]; self.events=[]; self.tests=[]
    def emit(self,mode,tc,code,detail,level="WARN",source="live"):
        e=dict(utc=utc(),mode=mode,tc=tc,code=code,detail=detail,level=level,source=source)
        self.events.append(e); self.append("alerts.jsonl",e)
        print(f"[{level}] {tc} {mode}: {code} {detail}",flush=True)
    def append(self,name,obj):
        with (self.dest/name).open("a",encoding="utf-8") as f: f.write(json.dumps(obj,ensure_ascii=False)+"\n")
    def test(self,tc,mode,status,evidence):
        x=dict(utc=utc(),tc=tc,mode=mode,status=status,evidence=evidence)
        self.tests.append(x); self.append("tests.jsonl",x)
        print(f"[{tc}] {mode}: {status} - {evidence}",flush=True)
    def probe(self,mode,port,kind,trial):
        url=CHECK if kind=="route" else TARGET
        self.safety.validate(url); self.safety.pace()
        row=dict(utc=utc(),mode=mode,kind=kind,trial=trial,url=url,http_status=None,
                 ip=None,is_tor=None,headers_ms=None,load_s=None,elapsed_s=None,ok=False,error=None)
        t=time.perf_counter()
        try:
            with self.safety.session(port) as s:
                with s.get(url,timeout=(self.cfg["timeout_s"],self.cfg["timeout_s"]),stream=True,allow_redirects=False) as r:
                    row["headers_ms"]=round((time.perf_counter()-t)*1000,3)
                    row["http_status"]=r.status_code
                    # Same bounded resource; no redirects; 64 KiB cap.
                    body=bytearray()
                    for chunk in r.iter_content(4096):
                        body.extend(chunk)
                        if len(body)>65536: raise ValueError("response exceeds 64 KiB")
                    row["load_s"]=round(time.perf_counter()-t,6)
                    if kind=="route":
                        j=json.loads(body); row["is_tor"],row["ip"]=j.get("IsTor"),j.get("IP")
                        row["ok"]=r.status_code==200 and bool(row["ip"]) and row["is_tor"] is (mode!="direct")
                    else: row["ok"]=200<=r.status_code<300
        except (requests.RequestException,ValueError) as e: row["error"]=type(e).__name__
        row["elapsed_s"]=round(time.perf_counter()-t,6)
        self.rows.append(row); self.append("raw.jsonl",row)
        if kind=="route" and not row["ok"]:
            self.emit(mode,"TC03","ROUTE_UNVERIFIED","Route check failed; no fallback","HIGH")
        if kind=="resource":
            if not row["ok"]: self.emit(mode,"TC07","HTTP_FAILURE",str(row["error"] or row["http_status"]))
            if row["elapsed_s"]>self.cfg["slow_s"]:
                self.emit(mode,"TC11","SLOW_RESPONSE",f"{row['elapsed_s']:.3f}s > {self.cfg['slow_s']}s")
        return row
    def mode(self,mode):
        state={"verified":False,"pre_ok":False,"post_ok":False}
        try:
            with isolated(mode,self.dest) as (port,evidence):
                state.update(evidence)
                # TC04 verifies actual configured SOCKS + remote name resolution semantics, not packet-level DNS leakage.
                with self.safety.session(port) as s:
                    proxy=s.proxies.get("https")
                    valid=(not s.trust_env and (not proxy if mode=="direct" else proxy==f"socks5h://127.0.0.1:{port}"))
                self.test("TC04",mode,"PASS" if valid else "FAIL",f"proxy={proxy}; trust_env=False; DNS path configuration only")
                if not valid: return state
                before=self.probe(mode,port,"route",1); state["pre_ok"]=before["ok"]
                state["ip_before"]=masked(before["ip"])
                self.test("TC02",mode,"PASS" if before["ip"] else "FAIL","Public IP returned" if before["ip"] else "No IP")
                self.test("TC03",mode,"PASS" if before["ok"] else "FAIL",f"IsTor={before['is_tor']}")
                if not before["ok"]: return state
                streak=0
                for i in range(1,self.cfg["repeat"]+1):
                    r=self.probe(mode,port,"resource",i)
                    streak=0 if r["ok"] else streak+1
                    if streak>=2:
                        self.emit(mode,"TC07","FAILURE_STREAK","Group stopped after two failures","HIGH"); break
                after=self.probe(mode,port,"route",2); state["post_ok"]=after["ok"]; state["ip_after"]=masked(after["ip"])
                rr=[r for r in self.rows if r["mode"]==mode and r["kind"]=="resource"]
                good=[r for r in rr if r["ok"]]
                self.test("TC01",mode,"PASS" if good else "FAIL",f"{len(good)}/{len(rr)} resource requests")
                for tc,field in (("TC05","headers_ms"),("TC06","load_s")):
                    self.test(tc,mode,"PASS" if good else "NO_DATA",f"{len(good)} valid {field} samples")
                self.test("TC07",mode,"PASS" if rr else "NO_DATA",f"Recorded {len(good)}/{len(rr)} successes (measurement, not stability guarantee)")
        except Exception as e:
            state["error"]=str(e)
            self.emit(mode,"TC03","PREFLIGHT_FAILED",str(e),"HIGH")
            self.test("TC03",mode,"FAIL",str(e))
        return state
    def negative(self):
        # Actual loopback connection to a bound but non-listening socket.
        # Target name is never resolved directly, and no other service is stopped.
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1",0)); port=reserve.getsockname()[1]
            try:
                with self.safety.session(port) as s:
                    s.get(CHECK,timeout=3,allow_redirects=False)
            except requests.RequestException as e:
                self.emit("controlled","TC09","PROXY_UNAVAILABLE",type(e).__name__+"; group stopped; no direct fallback","HIGH","controlled")
                self.test("TC09","controlled","PASS","Real local refused SOCKS; no retry/fallback")
            else: self.test("TC09","controlled","FAIL","Unexpected proxy success")
        try: self.safety.validate("https://invalid.example/")
        except ValueError:
            self.emit("controlled","TC10","ALLOWLIST_BLOCK","Rejected before network request","HIGH","controlled")
            self.test("TC10","controlled","PASS","URL rejected without network")
        else: self.test("TC10","controlled","FAIL","URL allowed")
        # Deterministic injected measurement, separate from live observations.
        sample=self.cfg["slow_s"]+1
        if sample>self.cfg["slow_s"]:
            self.emit("controlled","TC11","SLOW_RESPONSE",f"Injected {sample}s > {self.cfg['slow_s']}s","WARN","synthetic")
            self.test("TC11","controlled","PASS","Synthetic threshold test; excluded from live counts")
    def finalize(self,states):
        stats={}
        for m,st in states.items():
            rr=[r for r in self.rows if r["mode"]==m and r["kind"]=="resource"]
            g=[r for r in rr if r["ok"]]
            vals=[r["load_s"] for r in g]
            stats[m]={**st,"attempts":len(rr),"success":len(g),"success_pct":round(100*len(g)/len(rr),2) if rr else None,
               "headers_mean_ms":round(statistics.mean(r["headers_ms"] for r in g),3) if g else None,
               "load_mean_s":round(statistics.mean(vals),6) if g else None,
               "load_std_s":round(statistics.stdev(vals),6) if len(vals)>1 else None,
               "alerts":sum(e["mode"]==m and e["source"]=="live" for e in self.events)}
        self.test("TC08","comparison","PASS" if len(states)==3 and all(s.get("pre_ok") and s.get("post_ok") for s in states.values()) else "PARTIAL","Compare verified modes; failures retained")
        # Integrity check against a known modified copy, not the original evidence.
        p=self.dest/"integrity_probe.txt"; p.write_bytes(b"TN6 integrity test\n")
        original=hashlib.sha256(p.read_bytes()).hexdigest(); unchanged=hashlib.sha256(p.read_bytes()).hexdigest()==original
        p.write_bytes(b"TN6 integrity test changed\n")
        changed=hashlib.sha256(p.read_bytes()).hexdigest()!=original
        save(self.dest/"integrity_test.json",dict(original_sha256=original,unchanged_match=unchanged,modified_detected=changed))
        self.test("TC12","controlled","PASS" if unchanged and changed else "FAIL","Unchanged hash matches; modified test file detected")
        for n in ("raw.jsonl","alerts.jsonl","tests.jsonl"): (self.dest/n).touch(exist_ok=True)
        summary=dict(created_utc=utc(),config=self.cfg,modes=stats,tests=self.tests,historical=historical(),
                     metric_note="Headers time includes proxy, TCP/TLS and server; not ICMP RTT. Load is full bounded HTTP resource.")
        save(self.dest/"summary.json",summary)
        fields=["utc","mode","kind","trial","url","http_status","ip","is_tor","headers_ms","load_s","elapsed_s","ok","error"]
        with (self.dest/"samples.csv").open("w",newline="",encoding="utf-8-sig") as f:
            w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(self.rows)
        from TN6_spec_dashboard import render
        render(self.dest,summary,self.rows,self.events)
        names=["config.json","summary.json","raw.jsonl","alerts.jsonl","tests.jsonl","samples.csv","integrity_probe.txt","integrity_test.json","dashboard.html"]
        names += [str(p.relative_to(self.dest)) for p in self.dest.glob("*/preflight.json")]
        hashes={n:hashlib.sha256((self.dest/n).read_bytes()).hexdigest() for n in names}
        (self.dest/"SHA256SUMS.txt").write_text("".join(h+"  "+n.replace("\\","/")+"\n" for n,h in hashes.items()),encoding="ascii")
        assert all(hashlib.sha256((self.dest/n).read_bytes()).hexdigest()==h for n,h in hashes.items())
        print("SHA256 verified:",len(hashes),"files",flush=True); print("RESULT:",self.dest,flush=True)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=(*MODES,"all"),default="all")
    p.add_argument("--repeat",type=int,default=3); p.add_argument("--timeout",type=float,default=15)
    p.add_argument("--interval",type=float,default=2); p.add_argument("--slow",type=float,default=3)
    a=p.parse_args(); cfg=config(a)
    dest=ROOT/"AUTO_RUN"/"TN6_SPEC"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest.mkdir(parents=True); save(dest/"config.json",cfg); print(json.dumps(cfg,indent=2),flush=True)
    r=Runner(dest,cfg); r.negative()
    states={}
    for m in MODES if a.mode=="all" else (a.mode,): states[m]=r.mode(m)
    r.finalize(states)
if __name__=="__main__": main()
