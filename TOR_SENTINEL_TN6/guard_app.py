"""TOR SENTINEL: original visual identity, upgraded TN6 backend."""
from pathlib import Path
import json
import pandas as pd
import plotly.express as px
import streamlit as st
import backend as b

st.set_page_config(page_title="TOR SENTINEL | Network Security Lab",page_icon="🛡️",layout="wide",initial_sidebar_state="expanded")
import theme
theme.apply()
ROOT=Path(__file__).resolve().parent
st.markdown("""
<div class="hero"><div class="eyebrow">NETWORK SECURITY · EXPERIMENT 06</div>
<h1>TOR SENTINEL</h1><p>Trung tâm giám sát kết nối Tor, đánh giá hiệu năng và kiểm thử cơ chế phòng thủ rò rỉ IP bằng chính sách fail-closed.</p></div>
""",unsafe_allow_html=True)
with st.sidebar:
    st.markdown("<div class='eyebrow'>LAB CONFIGURATION</div>",unsafe_allow_html=True)
    st.markdown("## ⚙️ Cấu hình thực nghiệm")
    selected=st.multiselect("Phương thức kết nối",list(b.MODES),default=list(b.MODES),format_func=lambda m:b.LABEL[m])
    st.selectbox("URL HTTPS kiểm thử",[b.TARGET],disabled=True)
    repeat=st.slider("Số lượt đo / chế độ",1,5,3)
    timeout=st.slider("Timeout kết nối/đọc (giây)",3,30,15)
    interval=st.slider("Khoảng cách request (giây)",1,10,2)
    slow=st.slider("Ngưỡng phản hồi chậm (giây)",1.0,float(timeout),min(3.0,float(timeout)),step=.5)
    cfg=b.Config(repeat,timeout,interval,slow)
    st.divider()
    st.markdown("<span class='status status-green'>FAIL-CLOSED</span>",unsafe_allow_html=True)
    st.caption("Không fallback Direct. Normal và Bridge dùng Tor process riêng, SOCKS động và ControlPort có xác thực.")
    with st.expander("Allowlist và giới hạn"):
        st.json(cfg.export())
    st.caption("TOR SENTINEL · THỰC NGHIỆM 6")

def paths():
    return sorted([p for p in (ROOT/"results").iterdir() if p.is_dir() and (p/"SHA256SUMS.txt").is_file()],reverse=True)
def execute(modes,faults=True):
    status=st.status("Đang kiểm tra cấu hình và thực nghiệm…",expanded=True)
    log=[]
    place=status.empty()
    def update(msg):
        log.append(msg);place.code("\n".join(log[-16:]),language="text")
    try:
        dest=b.execute(cfg,tuple(modes),update,faults)
        st.session_state["pending_run_id"]=dest.name
        status.update(label="Đã lưu kết quả và kiểm tra SHA-256",state="complete")
        st.rerun()
    except Exception as exc:
        status.update(label="Thực nghiệm gặp lỗi",state="error")
        st.error(str(exc))

runs=paths()
if 'pending_run_id' in st.session_state:
    st.session_state['run_id']=st.session_state.pop('pending_run_id')
with st.sidebar:
    ids=[p.name for p in runs]
    if ids:
        if st.session_state.get("run_id") not in ids:
            preferred=ids[0]
            for candidate in runs:
                try:
                    data=json.loads((candidate/"summary.json").read_text(encoding="utf-8"))
                    if set(data["modes"])==set(b.MODES):
                        preferred=candidate.name;break
                except (ValueError,OSError,KeyError):pass
            st.session_state["run_id"]=preferred
        current=st.selectbox("Phiên kết quả",ids,key="run_id")
    else: current=None
summary=None;rows=[];events=[];dest=None
if current:
    dest=ROOT/"results"/current
    try: summary,rows,events=b.load(dest)
    except (ValueError,OSError) as exc: st.error(f"Không sử dụng dữ liệu: {exc}")
modes=summary["modes"] if summary else {}
live=[r for r in rows if r["source"]=="live"]
resources=[r for r in live if r["kind"]=="resource"]
live_alerts=[e for e in events if e["source"]=="live"]
def fmt(v,d=3):return "—" if v is None else f"{v:.{d}f}"
def frame(items):
    return pd.DataFrame(items)
def plot(fig):
    fig.update_layout(template="plotly_dark",paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(12,25,41,.65)",margin=dict(l=10,r=10,t=35,b=10))
    st.plotly_chart(fig,use_container_width=True)
def title(t,sub=""):
    # Only constant strings are passed here.
    st.markdown(f"<div class='section-title'>{t}</div><div class='section-sub'>{sub}</div>",unsafe_allow_html=True)
def overview_table():
    return [{"Phương thức":b.LABEL[m],"SOCKS":v.get("socks") or "—","UseBridges":v.get("use_bridges"),"IP (che bớt)":v.get("ip_before"),"IsTor":v.get("is_tor"),"Xác minh trước/sau":f"{v.get('pre_ok')} / {v.get('post_ok')}","Thành công":f"{v['success']}/{v['attempts']}","Cảnh báo live":v["alerts"]} for m,v in modes.items()]
def download(name,label,mime):
    if dest and (dest/name).is_file(): st.download_button(label,(dest/name).read_bytes(),file_name=name,mime=mime,key="download_"+name)

t_overview,t_compare,t_guard,t_sim,t_history=st.tabs(["◈  Tổng quan","⇄  So sánh Direct / Tor / Bridge","🛡️  Phòng thủ","⚠️  Mô phỏng sự cố","▤  Lịch sử & báo cáo"])
with t_overview:
    c1,c2,c3,c4=st.columns(4)
    tor_modes=[v for m,v in modes.items() if m!="direct"]
    c1.metric("TRẠNG THÁI TOR","VERIFIED" if tor_modes and all(v["verified"] for v in tor_modes) else "CHƯA XÁC MINH")
    c2.metric("SỰ KIỆN ĐÃ GHI",len(events))
    c3.metric("CẢNH BÁO LIVE",len(live_alerts))
    c4.metric("PHIÊN THỰC NGHIỆM",len(runs))
    title("Trạng thái hệ thống","Thông tin của phiên kết quả đã lưu; không biểu thị dịch vụ đang hoạt động ở thời điểm hiện tại.")
    if modes:st.dataframe(frame(overview_table()),hide_index=True,use_container_width=True)
    else:st.info("Chưa có dữ liệu live. Chọn phương thức và nhấn CHẠY SO SÁNH.")
    title("Quy trình xử lý")
    for col,tag,heading,desc,style in zip(st.columns(3),["01 · VERIFY","02 · MONITOR","03 · BLOCK"],["Xác minh tuyến Tor","Đo & giám sát","Chặn khi có lỗi"],["Bootstrap, UseBridges, SOCKS và IsTor.","Độ trễ, tải tài nguyên, tỷ lệ thành công.","Allowlist, rate limit, fail-closed."],["green","amber","red"]):
        col.markdown(f"<div class='panel'><span class='status status-{style}'>{tag}</span><h4>{heading}</h4><p class='small-muted'>{desc}</p></div>",unsafe_allow_html=True)
with t_compare:
    title("Phòng thực nghiệm hiệu năng","Direct, Tor Normal, Tor Bridge · TC01–TC08")
    st.warning("Direct là đường đối chứng chủ động. Tor không chuyển sang Direct khi xác minh thất bại.")
    st.json(cfg.export(),expanded=False)
    if st.button("▶  CHẠY SO SÁNH",type="primary",use_container_width=True,disabled=not selected):
        execute(selected,True)
    if modes:
        st.divider()
        for col,(m,v) in zip(st.columns(len(modes)),modes.items()):
            col.metric(b.LABEL[m]+" · tải trung bình",fmt(v.get("load_mean_s"))+" s",f"{v['success']}/{v['attempts']} thành công")
        st.dataframe(frame(overview_table()),use_container_width=True,hide_index=True)
        colors={"Direct":"#45d6e8","Tor Normal":"#ffbd59","Tor Bridge":"#b78aff"}
        stats=frame([{"Mode":b.LABEL[m],"Headers ms":v["headers_mean_ms"],"Load s":v["load_mean_s"],"Success %":v["success_pct"],"Std s":v["load_std_s"],"Alerts":v["alerts"]} for m,v in modes.items()])
        title("02 · Biểu đồ so sánh")
        left,right=st.columns(2)
        for panel,metric in ((left,"Headers ms"),(right,"Load s")):
            with panel:plot(px.bar(stats,x="Mode",y=metric,color="Mode",color_discrete_map=colors,title=metric))
        left,right=st.columns(2)
        with left:plot(px.bar(stats,x="Mode",y="Success %",color="Mode",color_discrete_map=colors,title="Tỷ lệ thành công",range_y=[0,100]))
        with right:plot(px.bar(stats,x="Mode",y="Alerts",color="Mode",color_discrete_map=colors,title="Cảnh báo live"))
        if resources:
            df=frame(resources);df["Mode"]=df["mode"].map(b.LABEL)
            # Failed trials retain their index; display missing times as gaps.
            df.loc[~df["ok"],"headers_ms"]=None
            df=df.sort_values(["mode","trial"])
            plot(px.line(df,x="trial",y="headers_ms",color="Mode",markers=True,color_discrete_map=colors,title="Độ trễ theo lượt (ms)"))
        title("03 · Dữ liệu chi tiết")
        st.dataframe(frame(resources),use_container_width=True,hide_index=True)
        st.dataframe(stats,use_container_width=True,hide_index=True)
        st.caption("Thời gian nhận headers không phải ICMP RTT. Thời gian tải đo toàn bộ tài nguyên; trung bình tính từ lượt thành công. Kiểm tra tuyến đầu/cuối nhóm không chứng minh từng circuit.")
        if any(not v["verified"] for v in modes.values()):st.warning("Có chế độ chưa xác minh đầy đủ; không diễn giải mẫu đó là Tor đã xác minh.")
with t_guard:
    title("Tor Guard · Security Monitoring","TC03, TC04, TC09–TC12 · kiểm soát ở lớp ứng dụng")
    st.info("Yêu cầu HTTPS chỉ đi qua SOCKS của Tor đã xác minh; URL ngoài allowlist bị chặn trước kết nối. Không phải firewall hoặc kill switch hệ điều hành.")
    st.json(cfg.export(),expanded=False)
    tor_selected=st.selectbox("Kiểm tra riêng chế độ Tor",["tor","bridge"],format_func=lambda m:b.LABEL[m])
    if st.button("🔎  XÁC MINH VÀ KIỂM TRA TOR",type="primary",use_container_width=True):
        execute([tor_selected],False)
    if modes:st.dataframe(frame(overview_table()),hide_index=True,use_container_width=True)
    title("Security Monitoring · Nhật ký cảnh báo")
    if events:
        sources=st.multiselect("Nguồn sự kiện",["live","controlled","synthetic"],default=["live","controlled","synthetic"])
        levels=st.multiselect("Mức cảnh báo",sorted({e["level"] for e in events}),default=sorted({e["level"] for e in events}))
        st.dataframe(frame([e for e in events if e["source"] in sources and e["level"] in levels]),use_container_width=True,hide_index=True)
    else:st.info("Chưa có cảnh báo.")
with t_sim:
    title("Fault Injection · Kiểm thử khả năng phòng thủ","Không tắt Tor Browser, không tác động relay hoặc dịch vụ khác.")
    for col,tag,desc in zip(st.columns(4),["TC09 · PROXY","TC10 · ALLOWLIST","TC11 · THRESHOLD","TC12 · SHA-256"],["Cổng loopback không lắng nghe.","Từ chối URL ngoài allowlist.","Mẫu thời gian giả lập vượt ngưỡng.","Thay đổi tệp thử, kiểm tra hash."]):
        col.markdown(f"<div class='panel'><span class='status status-amber'>{tag}</span><p>{desc}</p></div>",unsafe_allow_html=True)
    if st.button("CHẠY KIỂM THỬ PHÒNG THỦ",type="primary",use_container_width=True):execute([],True)
    if summary:
        ts=[x for x in summary["tests"] if x["tc"] in ("TC09","TC10","TC11","TC12") and x["mode"]=="controlled"]
        st.dataframe(frame(ts),use_container_width=True,hide_index=True)
    st.caption("TC11 mô phỏng được đánh dấu synthetic, tách khỏi số liệu live.")
with t_history:
    title("Lịch sử thực nghiệm & nhật ký an ninh","Dữ liệu chỉ lưu trong thư mục results của TOR_SENTINEL_TN6.")
    if summary:
        st.caption("Phiên đang xem: "+dest.name)
        test_ids=sorted({t["tc"] for t in summary["tests"]})
        choose=st.multiselect("Lọc mã TC",test_ids,default=test_ids)
        filter_mode=st.multiselect("Lọc chế độ",sorted({t["mode"] for t in summary["tests"]}),default=sorted({t["mode"] for t in summary["tests"]}))
        st.dataframe(frame([t for t in summary["tests"] if t["tc"] in choose and t["mode"] in filter_mode]),hide_index=True,use_container_width=True)
        st.markdown("**Dữ liệu thực nghiệm trước (chỉ dùng đối chiếu mô tả)**")
        st.json(summary.get("historical",{}),expanded=False)
        if st.button("KIỂM TRA SHA-256"):
            try:st.success(f"PASS {len(b.verify_manifest(dest))} tệp")
            except Exception as exc:st.error(str(exc))
        download("summary.json","⬇ Tải JSON","application/json")
        download("samples.csv","⬇ Tải CSV","text/csv")
        download("alerts.jsonl","⬇ Tải nhật ký cảnh báo","application/json")
        download("tests.jsonl","⬇ Tải nhật ký TC","application/json")
        download("SHA256SUMS.txt","⬇ Tải mã băm","text/plain")
        download("dashboard.html","⬇ Tải Dashboard HTML","text/html")
        md=["# TN6 – TOR SENTINEL",f"Phiên: {dest.name}","","| Phương thức | Headers ms | Load s | Thành công | Cảnh báo |","|---|---:|---:|---:|---:|"]
        for m,v in modes.items():md.append(f"| {b.LABEL[m]} | {fmt(v['headers_mean_ms'])} | {fmt(v['load_mean_s'])} | {v['success']}/{v['attempts']} | {v['alerts']} |")
        md+=["","TC01–TC12: xem tests.jsonl. Các lượt thất bại được giữ; kiểm thử synthetic không tính vào hiệu năng.","TC04 kiểm tra cấu hình proxy, không chứng minh không rò rỉ DNS. SHA-256 kiểm tra toàn vẹn, không xác thực nguồn."]
        st.download_button("⬇ Tải báo cáo Markdown","\n".join(md),file_name="TN6_report.md",mime="text/markdown")
    else:st.info("Chưa có phiên kết quả đã xác minh.")
st.divider()
st.markdown("<div style='text-align:center;color:#7187a3;font:11px monospace;letter-spacing:1.4px'>TOR SENTINEL · EDUCATIONAL NETWORK SECURITY LAB · FAIL-CLOSED BY DESIGN</div>",unsafe_allow_html=True)
