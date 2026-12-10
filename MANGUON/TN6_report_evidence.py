"""Capture genuine rendered dashboard panels and produce report sections from a completed run."""
import hashlib,json,sys
from pathlib import Path
from TN6_defense_alert import ROOT,MODES,LABEL
def main():
    run=sys.argv[1]
    if not run.replace("T","").replace("Z","").isdigit(): raise ValueError("invalid run ID")
    dest=ROOT/"AUTO_RUN"/"TN6_SPEC"/run
    summary=json.loads((dest/"summary.json").read_text(encoding="utf-8"))
    events=[json.loads(l) for l in (dest/"alerts.jsonl").read_text(encoding="utf-8").splitlines() if l]
    modes=summary["modes"]
    for line in (dest/"SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        h,n=line.split("  ",1)
        p=(dest/n).resolve()
        assert p.is_relative_to(dest.resolve()) and hashlib.sha256(p.read_bytes()).hexdigest()==h,n
    images=[]
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",headless=True,args=["--disable-background-networking","--no-first-run"])
            page=browser.new_page(viewport={"width":1280,"height":1000},device_scale_factor=1)
            page.route("**/*",lambda route: route.continue_() if route.request.url.startswith("file:") else route.abort())
            page.goto((dest/"dashboard.html").as_uri());page.wait_for_load_state("load")
            for selector,name in (("#overview","Hinh_3.10.png"),("#comparison","Hinh_3.11.png"),("#security","Hinh_3.12.png")):
                page.locator(selector).screenshot(path=str(dest/name))
                images.append(name)
            browser.close()
    except Exception as exc: print("Screenshot unavailable:",exc,flush=True)
    def fmt(x):
        if x is None: return "Chưa đo"
        return str(x).replace(".",",") if isinstance(x,float) else str(x)
    def cells(fn): return "| "+" | ".join(str(fn(modes.get(m,{}))) for m in MODES)+" |"
    def row(title,fn): return "| "+title+" "+cells(fn)
    def tstatus(tc):
        a=[x for x in summary["tests"] if x["tc"]==tc and x["mode"]=="controlled"]
        return a[-1]["status"] if a else "Chưa thực hiện"
    s=["# Nội dung cập nhật theo báo cáo tích hợp", "",
      "## 3.2.7. Thực nghiệm 6", "",
      "### a) Mục tiêu thực nghiệm", "",
      "Triển khai các ca TC01–TC12 theo Bảng 2.6, kiểm soát phạm vi truy cập, xác minh kết nối và cảnh báo các sai lệch kỹ thuật ở phía máy người dùng.", "",
      "### b) Môi trường thực nghiệm — Bảng 3.3", "",
      "| Thành phần | Cấu hình thực tế |","|---|---|",
      "| Hệ điều hành | Windows 11, build 26300 |","| Python | 3.13.1 |",
      "| Dịch vụ Tor | Tor 0.4.9.17; sử dụng binary của Tor Browser, không chạy qua giao diện trình duyệt |",
      "| Thư viện | Requests 2.32.3, PySocks 1.7.1 |",
      "| Dashboard | HTML/CSS/JavaScript và SVG cục bộ, không dùng framework |",
      "| Proxy SOCKS | "+ "; ".join(LABEL[m]+": "+str(v.get("socks") or "N/A") for m,v in modes.items())+" |",
      "| Bridge | obfs4/lyrebird khi UseBridges=1 và bootstrap được xác minh |",
      "| Địa chỉ kiểm tra | https://check.torproject.org/api/ip; https://example.com/ |","",
      "### c) Cấu trúc chương trình — Bảng 3.4","",
      "| Tệp thực tế | Vai trò |","|---|---|",
      "| MANGUON/TN6_spec_runner.py | Điều phối TC01–TC12, Safety, đo lường, cảnh báo, lưu trữ, SHA-256 |",
      "| MANGUON/TN6_defense_alert.py | Cấu hình, quản lý phiên Tor riêng, xác minh SOCKS và UseBridges |",
      "| MANGUON/TN6_spec_dashboard.py | Dashboard, biểu đồ SVG, lọc, xuất CSV/JSON |",
      "| MANGUON/TN6_test_alert.py | Kiểm thử logic ngoại tuyến |",
      "| MANGUON/TN6_report_evidence.py | Chụp Dashboard thật, tạo nội dung báo cáo từ dữ liệu |",
      "| AUTO_RUN/TN6_SPEC/"+run+"/ | Dữ liệu và bằng chứng lần chạy |","",
      "Các chức năng module tại Bảng 2.5 được tổ chức theo lớp/hàm trong các tệp trên; chưa tách thành từng module vật lý độc lập.","",
      "### d) Quy trình thực hiện","",
      "1. Kiểm tra Python, Requests, PySocks, Tor và lyrebird.",
      "2. Tạo cổng loopback còn trống, xác minh bootstrap, SOCKS listener và UseBridges qua ControlPort.",
      "3. Thiết lập allowlist hai URL, 3 lượt đo, timeout kết nối/đọc 15 giây, tối thiểu 2 giây giữa các yêu cầu và ngưỡng phản hồi chậm 3 giây.",
      "4. Chạy chương trình, kiểm tra cấu hình và hiển thị tham số.",
      "5. Lần lượt xác minh Direct, Tor Normal và Tor Bridge; không fallback.",
      "6. Thực hiện TC01–TC12; phân biệt dữ liệu live, kiểm thử cục bộ và dữ liệu mô phỏng.",
      "7. Lưu dữ liệu JSON/JSONL/CSV, log, bằng chứng ControlPort và SHA-256.",
      "8. Mở dashboard.html, xem biểu đồ, lọc dữ liệu, xuất CSV/JSON.",
      "9. Đối chiếu với TN1–TN5; ghi rõ giới hạn.","",
      "### e) Nội dung kiểm thử — Bảng 3.5","",
      "Giữ nguyên các nhóm và mã TC01–TC12 trong tài liệu. TC04 xác minh cấu hình proxy và socks5h, không đo DNS độc lập bằng PCAP. TC05 đo thời gian từ lúc gửi yêu cầu đến khi nhận headers HTTP (bao gồm kết nối, TLS và xử lý máy chủ); TC06 đo đến khi nhận đầy đủ tài nguyên HTTP, tối đa 64 KiB.","",
      "### f) Kết quả — Bảng 3.6","",
      "Mã lần chạy: "+run+". Các chỉ số được tính từ lượt tải tài nguyên thành công; thất bại được tính vào mẫu số của tỷ lệ thành công.","",
      "| Chỉ số | Direct | Tor Normal | Tor Bridge |","|---|---|---|---|",
      row("Kết nối thành công",lambda v:str(v.get("pre_ok"))+" / "+str(v.get("post_ok"))),
      row("IP công khai (che bớt)",lambda v:v.get("ip_before") or "Chưa đo"),
      row("Xác minh Tor",lambda v:"Đạt" if v.get("pre_ok") and v.get("post_ok") else "Chưa đạt"),
      row("Độ trễ phản hồi trung bình (ms)",lambda v:fmt(v.get("headers_mean_ms"))),
      row("Thời gian tải trung bình (s)",lambda v:fmt(v.get("load_mean_s"))),
      row("Tỷ lệ yêu cầu thành công (%)",lambda v:fmt(v.get("success_pct"))),
      row("Số lần đo thành công/tổng số",lambda v:f"{v.get('success',0)}/{v.get('attempts',0)}"),
      row("Độ lệch chuẩn thời gian tải (s)",lambda v:fmt(v.get("load_std_s"))),
      row("Số cảnh báo live",lambda v:v.get("alerts",0)),"",
      "#### Bảng 3.7. Kết quả TC09–TC12","",
      "| Mã | Kết quả thực tế | Đánh giá | Bằng chứng |","|---|---|---|---|",
      "| TC09 | Cổng SOCKS loopback không có dịch vụ lắng nghe; ngoại lệ kết nối, không fallback | "+tstatus("TC09")+" | alerts.jsonl, tests.jsonl |",
      "| TC10 | URL ngoài allowlist bị từ chối trước gửi | "+tstatus("TC10")+" | alerts.jsonl, tests.jsonl |",
      "| TC11 | Mẫu mô phỏng 4 s vượt ngưỡng 3 s; cảnh báo được ghi riêng | "+tstatus("TC11")+" | alerts.jsonl, tests.jsonl |",
      "| TC12 | Hash tệp không đổi trùng khớp; tệp thử bị thay đổi được phát hiện | "+tstatus("TC12")+" | integrity_test.json, SHA256SUMS.txt |","",
      "### g) Quan sát Dashboard và bằng chứng",""]
    for name,caption in (("Hinh_3.10.png","Hình 3.10. Tổng quan Dashboard"),("Hinh_3.11.png","Hình 3.11. Biểu đồ so sánh"),("Hinh_3.12.png","Hình 3.12. Security Monitoring")):
        s += ([f"![{caption}]({name})",""] if name in images else [caption+": Chưa chụp.",""])
    s += ["### h) Đánh giá thực nghiệm","",
      "Hệ thống ghi kết quả của từng ca, gồm cả lỗi, trạng thái chưa có dữ liệu và cảnh báo. TC09 dùng lỗi proxy thật trên loopback, TC10 chặn tại kiểm tra cấu hình, TC11 dùng dữ liệu mô phỏng riêng biệt và có thể ghi thêm cảnh báo từ dữ liệu live; TC12 kiểm tra một tệp thử thay đổi. Không sử dụng các ca mô phỏng làm mẫu hiệu năng.","",
      "## 3.3.11. Phân tích kết quả từ hệ thống kiểm thử tự động và giám sát an toàn","",
      "### a) Kết nối và xác minh Tor",""]
    for m,v in modes.items():
        s += [f"- {LABEL[m]}: xác minh trước/sau {v.get('pre_ok')}/{v.get('post_ok')}; IP trước {v.get('ip_before','Chưa đo')}; UseBridges={v.get('use_bridges','N/A')}; {v['success']}/{v['attempts']} tải thành công."]
    s += ["","### b) Hiệu năng và c) Tính ổn định",""]
    for m,v in modes.items(): s += [f"- {LABEL[m]}: độ trễ phản hồi {fmt(v.get('headers_mean_ms'))} ms; tải trung bình {fmt(v.get('load_mean_s'))} s; tỷ lệ thành công {fmt(v.get('success_pct'))}%; độ lệch chuẩn {fmt(v.get('load_std_s'))} s."]
    s += ["","Chỉ số phản hồi HTTP không phải RTT tầng mạng. Số mẫu nhỏ, đo tuần tự, không cố định circuit nên kết quả là thống kê mô tả.","",
      "### d) Kiểm soát an toàn và e) Phát hiện bất thường","",
      "TC09, TC10 và TC11 có kết quả tại Bảng 3.7. Các sự kiện kiểm thử cục bộ/mô phỏng tách khỏi cảnh báo live. Cảnh báo chậm hoặc lỗi kết nối chỉ thể hiện tình trạng kỹ thuật của lần đo.","",
      "### f) Tính toàn vẹn dữ liệu","",
      "TC12 đối chiếu tệp thử và kiểm tra lại mã băm các tệp kết quả trong SHA256SUMS.txt. Mã băm không xác thực nguồn gốc.","",
      "### g) Đối chiếu với các thực nghiệm trước","",
      "TN1 đối chiếu IsTor; TN3 có thời gian trung bình lịch sử 0,0992 s, 1,7230 s và 2,3741 s. TN6 sử dụng cùng tài nguyên nhưng khác thời điểm và cách đo; không gộp thành một tập mẫu. TN2, TN4 và TN5 cung cấp bằng chứng bổ trợ, TN6 không đo lại circuit, PCAP hay onion.","",
      "### h) Kết luận","",
      "Hệ thống đã thực hiện tự động các ca kiểm tra, áp dụng giới hạn an toàn và lưu dữ liệu có thể kiểm tra. Những chế độ chưa xác minh hoặc phép đo thất bại được giữ nguyên trong kết quả. Việc xác minh ở đầu/cuối nhóm không chứng minh circuit của từng request; TC04 chưa kiểm tra rò rỉ DNS độc lập.","",
      "## Phụ lục 4. Hệ thống lập trình kịch bản tự động","",
      "Lệnh chạy: \`python MANGUON/TN6_spec_runner.py --mode all --repeat 3 --timeout 15 --interval 2 --slow 3\`.","",
      "Mã nguồn theo Bảng 3.4. Dữ liệu: AUTO_RUN/TN6_SPEC/"+run+"/. Tệp kết quả chính: config.json, summary.json, raw.jsonl, alerts.jsonl, tests.jsonl, samples.csv, integrity_test.json, SHA256SUMS.txt, dashboard.html. Các ảnh minh chứng được tạo trực tiếp từ Dashboard của lần chạy."]
    report=dest/"TN6_NOI_DUNG_THEO_BAO_CAO.md";report.write_text("\n".join(s)+"\n",encoding="utf-8")
    files=images+[report.name]
    (dest/"EVIDENCE_SHA256.txt").write_text("".join(hashlib.sha256((dest/n).read_bytes()).hexdigest()+"  "+n+"\n" for n in files),encoding="ascii")
    print("Evidence:",files,flush=True)
if __name__=="__main__": main()
