# TOR SENTINEL – Thực nghiệm 6

Giữ nhận diện giao diện, CSS và bố cục 5 tab của ZIP TN3_Tor_Sentinel_Visual (1).zip. Giao diện mới dùng backend TN6, không sử dụng logic so sánh Direct/Tor cũ. ZIP gốc không thay đổi. Tệp guard_app.original.txt là bản tham chiếu giao diện gốc, không phải entrypoint.

## Chạy trên Windows
- Nhấp đúp RUN_SENTINEL.cmd. Môi trường .venv và thư viện nằm trong thư mục dự án. Không cần Docker, không cần cài thêm vào Python chính.
- Mở http://127.0.0.1:8501. Nếu web đã chạy, dùng địa chỉ này trực tiếp, không khởi động thêm server trên cùng cổng.
- Chọn Direct, Tor Normal, Tor Bridge; cấu hình số lượt đo, timeout, khoảng nghỉ và ngưỡng cảnh báo; nhấn CHẠY SO SÁNH.
- Hai chế độ Tor dùng tiến trình riêng và DataDirectory riêng từ helper MANGUON/TN6_defense_alert.py, sử dụng Tor và lyrebird đã có của LTKB-Tor. Không thay đổi Tor Browser, proxy hệ thống hoặc Tor đang chạy của người dùng.
- Khi xác minh thất bại, nhóm đo bị bỏ qua; không chuyển sang Direct. Direct là đường đối chứng riêng do người dùng chủ động chọn.

## Đối chiếu TC01–TC12
| Mã | Chức năng |
|---|---|
| TC01 | Yêu cầu HTTPS, mã trạng thái và số lượt thành công |
| TC02 | Kiểm tra IP được trả về; che IP trên giao diện tổng quan |
| TC03 | Xác minh IsTor trước/sau nhóm, kiểm tra bootstrap và UseBridges cho Tor |
| TC04 | Cổng SOCKS thực tế, socks5h, trust_env=False; kiểm tra cấu hình, không phải phép đo rò DNS bằng PCAP |
| TC05 | Thời gian đến HTTP headers, ms; bao gồm TCP/TLS và xử lý máy chủ |
| TC06 | Thời gian nhận đầy đủ nội dung HTTP, giới hạn 64 KiB |
| TC07 | Tỷ lệ thành công và độ lệch chuẩn |
| TC08 | So sánh ba phương thức đã xác minh; PARTIAL nếu thiếu dữ liệu |
| TC09 | Lỗi proxy loopback có kiểm soát, không fallback |
| TC10 | Allowlist cố định, từ chối trước khi tạo session |
| TC11 | Cảnh báo phản hồi chậm, HTTP lỗi, sai tuyến và chuỗi lỗi; mẫu giả lập ghi riêng |
| TC12 | Kiểm tra SHA-256, phát hiện tệp thử bị sửa |

## Dữ liệu
Mỗi lượt chạy có thư mục riêng dưới results/. Gồm config.json, raw.jsonl, alerts.jsonl, tests.jsonl, summary.json, samples.csv, dashboard.html, SHA256SUMS.txt và bằng chứng Tor nếu có. Dashboard Streamlit đọc phiên đã hoàn thành và kiểm tra hash trước khi hiển thị. Tệp dữ liệu thô có IP công khai; chỉ chia sẻ bản đã xử lý nếu cần.

Tab Phòng thủ hiển thị sự kiện theo nguồn và mức độ. Tab Mô phỏng chạy TC09–TC12 cục bộ. Tab Lịch sử lọc theo mã TC/phương thức, kiểm tra hash và xuất JSON/CSV/Markdown/HTML. Live, controlled và synthetic được phân biệt. Không sử dụng cảnh báo để kết luận có tấn công. Các lượt thất bại được giữ nguyên.

## Kiểm thử
```powershell
.\.venv\Scripts\python.exe test_backend.py
.\.venv\Scripts\python.exe backend.py --mode all --repeat 3 --timeout 15 --interval 2 --slow 3
```
Các dependency của helper nằm trong project cha LTKB-Tor; không di chuyển riêng thư mục con nếu chưa chuẩn bị lại các dependency này. Dừng web bằng Ctrl+C trong terminal đã khởi chạy. Server chỉ lắng nghe loopback; không triển khai công khai.

## Phạm vi
TC04 xác minh cấu hình SOCKS5h, không chứng minh không rò DNS. TC05 không phải RTT tầng mạng. Kiểm tra tuyến đầu/cuối nhóm không chứng minh từng circuit. SHA-256 chỉ kiểm tra tính toàn vẹn, không xác thực nguồn. Các lần đo tuần tự, mẫu nhỏ; Bridge bootstrap có thể thất bại do tình trạng mạng. Cảnh báo chỉ là tín hiệu vận hành.
