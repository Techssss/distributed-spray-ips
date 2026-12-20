# IPS phát hiện password spraying phân tán

**Đề tài đăng ký** — Nghiên cứu cơ chế tấn công Brute-Force và xây dựng hệ thống ngăn chặn tự động IPS.

Web và API ghi nhận các sự kiện xác thực về cùng bộ phát hiện. Đồ thị nối IP với tài khoản đăng nhập sai, tìm nhóm IP có mục tiêu trùng nhau và đánh dấu những tài khoản trong cụm. Khi IPS bật và mật khẩu đúng cho tài khoản bị đánh dấu, hệ thống yêu cầu TOTP trước khi cấp phiên. Trang Hồ sơ nội bộ dùng dữ liệu mẫu.

## Demo trên Render

Chọn **New → Static Site** và kết nối nhánh `main`. Đặt Build Command là `python3 -B build_demo.py`, Publish Directory là `dist`. Hoặc dùng **New → Blueprint** với `render.yaml` trên cùng nhánh. Không cần đặt biến mật khẩu hay khóa TOTP.

Render chỉ phục vụ các tệp tĩnh trong `dist`. Mỗi lần build, Python chạy năm bộ dữ liệu tổng hợp với IPS bật và tắt. Trình duyệt phát lại mười kết quả đã tính sẵn. Không có đăng nhập thật hoặc nhật ký trực tiếp trên bản công khai.

Để xem trước trên máy, chạy `python -B build_demo.py` rồi `python -m http.server 8090 --bind 127.0.0.1 --directory dist` và mở [bản xem trước](http://127.0.0.1:8090).

## Chạy bản nền

Cần Python 3.11 trở lên. Chạy các lệnh từ thư mục repo. Dashboard dùng log tổng hợp có nhãn, với IP và thời gian mô phỏng. Kết quả xác thực trong dashboard đến từ cùng logic cấp phiên mà Web/API sử dụng.

```powershell
python -B dashboard.py --port 8080
```

Mở [dashboard](http://127.0.0.1:8080). Chọn **Spray phân tán**, bấm **Phát lại log**, rồi đổi công tắc IPS và phát lại để so sánh. Chọn **Đối chứng ít trùng mục tiêu** để kiểm tra đồ thị trên dữ liệu có cùng tổng số lượt sai theo IP và tài khoản. Ca một IP dùng để kiểm tra các bộ đếm ngưỡng.

## Giám sát Web/API trực tiếp

Để chạy cả hai cổng trong cùng tiến trình, đặt `IPS_LAB_PASSWORD` (12–256 ký tự, chỉ dùng cho lab) và tùy chọn `IPS_LAB_TOTP_SECRET` theo hướng dẫn bên dưới. Chạy lệnh sau thay cho hai máy chủ riêng.

```powershell
python -B dashboard.py --port 8080 --live-port 8000
```

Mở [dashboard](http://127.0.0.1:8080), chọn **Trực tiếp** rồi **Mở cổng đăng nhập**. Máy chủ chỉ lắng nghe trên loopback và luôn bật IPS cho luồng trực tiếp. Dashboard đọc trạng thái mỗi giây, hiển thị 60 giây gần nhất, tối đa 1.024 sự kiện và 512 lần sai cho đồ thị. Tổng lượt đăng nhập đếm mỗi lần kiểm tra mật khẩu một lần, kể cả khi cần thêm TOTP. Dữ liệu chỉ nằm trong bộ nhớ. Những người có quyền truy cập máy cục bộ cũng có thể xem nhật ký trên dashboard.

**Log mẫu** dùng một Lab riêng mỗi lần phát lại. Công tắc IPS chỉ tác động lên bản phát lại. Số lượt đăng nhập ở đây gồm các dòng JSONL và hai lần kiểm tra chính sách từ Web và API. Biểu đồ lượt sai và bảng bên dưới chỉ đếm các dòng JSONL. Một máy dùng loopback chỉ tạo một IP nguồn, nên dùng log mẫu để trình bày cụm nhiều IP. Bản Docker hiện chỉ chạy cổng Web/API độc lập.

## Demo đăng nhập có TOTP trên trình duyệt

Đặt mật khẩu và khóa Authenticator theo mục bên dưới trước khi bật máy chủ. Dừng tiến trình dashboard cũ nếu đang chiếm cổng. Chạy từ thư mục repo trên máy có Python 3.11 trở lên, không cần cài thêm thư viện.

```powershell
python -B dashboard.py --port 8080 --live-port 8000 --demo-fixture spray
```

1. Mở [dashboard](http://127.0.0.1:8080) ngay sau khi máy chủ sẵn sàng. Tab Trực tiếp ghi rõ số lượt sai từ log mẫu. Chỉ tùy chọn khởi động này nạp trước log vào bộ phát hiện của cổng đăng nhập.
2. Bấm **Mở cổng đăng nhập** và dùng `user01` với mật khẩu lab trong vòng 50 giây đầu. Log được đặt theo khoảng cách thời gian của file và tự rời cửa sổ 60 giây. Nếu cụm đã biến mất, dừng bằng Ctrl+C rồi khởi động lại.
3. Khi biểu mẫu TOTP hiện ra, mở [hồ sơ](http://127.0.0.1:8000/profile) trong tab khác của cùng trình duyệt và kiểm tra bị từ chối. Dùng cửa sổ riêng tư mới để tránh phiên cũ.
4. Nhập mã hợp lệ, xem hồ sơ `HS-01-06`, đăng xuất rồi mở lại hồ sơ. Đối chiếu các sự kiện trên dashboard. Chỉ các thao tác đăng nhập, xác minh, mở hồ sơ và đăng xuất vừa thực hiện là yêu cầu HTTP của người dùng.
5. Chạy lại với `--demo-fixture control` để đối chiếu. Các giá trị hỗ trợ gồm `spray`, `control`, `single`, `gateway` và `workstations`. Bỏ tùy chọn này để bắt đầu với nhật ký trống.

## Hợp đồng Web/API của cổng hồ sơ

- `GET /healthz` trả trạng thái máy chủ. `GET /` mở biểu mẫu Web. Trình duyệt gửi form đến `/web/login` và `/web/otp`.
- `POST /api/login` nhận đúng hai trường JSON `username`, `password`. Đăng nhập đúng trả 200 kèm token hoặc 202 kèm yêu cầu xác minh. Đầu vào sai cấu trúc trả 400, sai định dạng nội dung trả 415. Các trường lặp bị từ chối.
- `GET /api/me` dùng Bearer token. Sau khi xác thực, trường `profile` gồm `record_id`, `department`, `document` và có cùng nội dung mẫu với `/profile`. Truy cập thiếu phiên trả 401.
- `profile_allowed` và `profile_denied` ghi quyết định mở hồ sơ, kênh và IP kết nối. Không lưu token, mật khẩu hoặc mã TOTP. Khi chạy riêng, server in nhật ký JSON ra terminal. Khi chạy cùng dashboard, nhật ký nằm trong bộ nhớ của tiến trình.
- Bản lab sử dụng HTTP cục bộ. Không đưa máy chủ hồ sơ hoặc nhật ký trực tiếp ra Internet. Có thể chạy lại trên Linux bằng `python3` thay cho `python` và dùng `export` để đặt biến môi trường tại máy đó.

## Cách đọc cảnh báo

Hai IP được nối trong đồ thị chiếu nếu cùng nhắm ít nhất hai tài khoản phân biệt. Một thành phần liên thông phải có ít nhất ba IP và ba tài khoản được ít nhất hai IP trong cụm cùng nhắm tới. Chỉ các tài khoản đó cần TOTP khi đăng nhập đúng mật khẩu. Hai bộ đếm ngưỡng 5 dùng để đối chiếu.

Điểm xếp hạng do nhóm đặt thử, chưa hiệu chỉnh theo dữ liệu thực. Mỗi IP và mỗi tài khoản rủi ro đóng góp 8 điểm, tối đa 40 điểm mỗi nhóm. Mỗi cặp IP có liên kết thêm 2 điểm, tối đa 10. Cụm xuất hiện trên cả Web và API được thêm 10 điểm. Điểm tối đa là 100, không biểu thị xác suất và không quyết định cấp phiên.

| Log JSONL | Lượt sai | Đếm IP / tài khoản | Đồ thị khi bật IPS | Truy cập hồ sơ trước TOTP |
| --- | ---: | --- | --- | --- |
| distributed_spray | 21 | Không / Không | Lượt 8, +1,75 giây mô phỏng | 401 |
| control_disjoint | 21 | Không / Không | Không phát hiện cụm | 200 |
| single_source | 6 | Có / Có | Không phát hiện cụm | 200 |
| shared_gateway | 6 | Có / Không | Không phát hiện cụm | 200 |
| shared_workstations | 9 | Không / Không | Báo nhầm ở lượt 8, +7 giây | 401 |

## Chạy riêng Web/API

Để mở cổng Web/API riêng, dùng PowerShell khác. Thay mật khẩu ví dụ bằng mật khẩu dành riêng cho lab.

```powershell
$env:IPS_LAB_PASSWORD = 'replace-with-a-lab-password'
python -B server.py --ips on
```

Mở [cổng đăng nhập](http://127.0.0.1:8000), dùng tài khoản `user01` và mật khẩu vừa đặt. Có thể dùng `--port` để đổi cổng, hoặc `--host` để lắng nghe trên IP mạng riêng của máy ảo. Trong cấu hình `--ips off`, tầng TOTP theo rủi ro được tắt để làm đối chứng. Khởi động lại giữa các lượt vì phiên và cửa sổ phát hiện nằm trong bộ nhớ.

Để dùng Authenticator cho `user01`, tạo khóa Base32 bằng `python -c "import base64, secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())"`. Đặt `IPS_LAB_TOTP_SECRET` ở terminal chạy máy chủ và nhập cùng khóa vào Authenticator ở chế độ Time-based. Giữ khóa TOTP và mật khẩu trong môi trường cục bộ.

Nếu dùng Docker, đặt các biến môi trường trên cùng terminal trước khi chạy các lệnh sau. Cổng này được mở trên loopback của máy chạy Docker.

```powershell
docker build -t ips-final-project .
docker run --rm -p 127.0.0.1:8000:8000 -e IPS_LAB_PASSWORD -e IPS_LAB_TOTP_SECRET ips-final-project --ips on
```

## Chính sách TOTP và phiên

Khi IPS phát hiện tài khoản thuộc cụm rủi ro và mật khẩu đúng, máy chủ trả HTTP 202. Trình duyệt nhận biểu mẫu xác thực. API nhận `challenge_id` và `expires_in` tính bằng giây. Yêu cầu xác thực có hiệu lực 90 giây, chỉ dùng được từ cùng IP và cùng kênh. Chưa có phiên ở bước này.

| Kênh | Xác minh | Phiên sau khi xác minh | Đăng xuất |
| --- | --- | --- | --- |
| Web | Form `POST /web/otp` | Cookie HttpOnly, chuyển đến `/profile` | `POST /web/logout` |
| API | JSON `POST /auth/otp` với `challenge_id` và `code` dạng chuỗi | Dùng `session_token` làm Bearer token cho `/api/me` | `POST /api/logout` với Bearer token |

- Authenticator dùng SHA-1, 6 chữ số và chu kỳ 30 giây. Máy chủ chấp nhận chu kỳ hiện tại hoặc liền trước. Sau khi dùng thành công, chu kỳ đó và các chu kỳ cũ hơn đều bị từ chối trên cả hai kênh.
- Ba lần sai mã 6 số sẽ hủy yêu cầu. Sau 5 lần sai trong 60 giây trên cùng tài khoản, máy chủ trả 429 cho đến khi số lần sai trong cửa sổ giảm xuống dưới 5.
- Phiên hết hạn sau 300 giây hoặc khi đăng xuất. Máy chủ ghi `otp_denied` kèm `reason`, `otp_verified`, `session_issued`, `session_revoked` và `session_expired`. Sự kiện hết hạn phiên được ghi khi máy chủ dọn phiên ở yêu cầu tiếp theo có kiểm tra thời hạn.
- Lab chạy một tiến trình. Khởi động lại sẽ xóa phiên, bộ đếm chống dùng lại mã và giới hạn số lần sai. Nếu chưa đặt `IPS_LAB_TOTP_SECRET`, máy chủ tạo khóa ngẫu nhiên trong bộ nhớ. Cần đặt khóa trước khi chạy để dùng Authenticator cá nhân.

Chạy riêng bộ kiểm thử bằng `python -B -m unittest discover -s tests -p test_totp_policy.py -v`. Các ca HTTP dùng máy chủ loopback, nạp sự kiện tổng hợp vào detector và cố định thời gian để kiểm tra biên hết hạn.

## Kiểm tra và đo

Xem [bộ nghiệm thu của Trung Nghĩa](fixtures/README.md) để chạy 5 ca bằng `python -B -m fixtures.acceptance` và đọc kết quả HTTP cục bộ tách riêng khỏi log tổng hợp.

```powershell
python -B -m unittest discover -s tests -v
python -B benchmark.py
```

Các bài kiểm thử HTTP xác nhận Web/API cùng yêu cầu TOTP, `/profile` trả `401` trước khi có phiên, mã sai bị từ chối và mã đúng mở được hồ sơ. Benchmark xuất JSON cho cùng năm bộ log ở hai chế độ IPS. Bộ đếm IP/tài khoản chỉ cung cấp kết quả đối chiếu. Trường `simulated_alert_ms` đo trên đồng hồ của bộ dữ liệu. Nhóm cần ghi độ trễ thực và tỷ lệ báo nhầm từ một tập đánh giá riêng.

## Phân công và tích hợp

| Thành viên | Nhánh gợi ý | Phần bàn giao |
| --- | --- | --- |
| Nguyễn Đức Minh Nghĩa | `feature/detector` | Hoàn thiện `detector.py`, định nghĩa ngưỡng và lý do cảnh báo. Ghép cảnh báo thật vào dashboard và chạy tích hợp các PR. |
| Trần Trung Nghĩa | `feature/lab-fixtures` | Dựng mạng thử nghiệm và chuẩn bị dữ liệu xác thực tổng hợp có nhãn. Giữ riêng các ca một nguồn, nhiều nguồn và đối chứng. Bàn giao log mẫu có thể phát lại cùng kết quả kỳ vọng. |
| Nguyễn Thái Nguyên | `feature/evaluation` | Mở rộng `benchmark.py` và ma trận kiểm thử. Bàn giao kết quả trên tập riêng về phát hiện, thời gian cảnh báo, số phiên bị chặn và tỷ lệ người dùng hợp lệ bị yêu cầu TOTP. |
| Nguyễn Từ Anh Nguyên | `feature/totp-policy` | Hoàn thiện thời hạn TOTP, chống dùng lại và quản lý phiên. Kiểm tra cả Web và API, bao gồm mã đúng, mã sai, mã hết hạn và nhật ký quyết định. |
| Võ Nhật Nguyên | `feature/target-portal` | Dựng máy mục tiêu trên Kali VM với Windows qua Host-only, hoàn thiện form Web, API, hồ sơ giả và log xác thực. Bàn giao hướng dẫn chạy lại trên máy khác. |

1. **Chốt giao diện giữa các phần.** Nhật ký đăng nhập sai dùng `event`, `timestamp`, `ip`, `account`, `surface`. Cảnh báo kèm `sources`, `targets`, `surfaces`. IP lấy từ kết nối TCP. Log tránh ghi mật khẩu, OTP và token.
2. **Ghép máy chủ và IPS.** Kiểm tra kết nối Windows → Kali và IP trong log trước. Giữ đường desktop replay để kiểm tra detector nhanh. Tách dữ liệu đã chạy qua HTTP khỏi log tổng hợp trong báo cáo.
3. **Chạy nghiệm thu.** So sánh bật/tắt IPS trên cùng bộ log. Quay ba cảnh gồm đối chứng cấp phiên, giữ phiên để chờ TOTP và người dùng nhập mã hợp lệ. Công bố riêng các ca bỏ sót hoặc yêu cầu TOTP nhầm.

Mỗi thành viên tạo nhánh từ `main`, mở PR có cách chạy lại và kết quả test. Giữ phần phân công ở trên làm ranh giới để tránh sửa cùng một khối mã.
