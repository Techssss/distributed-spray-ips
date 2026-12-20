# Nghiệm thu dữ liệu và phản ứng IPS

Phần bàn giao của Trần Trung Nghĩa gồm 5 bộ log JSONL, nhãn tình huống, kết quả kỳ vọng và bài kiểm tra HTTP cục bộ. Chạy từ thư mục gốc với Python 3.11 trở lên.

```powershell
python -B -m unittest discover -s tests -p test_lab_fixtures.py -v
python -B -m fixtures.acceptance
```

Báo cáo được ghi vào `results/lab-acceptance.json` khi mọi ca khớp với kỳ vọng. Chỉ sử dụng báo cáo sau khi lệnh kết thúc thành công. Dashboard vẫn dùng ba kịch bản ban đầu. Hai ca bổ sung dành riêng cho nghiệm thu.

## Dữ liệu và phép đo

Mỗi dòng cần đúng năm trường `event`, `timestamp`, `ip`, `account`, `surface`. Chỉ nhận sự kiện `login_failed`, thời gian ISO có múi giờ theo thứ tự không giảm, IP tài liệu 192.0.2.1–254, tài khoản giả user01–user07 và kênh web hoặc api. Dữ liệu không chứa mật khẩu, mã TOTP hay token.

- `synthetic` ghi kết quả đưa các sự kiện vào detector trong bộ nhớ. Đồng hồ chạy theo thời gian của file và dừng ở dòng cuối trong lúc kiểm tra HTTP. Thời gian phát hiện tính từ dòng đầu đến cảnh báo đầu tiên.
- `loopback_http` ghi mã HTTP từ Web và API trên máy chủ tạm tại 127.0.0.1. Mỗi ca tạo một Lab độc lập. Hai yêu cầu đăng nhập dùng đúng mật khẩu ngẫu nhiên của user01. Nếu có yêu cầu TOTP, kiểm tra hồ sơ API trước và sau khi xác minh mã hợp lệ. Trường sau TOTP bằng null nếu hệ thống cấp phiên ngay.
- Các IP trong file không phát sinh kết nối mạng. Phép thử này xác nhận chính sách cấp phiên trong lab. Độ trễ mạng, tải máy chủ và khả năng nhận diện IP thực từ nhiều máy nằm ngoài phép đo.

## Kết quả kỳ vọng khi bật IPS

| Tình huống | Lượt sai | Báo theo IP / tài khoản | Đồ thị | Web và API | Hồ sơ API |
| --- | ---: | --- | --- | ---: | --- |
| Một nguồn, một tài khoản | 6 | Có / Có | Không | 200 | 200 |
| Phân tán | 21 | Không / Không | Lượt 8, +1,75 giây | 202 | 401 → 200 |
| Đối chứng ít trùng mục tiêu | 21 | Không / Không | Không | 200 | 200 |
| Sáu người dùng chung IP, mỗi người nhập sai một lần | 6 | Có / Không | Không | 200 | 200 |
| Ba máy dùng chung, ba tài khoản hợp lệ | 9 | Không / Không | Lượt 8, +7 giây | 202 | 401 → 200 |

## Cách trình bày trước lớp

1. So sánh `distributed_spray` và `control_disjoint`. Hai tập có cùng số lượt sai theo từng IP và tài khoản. Khác biệt nằm ở mối liên hệ giữa hai phía.
2. Đối chiếu HTTP 202 với 401 ở hồ sơ và 200 sau TOTP. Mật khẩu đúng chưa đủ để nhận phiên khi tài khoản bị đánh dấu.
3. Chỉ ra hai ca báo nhầm theo giả định của dữ liệu. Với `shared_gateway`, bộ đếm IP báo động. Với `shared_workstations`, đồ thị yêu cầu thêm TOTP dù người dùng được gắn nhãn hợp lệ. Một lần báo nhầm trong ca kiểm thử có chủ đích không đại diện cho tỷ lệ ngoài thực tế.

Nhãn trong `expected_outcomes.json` mô tả tình huống giả định. Các trường kỳ vọng mô tả hành vi hiện hành của chương trình. Bài kiểm tra có thể đạt ngay cả khi tình huống hợp lệ sinh cảnh báo nhầm.
