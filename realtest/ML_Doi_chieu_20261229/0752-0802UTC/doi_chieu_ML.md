# Đối chiếu kết quả ML ngày 29/12/2026

Đã đọc lại nhật ký trên NGFW-system lúc 08:36:26 UTC, sau khi hết thời gian nhận flow muộn của cả 10 phút. Hai cảnh báo ML của nguồn 192.0.2.1 vẫn thuộc W1 và W7. Không gửi lưu lượng mới, không sửa dịch vụ hay dữ liệu gốc.

## Hai phút HTTP

Đã chấm lại các flow lưu trong EVE của W1 và W6 bằng worker và model trên VM. Mỗi lần chấm dùng cả cửa sổ. Lần đối chứng giữ nguyên các flow và đặt cờ cảnh báo về false trên bản sao trong bộ nhớ.

| Cửa sổ UTC | Flow HTTP | Flow có cờ Suricata | Flow vượt ngưỡng ML | Điểm ML cao nhất | Khi bỏ cờ |
|---|---:|---:|---:|---:|---|
| W1 · 07:52 | 41 | 41 | 41 | 0,9997 | Điểm từng flow giữ nguyên |
| W6 · 07:57 | 13 | 13 | 0 | 0,8468 | Điểm từng flow giữ nguyên |

Mỗi phút có một cảnh báo curl ở chiều đi. Chiều trả lời còn có hai cảnh báo về máy chủ HTTP Python trên mỗi flow, mang SID 3300119 và 2034636. Worker ghép cảnh báo theo cảm biến và flow ID. Đếm cảnh báo chỉ ở chiều đi rồi chia cho số flow sẽ cho sai tỷ lệ flow có cờ.

Model `flow-behaviour-v1` dùng 42 đặc trưng hành vi. Danh sách cột thực tế không chứa cột `suri_*`. Ma trận đầu vào và điểm dự đoán giống nhau trong hai lần chấm. Vì vậy, có thể loại trừ giả thuyết cờ cảnh báo curl làm tăng điểm ML trong W1. Phép đối chứng này chưa xác định riêng đặc trưng hành vi nào gây báo nhầm.

[Kết quả chấm lại](benign_W1_W6_model_check.json) · [Đối chiếu bằng worker và SID hai chiều](benign_W1_W6_worker_check.json)

## Ba cửa sổ có dữ liệu đầu vào bị giới hạn

| Cửa sổ | Tổng flow EVE | Flow từ 192.0.2.1 | Worker nhận | Bị bỏ do giới hạn |
|---|---:|---:|---:|---:|
| W3 | 59.824 | 59.822 | 50.000 | 9.824 |
| W5 | 65.536 | 65.536 | 50.000 | 15.536 |
| W9 | 65.536 | 65.536 | 50.000 | 15.536 |

Tính theo thời điểm bắt đầu flow trong khoảng từ 07:52:00 đến trước 08:02:00 UTC. Giới hạn áp dụng cho toàn bộ flow trong một phút. Đối chiếu trên cả 10 phút cho 194.049 flow từ EVE, bằng 153.153 flow được nhận cộng 40.896 flow vượt giới hạn. Đây là số bản ghi phân tích, không thể dùng để suy ra số gói firewall chặn.

Trong ba phút trên, hệ thống có cảnh báo IPS nhưng không có cảnh báo ML. Chưa có căn cứ khẳng định chỉ riêng giới hạn bộ nhớ khiến ML bỏ sót. W7 có 3.079 flow tổng cộng, trong đó 3.076 flow từ nguồn đánh giá và 3.048 flow vượt ngưỡng ML. Worker gộp thành một cảnh báo và ghi điểm cao nhất.

[Đếm lại EVE và thống kê ML](ml_flow_audit_10_windows.json) · [Nhãn từ script](ground_truth.csv) · [Kết quả theo 10 phút](evaluation_results.txt)

## Giới hạn diễn giải

Kết quả TP = 1, FP = 1, TN = 5, FN = 3 dựa trên nhãn kịch bản. Cửa sổ được ghép bằng `ml.window_start`. Giờ phát cảnh báo `ml.emitted_at` có thể muộn hơn. Chỉ số phản ánh lần chạy của hệ thống với các giới hạn xử lý đang áp dụng. Chưa kiểm chứng độc lập nhãn bằng bản ghi phát lưu lượng của từng phút.
