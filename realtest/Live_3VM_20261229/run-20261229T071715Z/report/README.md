# HTTP hợp lệ từ WAN đến LAN trên TCP/80

Nhãn BENIGN dựa vào cổng và thời gian kết nối của máy WAN khớp với PCAP. Xem số phản hồi HTTP trong Minutes. Bảng tham khảo chỉ TCP/80 theo nhãn người vận hành nằm trong thư mục operator-1011.

3 phút theo IP nguồn, gồm 0 ATTACK, 3 BENIGN và 0 UNKNOWN.

Mỗi bộ phát hiện tính tối đa một lần trong một phút UTC. Dấu — thể hiện chưa đủ lớp dữ liệu hoặc mẫu số bằng 0. Dòng current chỉ tính lượt này.

Dòng with_59_benign ghép thêm 59 phút đã kiểm tra trên TCP 5201, 18081, 18182 ngày 28/12/2026. FPR của tập gốc chỉ phản ánh các dịch vụ đó.

| Tập | Cảm biến | Loại | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|---|---|
| current | ML | 0 | — | 3 | 0 | — | — | — | — | — | 0,00% |
| current | Suricata | 0 | — | 3 | 0 | — | — | — | — | — | 0,00% |
| with_59_benign | ML | 0 | — | 56 | 6 | — | — | — | — | — | 9,68% |
| with_59_benign | Suricata | 0 | — | 60 | 2 | — | — | — | — | — | 3,23% |

Cột Loại đếm phút thiếu nhãn hoặc thiếu bằng chứng cảm biến. Chỉ so sánh trực tiếp khi hai bộ phát hiện có cùng tập phút đủ điều kiện.

[Excel](GroundTruth.xlsx) · [Từng phút](minutes.csv) · [Bảng ghép](combined.csv) · [Chỉ số CSV](metrics.csv) · [JSON](metrics.json)
