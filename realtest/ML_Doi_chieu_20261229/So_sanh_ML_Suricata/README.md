# ML bổ sung được gì cho Suricata trên ba VM?

**Ngày 29/12/2026 · NGFW-system · Đánh giá hồi cứu trên log thực tế, dùng nhãn từ kịch bản**

Trong 8 phút có nhãn tấn công, Suricata phát cảnh báo ở 4 phút. ML phát cảnh báo ở 1 phút đã được Suricata phát hiện. Kết hợp hai nguồn theo điều kiện HOẶC giữ nguyên Recall ở 50% và tăng số phút báo nhầm từ 6 lên 9 trên 12 phút có nhãn hợp lệ. Mẫu này chưa cho thấy lợi ích phát hiện bổ sung của ML.

## Kết quả ghép cặp

Mỗi dòng dữ liệu tương ứng một IP nguồn trong một phút UTC. Cả ba phương án dùng cùng các cửa sổ. Cột kết hợp được tính lại từ cảnh báo đã lưu. Đây là phép so sánh khả năng phát cảnh báo, không đo quyết định chặn của Risk Engine.

| Phương án | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Suricata | 4 | 6 | 6 | 4 | 50% | 40% | 50% | 44,44% | 50% |
| ML | 1 | 4 | 8 | 7 | 45% | 20% | 12,50% | 15,38% | 33,33% |
| Suricata HOẶC ML | 4 | 9 | 3 | 4 | 35% | 30,77% | 50% | 38,10% | 75% |

| Nhãn kịch bản | Cả hai báo | Chỉ Suricata | Chỉ ML | Cả hai im lặng |
|---|---:|---:|---:|---:|
| Tấn công | 1 | 3 | **0** | 4 |
| Hợp lệ | 1 | 5 | **3** | 3 |

## Vì sao hai lần đo khác nhau?

- **V1, 07:52–08:02 UTC.** Suricata có cảnh báo liên quan đến áp lực TCP hoặc UDP ở cả 4 phút mang nhãn tấn công. ML báo ở W7, đồng thời với Suricata. Trong 6 phút HTTP, các cảnh báo về máy chủ Python ở chiều trả lời cũng được gắn vào flow gốc. Vì vậy, theo tiêu chí có bất kỳ cảnh báo đủ điều kiện nào, cả 6 phút đều tính là FP. Các sự kiện thông tin về HTTP không phải là 6 lần Suricata kết luận có DoS. Worker ML bỏ qua 40.896 bản ghi do giới hạn đầu vào.
- **V2, 09:01–09:11 UTC.** IPS ghi nhận flow từ IP nguồn trong cả 10 phút, có 30 mẫu thống kê mỗi phút. Bộ đếm cảnh báo IPS giữ nguyên ở 206. Bộ đếm cảnh báo bị hạn chế tăng, song đây là số tổng của cảm biến, không đủ để xác định từng SID hoặc IP. Không tính các lượt này là cảnh báo đã phát. ML báo thêm W1, W4 và W10, cả ba đều là HTTP nhẹ theo kịch bản. Worker không ghi nhận thêm flow vượt giới hạn.

## Phương pháp và giới hạn

1. Dùng hai tệp nhãn [V1](../0752-0802UTC/ground_truth.csv) và [V2](../0901-0911UTC_v2/ground_truth_v2.csv). Nguồn là `192.0.2.1`. Tất cả các flow có nguồn này trong mẫu đều đi đến `192.168.10.10`. Mốc cuối mỗi khoảng được loại trừ.
2. Ghép cảnh báo với flow qua cảm biến và `flow_id`. Dùng chiều khởi tạo và phút bắt đầu flow, kể cả khi cảnh báo thuộc chiều trả lời. Áp dụng tiêu chí `is_threat` của [score_eve.py](https://github.com/huyvinh0605/NGFW/blob/2898f302d55cdfe72a8ec55c79c76725316fcd21/ml/flow/score_eve.py#L31). Bao gồm cả những cảnh báo HTTP được hàm này chấp nhận. Không giới hạn riêng chữ ký DoS. Các flow của cặp máy đều được ghi ở IPS.
3. Ghép ML qua IP nguồn và `ml.window_start` của [V1](../0752-0802UTC/ml_snapshot_check.json) và [V2](../0901-0911UTC_v2/ml_snapshot.json). Kiểm tra worker đã chấm từng phút. Mỗi cảm biến đóng góp tối đa một dự đoán dương tính trong mỗi phút. Kết quả kết hợp dương tính nếu ít nhất một bên báo.
4. Gộp số đếm của hai lượt trước khi tính các chỉ số. Precision không xác định khi không có dự đoán dương tính. Cả hai lần đo dùng cùng loại kịch bản, chỉ có một nguồn và chưa có đối chứng độc lập cho từng nhãn. Không có ca Port Scan trong 20 phút này. Kết quả phản ánh các cảnh báo quan sát được trên hệ thống, chưa đủ để suy rộng sang mọi môi trường.

Để kiểm chứng lợi ích của ML ở đợt tiếp theo, cần ấn định tiêu chí cảnh báo trước khi xem kết quả, dùng mẫu mới với nhãn độc lập và báo cáo đồng thời số phút phát hiện thêm và số phút báo nhầm thêm. Nếu Suricata đã đạt Recall 100% trong một lượt, phép HOẶC không còn khả năng tăng Recall của lượt đó.

## Tệp kiểm chứng

[Dữ liệu từng phút](windows.csv) · [Chỉ số từng lượt và gộp](metrics.csv) · [Tổng hợp từ EVE](eve_aggregates.json) · [Mã tính lại](compare.py) · [SHA-256 đầu vào](inputs.sha256)

Chạy `python compare.py` trong thư mục này để tính lại từ các tệp đã lưu. Tệp tổng hợp chứa số liệu theo phút và các nhóm chữ ký đã đối chiếu, không chứa gói tin gốc. Việc kiểm tra lại liên kết từng flow cần nhật ký EVE gốc trên VM. Phân tích này đã được tự kiểm tra, chưa có đánh giá độc lập.
