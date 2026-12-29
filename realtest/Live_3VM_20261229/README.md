# ENEL · Kiểm chứng Live HTTP trên ba VM ngày 29/12/2026

[Mở bảng kết quả](Ket-qua-3-VM.xlsx) · [Hướng dẫn chạy](../LiveTraffic/README.md) · [Mở thư mục lượt chạy bằng CMD](../LiveTraffic/runs/run-20261229T072114Z/)

## Kết quả theo IP nguồn × phút

Hai lượt sau đồng bộ tạo 30 kết nối TCP riêng, trong đó 30 giao dịch nhận HTTP 200. Suricata IPS ghi 30 luồng khớp cổng nguồn và thời gian, có gói trả về. Cả 6 cửa sổ đều có chỉ dấu ML đã chấm điểm. Đơn vị đánh giá là 6 phút của một nguồn, nên không lấy 30 làm mẫu số FPR.

| Cảm biến | Phút BENIGN | TN | FP | FPR quan sát | Phút loại |
|---|---:|---:|---:|---:|---:|
| Flow ML | 6 | 6 | 0 | 0/6 | 3 |
| Suricata, gộp IDS và IPS | 6 | 6 | 0 | 0/6 | 3 |

Đây là phép thử HTTP hợp lệ trên một cặp VM. Mẫu ít và nhịp yêu cầu được lặp lại. Chưa có phút ATTACK được chứng minh độc lập. Vì vậy TP, FN, Recall, Precision, F1-score và Accuracy cho bài toán hai lớp được để NA. Không diễn giải 0/6 là cam kết FPR bằng 0 trên hệ thống thực. Tín hiệu ML xác nhận có hoạt động chấm theo phút, không cung cấp nhãn dự đoán độc lập trên từng gói.

| Khoảng đo UTC+7, không gồm mốc kết thúc | Client và kết quả | Nhật ký đối chiếu |
|---|---|---|
| 14:14–14:17 | Python. Đồng hồ VM thay đổi sau Resume. Loại cả [3 phút UNKNOWN](run-20261229T071310Z/report/minutes.csv) dù có phản hồi HTTP. | [Đường đi](evidence/control-path.csv) |
| 14:18–14:21 | Python. [3 phút BENIGN](run-20261229T071715Z/report/minutes.csv) sau khi đồng hồ ổn định. | [Đường đi](evidence/monday-path.csv) · [Đối chiếu IPS và ML](evidence/run-20261229T071715Z-coverage.csv) |
| 14:22–14:25 | CMD chạy curl trên WAN. [3 phút BENIGN](../LiveTraffic/runs/run-20261229T072114Z/report/minutes.csv). | [Nhật ký phát](../LiveTraffic/runs/run-20261229T072114Z/http.jsonl) · [Đường đi](../LiveTraffic/runs/run-20261229T072114Z/path-check.csv) · [Đối chiếu IPS và ML](evidence/run-20261229T072114Z-coverage.csv) |

Báo cáo chỉ lấy dữ liệu theo phút của ba lượt nêu trên. Hai lượt Python có bảng lịch sử riêng trong bộ thu cũ. Đã loại các dòng lịch sử, các nhãn do người vận hành khai báo trước đây và cả các phút trống giữa các lượt khỏi kết quả tổng hợp. Xem [cách xác minh](verify.py) và [kết quả riêng lượt CMD](../LiveTraffic/runs/run-20261229T072114Z/report/GroundTruth.xlsx).

## Bằng chứng đường đi

1. [Danh tính](../LiveTraffic/runs/run-20261229T072114Z/topology.json) khớp ba boot ID, IP, MAC và VMnet từ VMware với Linux. IP 192.0.2.1 thuộc wan-host và 192.168.10.10 thuộc lan-client. NGFW-system dùng 192.0.2.253 ở WAN và 192.168.10.253 ở LAN. Địa chỉ 192.168.100.253 dùng cho quản trị.
2. [Trước khi khôi phục](route-before.txt), NGFW chọn fw-lan và fw-wan. Đã dùng trình khôi phục tuyến sẵn có để nạp lại đúng hai tuyến /32 của VM trên bảng 10482. [Sau khôi phục](route-restored.txt), chiều đi ra ens37 và chiều về ra ens33. [Kiểm tra lại](evidence/check-final-topology.json) xác nhận cả hai tuyến. Không thay đổi luật firewall.
3. [WAN](../LiveTraffic/runs/run-20261229T072114Z/wan.pcap) và [LAN](../LiveTraffic/runs/run-20261229T072114Z/lan.pcap) chỉ ghi 54 byte đầu mỗi SYN phù hợp. Mỗi cặp đối chiếu có cùng cổng, số thứ tự TCP và TTL giảm một bước. MAC hai chặng khớp với đúng card của NGFW. Bằng chứng chiều về đến từ [bản ghi IPS](evidence/run-20261229T072114Z-flows.json) và phản hồi HTTP của curl. Hai file PCAP chỉ ghi chiều đi.
4. Mỗi cửa sổ chỉ nhận nhãn khi có đủ bằng chứng nguồn. Nhịp gửi [tham khảo CIC-IDS2017](../LiveTraffic/README.md#nguồn-nhịp-gửi). Đã chờ thêm 180 giây cho sự kiện ML. Các quyết định được đánh giá theo cảnh báo quan sát được và tình trạng cảm biến, không dùng đầu ra ML làm nhãn.
5. Bộ kiểm thử cục bộ đạt [42 ca của bộ thu](evidence/GroundTruth-tests.txt) và [10 ca của bộ điều phối](evidence/LiveTraffic-tests.txt). Sau khi chạy CMD, phần đối chiếu tuyến được siết lại để so khớp nguyên địa chỉ và số bảng. Đã chạy lại phần kiểm tra trên ba VM thật và kiểm tra ngoại tuyến với cả hai trường hợp gần trùng.

## Tình trạng sau đo

[WAN](after-wan.txt) và [LAN](after-lan.txt) báo ổ gốc 100%. Kết quả lưu trên Windows và không xóa dữ liệu VM. Dịch vụ HTTP tạm trên LAN đã đóng. [NGFW-system](after-fw.txt) giữ nguyên tiến trình Engine, API, IPS và ML. Giữ cả ba VM chạy vì LAN có [dịch vụ HTTP riêng](evidence/lan-listener.txt) khởi động sau khi đo. Theo yêu cầu tiếp theo, đã dọn riêng cache APT và AppStream trên LAN, [còn khoảng 350 MiB](evidence/lan-disk-final.txt). Hai gói liên quan đến nhân 6.8.0-155 vẫn chưa cấu hình xong do lần cập nhật trước bị đầy đĩa. Bảng kết quả có thể dựng lại trên máy Windows từ thư mục này bằng `python -B -X utf8 verify.py` khi Excel đã đóng.
