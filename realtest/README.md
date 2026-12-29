# NGFW · Kết quả đo trên ba máy ảo ngày 29/12/2026

Đường truyền trong lab đi từ WAN `192.0.2.1` qua NGFW-system đến LAN `192.168.10.10`. Thời gian trong dữ liệu dùng UTC. Giờ Việt Nam bằng UTC cộng 7 giờ.

## Đối chiếu cảnh báo

[Báo cáo ML và Suricata](ML_Doi_chieu_20261229/So_sanh_ML_Suricata/README.md) · [20 cửa sổ theo phút](ML_Doi_chieu_20261229/So_sanh_ML_Suricata/windows.csv) · [Chỉ số từng lượt](ML_Doi_chieu_20261229/So_sanh_ML_Suricata/metrics.csv)

| Lượt | Khoảng giờ UTC | Dữ liệu |
|---|---|---|
| V1 | 07:52–08:02 | [Nhãn kịch bản](ML_Doi_chieu_20261229/0752-0802UTC/ground_truth.csv) · [Log ML](ML_Doi_chieu_20261229/0752-0802UTC/ml_snapshot_check.json) · [Kết quả](ML_Doi_chieu_20261229/0752-0802UTC/evaluation_results.txt) |
| V2 | 09:01–09:11 | [Nhãn kịch bản](ML_Doi_chieu_20261229/0901-0911UTC_v2/ground_truth_v2.csv) · [Log ML](ML_Doi_chieu_20261229/0901-0911UTC_v2/ml_snapshot.json) · [Kết quả](ML_Doi_chieu_20261229/0901-0911UTC_v2/evaluation_results.txt) |
| V3 dở dang | 10:23–10:25, theo mốc bắt đầu | [CSV trên WAN](ML_Doi_chieu_20261229/WAN_20261229/ground_truth_v3.csv) có 3 dòng, 2 dòng có mã thoát khác 0. Loại toàn bộ V3 khỏi phép so sánh. |

Mỗi quan sát là một IP nguồn trong 60 giây. Nhãn V1 và V2 do kịch bản khai báo, chưa có xác nhận độc lập cho từng phút. Dữ liệu gồm các bản chụp log ML và [thống kê EVE đã lọc](ML_Doi_chieu_20261229/So_sanh_ML_Suricata/eve_aggregates.json). Nhật ký EVE đầy đủ vẫn thuộc máy NGFW. Hai lượt này không có PCAP độc lập đi kèm.

## Kiểm chứng HTTP riêng

[Báo cáo ba VM](Live_3VM_20261229/README.md) · [Bảng Excel](Live_3VM_20261229/Ket-qua-3-VM.xlsx) · [Lượt HTTP cuối](LiveTraffic/runs/run-20261229T072114Z/)

Ba lượt HTTP có log giao dịch, số liệu cảm biến và PCAP chỉ ghi 54 byte đầu của từng gói SYN. Có 6 phút hợp lệ và 3 phút bị loại do đồng hồ thay đổi. Các lượt này diễn ra trước V1 và V2, vì vậy không dùng chúng để xác nhận nhãn hoặc cộng thêm mẫu cho hai lượt ML.

## Tính lại ngoại tuyến

Từ thư mục `realtest`, sử dụng Python 3.11 để in kết quả từng lượt và tạo lại các bảng so sánh. Chạy trên bản sao nếu cần giữ nguyên tất cả các tệp.

```sh
python ML_Doi_chieu_20261229/0752-0802UTC/evaluate.py
python ML_Doi_chieu_20261229/0901-0911UTC_v2/evaluate.py
python ML_Doi_chieu_20261229/So_sanh_ML_Suricata/compare.py
```

Lệnh `python Live_3VM_20261229/verify.py` dùng thêm thư viện `XlsxWriter` để kiểm tra dữ liệu HTTP và dựng lại bảng Excel. Thư mục `GroundTruth` chỉ chứa các hàm phân tích cần cho lệnh này.

[Mã băm các tệp đã đối chiếu trên WAN](ML_Doi_chieu_20261229/WAN_20261229/file_check.json) bao gồm mã SHA-256 của trình phát V2 để nhận diện bản gốc. Trình phát V2 vẫn nằm trên WAN. [Danh mục SHA-256 của gói](SHA256SUMS.txt) dùng đường dẫn tương đối từ thư mục này.
