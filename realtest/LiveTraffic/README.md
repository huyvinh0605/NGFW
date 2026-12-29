# Live HTTP trên ba máy ảo ENEL

## Đường đi đã xác minh

| VM | Vai trò và interface | IPv4 | VMware |
|---|---|---|---|
| wan-host | Máy phát, ens33 | 192.0.2.1 | VMnet2 |
| NGFW-system | Vào từ WAN, ens33 | 192.0.2.253 | VMnet2 |
| NGFW-system | Ra LAN, ens37 | 192.168.10.253 | VMnet3 |
| lan-client | Dịch vụ HTTP, ens33 | 192.168.10.10, TCP 80 | VMnet3 |
| NGFW-system | Kênh quản trị, ens39 | 192.168.100.253 | VMnet5 |

Windows điều phối qua kết nối quản trị của lab. Chính `curl` trong wan-host mở kết nối tới LAN. LAN đi ngược về WAN qua 192.168.10.253. Bộ kiểm tra đối chiếu file VMX với địa chỉ MAC, IP, VMnet và ba boot ID Linux riêng biệt. Nó kiểm tra hướng đi và về trên NGFW bằng bảng 10482 trước và sau khi đo.

## Đọc kết quả

| Tệp trong mỗi lượt | Mục đích |
|---|---|
| `topology.json`, `routes-after.json`, `scope.json` | Kiểm tra danh tính VM, tuyến và thời gian đo UTC |
| `http.jsonl`, `http-run.json` | Thời gian của từng lệnh trên WAN, cổng tạm, mã HTTP và kết quả đóng dịch vụ tạm |
| `wan.pcap`, `lan.pcap` | Phần đầu gói SYN đi tới LAN, giới hạn 54 byte mỗi gói. Không lưu nội dung HTTP hay toàn bộ quá trình bắt tay |
| `path-check.csv`, `path-check.json` | Đối chiếu MAC hai chặng, cổng nguồn, số thứ tự TCP và TTL giảm một bước |
| `events.jsonl`, `clocks.json` | Sự kiện cảm biến đã lọc và sai số giờ |
| `report/minutes.csv`, `report/metrics.csv` | Nhãn và tình trạng cảm biến theo phút, các chỉ số của riêng lượt này |
| `SHA256SUMS.txt`, `report/SHA256SUMS.txt` | Kiểm tra tính toàn vẹn dữ liệu và báo cáo |

Đơn vị đánh giá là **IP nguồn × phút UTC**. Chỉ gán `BENIGN` khi nhật ký socket thật khớp với SYN trên WAN và dữ liệu đủ điều kiện. Nếu có SYN ngoài nhật ký, đồng hồ thay đổi hoặc bản ghi không đầy đủ, phút đó mang nhãn `UNKNOWN` và bị loại. Sức khỏe cảm biến được xét riêng cho từng phút. Mỗi phút có ít nhất một cảnh báo phù hợp được tính là một dự đoán dương.

Lượt này chỉ phục vụ đo lưu lượng HTTP hợp lệ. FPR bằng FP chia cho tổng số phút hợp lệ FP + TN. Số phút nhỏ có thể chưa đại diện cho tải thực tế. Ô NA thể hiện chưa đủ bằng chứng. Thư mục `operator-1011` được mẫu báo cáo cũ nhắc đến thuộc phép đo khác và không được ghép vào lượt CMD này.

## Nguồn nhịp gửi

[UNB mô tả ngày thứ Hai của CIC-IDS2017 là lưu lượng bình thường](https://www.unb.ca/cic/datasets/ids-2017.html). Từ 4 MiB đầu của [CSV Monday](https://huggingface.co/datasets/bvk/CICIDS-2017/blob/b9515d5c95c0c0e7312274760acff3d54fe5ff41/monday.csv), 251 dòng BENIGN TCP/80 được chia theo phần giây thành 5 khoảng 12 giây. Trung vị của mỗi khoảng cho ra các mốc 6,9 / 19,6 / 31,0 / 43,3 / 54,6 giây. Xem [monday.json](monday.json) để đối chiếu mã băm và số dòng. Số yêu cầu được cố định ở mức thấp. Toàn bộ giao dịch HTTP được tạo mới trong lab, không dùng IP, nội dung, PCAP hoặc nhãn của bản ghi gốc làm bằng chứng cho kết quả tại VM.
