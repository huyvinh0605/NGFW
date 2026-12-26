# ENEL Firewall

ENEL là tường lửa Linux dùng nftables và conntrack, với Suricata cho IDS/IPS, Squid và ModSecurity OWASP CRS cho Web Inspection, API quản trị viết bằng Go và giao diện ENEL viết bằng Next.js.

## Cài và mở giao diện

Dùng Ubuntu Server 24.04 amd64 có systemd, cgroup v2, Internet để tải phụ thuộc và ít nhất 12 GiB dung lượng trống cho lần cài đầu. Chạy từ console VM để vẫn truy cập được máy trong lúc Engine tiếp quản NIC dữ liệu.

```bash
git clone https://github.com/huyvinh0605/NGFW.git
cd NGFW
sudo ./start-ngfw.sh
```

Cấu hình mặc định dành cho topo VMware bên dưới. Trước lần cài đầu, cấp sẵn `192.168.100.1/24` cho NIC quản trị bằng Netplan hoặc công cụ mạng của Ubuntu. Giữ đường cập nhật của VM trên một NIC riêng hoặc tuyến đã có sẵn.

| Zone | NIC mặc định | IPv4 |
| --- | --- | --- |
| WAN | ens33 | 192.0.2.2/24 |
| LAN | ens37 | 192.168.10.1/24 |
| DMZ | ens38 | 10.20.0.1/24 |
| MGMT | ens39 | 192.168.100.1/24 |

Nếu tên NIC hoặc địa chỉ khác, sao chép và chỉnh `configs/examples/enel-vmware.json`, rồi chạy `sudo ./start-ngfw.sh --config /đường/dẫn/lab.json`. Bản mặc định dùng default deny và chưa có luật cho phép, NAT hoặc route tĩnh. Tạo luật cần thiết từ giao diện.

Lần đầu script build và cài Engine, API, frontend và bundle Web Inspection. Lần sau script dùng bản đã cài và in địa chỉ khi API cùng Dashboard phản hồi. Các service được bật tự khởi động sau khi cài thành công. Nếu đã có bundle ENEL đúng phiên bản, có thể truyền thêm `--web-bundle /đường/dẫn/tên-bundle` để bỏ bước build native.

Mở [ENEL Firewall](http://127.0.0.1:5192) trong trình duyệt chạy trên VM. Từ Windows hoặc máy khác, chạy lệnh dưới đây và mở cùng địa chỉ trên máy đó. Nếu cổng 5192 trên máy đã được dùng, thay cổng đầu tiên và cổng trong URL.

```bash
ssh -N -L 5192:127.0.0.1:5192 <tài-khoản-SSH>@192.168.100.1
```

HTTPS Web Inspection dùng CA riêng tạo trên VM khi cài. Chỉ import **chứng chỉ công khai** `/etc/ngfw/web-tls/ca.crt` trên client lab do bạn quản lý. Khóa CA, dữ liệu Running và audit log được tạo ngoài repo. Đọc journal bằng `sudo journalctl -u ngfw-engine -u ngfw-api -u enel-ui` và đọc audit log tại `/var/log/enel-modsecurity/audit.jsonl`.

## Tích hợp ML

- `cmd/ngfw-engine` và `internal/engine` chứa pipeline quyết định, `internal/domain` chứa các kiểu dữ liệu dùng chung.
- `cmd/ngfw-api` và `internal/management` cung cấp API quản trị. `frontend` là giao diện ENEL.
- `ml/service` và `ml/training` chứa phần ML hiện có để phát triển tiếp. Launcher khởi động firewall, IDS/IPS, WAF và worker phân loại flow (`ngfw-flow-ml.service`, chỉ cảnh báo). Engine chỉ nhận kết quả ML khi cấu hình có `protection.flow_ml.enabled: true`; mặc định là tắt. Cách bật và giới hạn xem [ml/flow/README.md](ml/flow/README.md). M5 chưa được bật trong cấu hình mặc định.
