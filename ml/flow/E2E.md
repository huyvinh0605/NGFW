# Hướng dẫn chạy e2e: Suricata → ML → ngfw-engine

Phần code đã nối xong và đã qua unit test với flow giả lập. Việc còn lại là chạy với Suricata và `ngfw-engine` thật, rồi xác nhận
một lần quét cổng qua firewall tạo ra event `source: "ML"` trong API và giao diện. ML ở đây **chỉ cảnh báo, không chặn**.

## 1. Chuẩn bị

| Máy | Địa chỉ | Gateway |
| --- | --- | --- |
| Firewall: VM Ubuntu Server 24.04 amd64 **mới**, 4 NIC, ≥ 12 GiB trống, có Internet | xem bảng NIC trong [README](../../README.md) | |
| Máy quét (LAN), có Python 3 | 192.168.10.10/24 | 192.168.10.1 |
| Máy đích (DMZ), **tắt firewall của máy** | 10.20.0.10/24 | 10.20.0.1 |

- Launcher không cài đè lên bản NGFW đã có, nên hãy dùng VM mới.
- Cấp sẵn `192.168.100.1/24` cho NIC quản trị và chạy lệnh từ console của VM.
- Máy đích phải trả RST ở cổng đóng. Nếu nó im lặng (firewall drop gói), model không bắt được.

## 2. Cài firewall, bật IDS và ML

Trên VM firewall. Nếu tên NIC khác `ens33/37/38/39` thì sửa `system_name` trong `~/lab.json` trước khi chạy lệnh cuối.

```bash
sudo apt update && sudo apt install -y git jq
git clone -b feat/suricata-ml-flow https://github.com/huyvinh0605/NGFW && cd NGFW

jq '.inspection={"enabled":true,"include_management":false}
 | .security_profiles=[{"id":"ids-basic","name":"IDS basic","ids_ips_enabled":true,"dpi_enabled":false,"tls_mode":"METADATA_ONLY",
     "inspection":{"mode":"IDS","fail_mode":"OPEN","ruleset_id":"m3-builtin-v1"}}]
 | .policies=[{"id":"lan-dmz-ids","name":"LAN to DMZ IDS","priority":10,"source_zones":["lan"],"destination_zones":["dmz"],
     "security_profile_id":"ids-basic","action":"ALLOW","scope":"SESSION","enabled":true}]
 | .protection={"schema_version":1,"flow_ml":{"enabled":true}}' configs/examples/enel-vmware.json > ~/lab.json

sudo ./start-ngfw.sh --config ~/lab.json
```

Config này cho phép **mọi cổng** từ LAN sang DMZ, chỉ dùng trong lab.

## 3. Kiểm tra trước khi quét

```bash
systemctl is-active ngfw-suricata-ids ngfw-engine ngfw-api ngfw-flow-ml      # cả 4 phải là active

api() { curl -s -H "Authorization: Bearer $(sudo sed -n 's/^NGFW_API_TOKEN=//p' /etc/ngfw/ngfw.env)" "http://127.0.0.1:8080$1"; }
api /api/v1/protection/health | jq .data.ml_state        # "ALERT_ONLY"
api /api/v1/inspection/health | jq .data.sources.ml      # state "HEALTHY", process_reachable true
```

## 4. Quét

Trên máy LAN, lưu thành `scan.py`:

```python
import socket, sys, time
target, n, base = sys.argv[1], 60, 20000
time.sleep(62 - time.time() % 60)          # bắt đầu ở đầu phút kế tiếp
start, refused = time.time(), 0
for i in range(n):
    time.sleep(max(0, start + i * 0.8 - time.time()))
    s = socket.socket(); s.settimeout(0.7)
    try: s.connect((target, base + i))
    except ConnectionRefusedError: refused += 1
    except OSError: pass
    s.close()
print(f"{n} cổng trong {time.time() - start:.0f} s, {refused} cổng trả RST")
```

```bash
python3 scan.py 10.20.0.10
```

Phải in ra khoảng `60 cổng trong 48 s, 60 cổng trả RST`. Trong lúc quét, đừng tạo traffic khác tới máy đích (kể cả ping, SSH).

**Đừng đổi số cổng hoặc tốc độ ở lần đầu.** Model hiện chỉ bắt được dải hẹp: 40–60 cổng trong khoảng 50 giây. Với flow giả lập, 20 cổng
hoặc từ 100 cổng trở lên đều không bị bắt, và `nmap` mặc định quét 1000 cổng rất nhanh nên nhiều khả năng cũng không.

## 5. Xem kết quả

Đợi khoảng 2–4 phút sau khi quét xong (ML chỉ chấm sau khi cửa sổ 60 giây đóng thêm 90 giây). Kiểm tra lần lượt, dừng ở chặng đầu tiên sai:

```bash
ROOT=/var/lib/ngfw/inspection
# a. Suricata có ghi flow không: khoảng 60 dòng, state "closed", pkts_toclient >= 1
sudo jq -c 'select(.event_type=="flow" and .src_ip=="192.168.10.10") | [.dest_port,.flow.state,.flow.pkts_toclient]' $ROOT/ids/eve.json | tail -60
# b. Worker có ghi event ML không
sudo jq -c 'select(.event_type=="ml")' $ROOT/ml/events.json
# c. Engine có nhận không
api '/api/v1/security/events?limit=200' | jq '.data.items[] | select(.source=="ML")'
```

API chưa hỗ trợ `sensor_id=ml`, nên phải lọc bằng `jq` như trên. Trên giao diện, event nằm ở trang Alerts với engine `ML`.

**Đạt khi** lệnh c trả về một event có:
- `flow_tuple.src_ip` là `192.168.10.10`, `ml.confidence` ≥ 0,966
- `verdict: "ALERT"` và `enforcement.status: "NOT_REQUESTED"` (không chặn)

`correlation_state: "UNCORRELATED"` là bình thường: flow ngắn đã đóng quá 60 giây trước khi ML có kết quả. ML cũng chưa cộng điểm rủi ro.

## 6. Khi không ra kết quả

| Hiện tượng | Nguyên nhân thường gặp |
| --- | --- |
| Không có `ngfw-flow-ml.service` | Cài thư viện Python lỗi (thường do mạng). Tìm dòng `Warning: flow ML` trong output lúc cài |
| `sources.ml` là `UNAVAILABLE` | Worker dừng: `journalctl -u ngfw-flow-ml` |
| `ml_state` là `OFF` hoặc `INSPECTION_REQUIRED` | Config thiếu `protection.flow_ml` hoặc chưa có policy IDS/IPS |
| a rỗng | Traffic không qua firewall: kiểm tra gateway hai máy và policy LAN → DMZ |
| a có flow nhưng state `new`, `pkts_toclient` 0 | Máy đích đang drop gói, hãy tắt firewall của nó |
| a đúng, b rỗng | Chờ đủ 4 phút; có traffic khác tới máy đích; hoặc model không bắt được. Gửi lại file `eve.json` |
| b có, c rỗng | `journalctl -u ngfw-engine`. Event cũ hơn 10 phút khi engine đọc tới sẽ bị bỏ qua |

## 7. Tuỳ chọn: phát lại pcap

```bash
sudo install -d -o ngfw-inspect -g ngfw-inspect /var/tmp/replay
sudo install -o ngfw-inspect -m 0640 /đường/dẫn/file.pcap /var/tmp/replay/in.pcap
sudo -u ngfw-inspect suricata -r /var/tmp/replay/in.pcap -k none -c /etc/ngfw/inspection/ids.yaml -l /var/tmp/replay \
  --set outputs.0.eve-log.filename=/var/tmp/replay/eve.json --set unix-command.enabled=no
sudo -u ngfw-inspect /opt/enel/flow-ml/venv/bin/python /opt/enel/flow-ml/flow/worker.py --once \
  --eve /var/tmp/replay/eve.json --output /var/lib/ngfw/inspection/ml/events.json
```

Phải giữ hai `--set`: `ids.yaml` ghi thẳng vào `eve.json` của IDS đang chạy, thiếu chúng thì kết quả phát lại lẫn vào log thật. Sau đó xem lại bằng lệnh c ở mục 5.

## 8. Gửi lại sau khi chạy

- Kết quả lệnh a, b, c ở mục 5 và dòng in ra của `scan.py`
- `journalctl -u ngfw-flow-ml -u ngfw-engine --since "30 min ago"`
- Bản sao `eve.json` của IDS, nhất là khi ML không bắt được: đây là dữ liệu thật đầu tiên để kiểm tra lại model
