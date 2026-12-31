# Flow classifier chạy song song với Suricata

Quyết định: flow là `MALICIOUS` khi Suricata có alert **hoặc** model vượt ngưỡng. Model mặc định `flow-behaviour-v1` chỉ nhận 42 feature
hành vi (cửa sổ 10 s / 60 s) tính từ flow record của Suricata, không nhìn thấy alert. `flow-fusion-v1` là bản so sánh, thêm 13 feature
Suricata: flow có alert không, số và tỉ lệ flow có alert theo nguồn / đích / cặp (chọn bằng `--model`).

```bash
python3 -m venv .venv && .venv/bin/pip install -r ml/flow/requirements.txt
.venv/bin/python ml/flow/score_eve.py eve.json > decisions.jsonl
.venv/bin/python ml/flow/train.py <flows_scored.parquet> --export-only behaviour --model ml/models/flow-behaviour-v1.joblib   # khoảng 1 phút
.venv/bin/python ml/flow/train.py <flows_scored.parquet> --results <dir> --model <file.joblib>   # đánh giá lại toàn bộ rồi xuất, khoảng 10 phút
.venv/bin/python -m unittest discover -s ml/flow
```

## Kết quả (unit = IP nguồn × 60 s)

| Recall theo unit | Suricata | **Suricata HOẶC ML chỉ hành vi (mặc định)** | Fusion một mình | Suricata HOẶC fusion_drop |
|---|---|---|---|---|
| 2017, bỏ từng ngày, trung bình | 0.515 | **0.656** | 0.481 | 0.653 |
| 2017 → 2018 | 1.000 | 1.000 | 1.000 | 1.000 |
| Báo nhầm/giờ ở 2017 → 2018 | 0.19 | 0.19 | 1.06 | 1.13 |

Gộp 4 ngày, mức tăng recall so với Suricata là +11,4 điểm % (CI 95%: +1,6 đến +29,3).

## Giới hạn
- Phần tăng gần như chỉ đến từ thứ Năm (Web Attack, quét cổng nội bộ). Botnet và Infiltration vẫn không bắt được.
- Model kém với kiểu quét khác lúc train. Thử flow giả lập (1 máy quét 600 cổng của 1 đích trong 5 s hoặc 50 s): cả `behaviour` lẫn `fusion`
  đều dưới ngưỡng ở mọi flow; bản quét 60 cổng trong 50 s thì bắt đủ 60/60. Quét nhanh phải dựa vào luật rate của Suricata:
  sid 9000002 (từ ngoài vào) và 9000010 (nội bộ sang nội bộ, chỉ thấy traffic đi qua firewall). Số liệu ở bảng trên đo khi chưa có 9000010.
- Đưa alert vào làm feature **không** hơn cách OR với model chỉ dùng hành vi (0.653 so với 0.656) và báo nhầm nhiều hơn ở 2018.
- Cách chấm "Suricata HOẶC ML" và việc chọn `behaviour` làm mặc định đều quyết định sau khi đã thấy kết quả; cần dữ liệu mới để xác nhận.
- `Ablation/ngfw_fusion/results/summary.json` ghi lần chạy trước, khi model được chọn còn là `fusion_drop`.
- Train trên 2018 rồi test 2017 thất bại (37,9 báo nhầm/giờ): 2018 chỉ có rất ít flow BENIGN. Không dùng chiều này.
- Dữ liệu train có alert từ 3 luật brute-force sid 9000007-9000009 (`local-bruteforce.rules`), nhưng `deploy/inspection` chưa có các luật này.
- Quyết định chỉ có sau khi cửa sổ 60 s đóng, nên dùng để cảnh báo / tăng điểm rủi ro, không chặn gói đầu tiên.
- Model chỉ bắt được dải quét hẹp và điểm nằm sát ngưỡng (0,966). Đo bằng flow giả lập, 1 máy quét 1 đích trong 50 s, cổng có phản hồi:
  40 và 60 cổng thì bắt đủ; 20, 100, 200, 400 cổng thì không bắt flow nào. Cổng không phản hồi (state `new`) cũng không bắt được (60 cổng: 0,746).
  Thêm đúng 1 flow bình thường từ máy khác tới cùng đích là bản quét 60 cổng tụt xuống 0,961 và bị bỏ sót.

## `flow-behaviour-v2` (thử nghiệm, chưa phải mặc định)

Bài thử lab 29/12 (`realtest/` trên main): v1 bỏ sót 7/8 phút có flood và báo nhầm 4/12 phút HTTP bình thường. CIC-IDS2017 gần như không có UDP flood,
và rất ít client bình thường gọi lặp lại một dịch vụ. v2 train thêm flow **giả lập** từ `synth.py` (SYN flood, UDP flood, client HTTP lặp lại).
`realtest/` chỉ có số liệu gộp theo phút, không có flow, nên không dùng để train.

```bash
.venv/bin/python ml/flow/train.py <flows_scored.parquet> --export-only behaviour --synthetic --model ml/models/flow-behaviour-v2.joblib
.venv/bin/python ml/flow/score_eve.py eve.json --model ml/models/flow-behaviour-v2.joblib > decisions.jsonl
```

| | v1 | v2 |
|---|---|---|
| **EVE thật của IPS 29/12**, 8 phút flood (chạy qua `worker.py --once`) | bắt 1 | bắt 8 |
| **EVE thật của IPS 29/12**, 12 phút HTTP bình thường | báo nhầm 4 | báo nhầm 0 |
| EVE thật, Suricata HOẶC ML | bắt 4/8, nhầm 9/12 | bắt 8/8, nhầm 6/12 (cả 6 do Suricata) |
| Flow mô phỏng: HTTP 2-188 request/phút (7 mẫu) | báo nhầm 2 | báo nhầm 0 |
| Flow mô phỏng: SYN/UDP flood 3.000 và 50.000 flow (15 mẫu) | bắt 2 | bắt 15 |
| Flow mô phỏng: SYN/UDP flood 300 flow trong 7 s (5 mẫu) | bắt 1 | bắt 0 |
| CIC 2017 bỏ từng ngày, Suricata HOẶC ML, recall trung bình | **0.656** | 0.537 |
| Riêng thứ Năm (Web Attack, quét cổng) | **0.517** | 0.076 |
| CIC 2017 → 2018, Suricata HOẶC ML, recall và báo nhầm/giờ | 1.000 / 0.19 | 1.000 / 0.19 |

- Cái giá của v2: gần như mất khả năng bắt brute-force web. Với 42 feature này, 40 request HTTP/phút của người dùng và của công cụ dò mật khẩu gần như giống nhau.
- 20 phút EVE thật không được dùng để train, nhưng cũng không phải test độc lập: `synth.py` được viết sau khi đã biết số flow và loại tấn công của
  20 phút đó. Chỉ có 1 nguồn, 1 đích, 2 kiểu flood. Cần một lần chạy mới trước khi đổi mặc định.
- Ở lượt 09:01-09:11, cả 349 kết nối "HTTP bình thường" đều bị đích trả RST ngay (40 byte, không có HTTP), tức là web server không chạy. Chỉ 74 kết nối
  HTTP ở lượt 07:52-08:02 là thành công. Cần đo lại phần HTTP bình thường với server đang chạy.
- v2 dễ báo nhầm khi tải hợp lệ rất cao: ngày 28/12 (09:54-10:01, cổng 18081, không có nhãn, có vẻ là đo tải) có 8 phút với 263-5.141 kết nối hoàn chỉnh,
  v2 báo 7 phút ở chính luồng này; v1 báo 6 phút nhưng chỉ ở vài kết nối cổng 18182 đi kèm.
- Ngưỡng v2 lấy theo benign thật lẫn giả lập. Cách này được chọn sau khi thấy nó ít báo nhầm hơn ngưỡng chỉ theo benign thật.

## `flow-behaviour-v3` (train trên flow tấn công thật, thử nghiệm)

Khác với v2 (flow mình tự giả lập), v3 train thêm **flow thật** từ một lần chạy `orchestrator_v2.py` ngày 31/12 (32 cửa sổ có nhãn: SYN/UDP flood,
quét cổng, dò mật khẩu web, HTTP bình thường, có cửa sổ trộn) **cộng** client HTTP giả lập của v2 để giữ báo nhầm HTTP thấp.
`flow-behaviour-v3 = CIC-IDS2017 Mon-Fri + synth.py + lab 31/12`.

```bash
# bạn của bạn: sinh dữ liệu trên VM WAN (bật web server ở LAN trước)
sudo ./orchestrator_v2.py --cycles 6 --seed 1       # lần train
sudo ./orchestrator_v2.py --cycles 3 --seed 999     # lần khác, giữ làm test độc lập
# ở đây: trích flow từ eve.json rồi train (script v3 nằm trong ~/.cache/ngfw-ml-exp, chưa đưa vào repo)
```

| | v1 | v2 | v3 |
|---|---|---|---|
| Lab 31/12, k-fold theo cửa sổ (train CIC + cửa sổ khác): SYN/UDP/quét cổng | — | — | **12/12** |
| Lab 31/12, k-fold: dò mật khẩu web | trượt | trượt | **3/4** |
| Lab 31/12, k-fold: báo nhầm | — | — | 1/15 cửa sổ |
| 29/12 (20 phút, khác ngày): bắt / báo nhầm | 2/8 · 4/12 | 8/8 · 0/12 | **8/8 · 0/12** |
| CIC-IDS2018 (mạng khác): recall ML | 0.858 | 0.981 | **0.991** |
| CIC-IDS2018: báo nhầm/giờ | **0.00** | 0.06 | 0.81 |
| 28/12 tải HTTP rất cao hợp lệ (8 phút): báo nhầm | **0** | 7 | 7 |

- v3 là model đầu tiên bắt được **dò mật khẩu web** và bắt flood ở nhiều tốc độ. Đây là thứ v1/v2 không làm được.
- Cái giá: báo nhầm trên benign CIC-2018 tăng (0.81 so với 0.06 phút/giờ của v2, vẫn dưới 1/giờ) và vẫn báo nhầm khi tải HTTP hợp lệ rất cao
  (28/12, cổng 18081). Với 42 đặc trưng này, tải hợp lệ cực cao và flood nhẹ rất khó tách.
- **Chưa phải test hoàn toàn độc lập cho quét cổng / dò mật khẩu:** chỉ có 1 lần chạy lab 31/12, nên số của hai loại này là k-fold trong cùng lần chạy
  (cùng máy, cùng ngày, chỉ khác tham số). Bộ 29/12 chỉ có flood + HTTP. Cần một lần chạy mới (seed khác) chỉ để test trước khi đổi mặc định.
- Ngưỡng v3 (0.82) thấp hơn v1/v2 nên nhạy hơn; có thể nâng ngưỡng để giảm báo nhầm nhưng sẽ mất phần dò mật khẩu web.

## Chạy cùng ngfw-engine (chỉ cảnh báo)

`Suricata ids/ips eve.json → worker.py → inspection/ml/events.json → ngfw-engine → /api/v1/security/events (source "ML")`

Bật bằng cấu hình (file `--config` lúc cài, hoặc sửa Candidate rồi Commit). Cần ít nhất một policy đang dùng IDS hoặc IPS, vì Suricata chỉ thấy
traffic của các policy đó:

```json
"protection": {"schema_version": 1, "flow_ml": {"enabled": true}}
```

- Mỗi IP nguồn trong mỗi cửa sổ 60 s tạo tối đa một event, kèm flow điểm cao nhất và object `ml` (điểm, số flow, số cổng, `suricata_alerted`).
- Kết quả đến chậm: khoảng 90 s sau khi cửa sổ đóng, vì Suricata chỉ ghi flow khi flow kết thúc. Flow kết thúc muộn được chấm lại trong 15 phút.
- Event không đi qua bộ xử lý enforcement nên không chặn session, và cũng không cộng điểm rủi ro (runtime hiện tại không dùng `internal/risk`).
- Session đã đóng chỉ được giữ tối đa 60 s, nên event của flow ngắn thường có `correlation_state: UNCORRELATED`. Session còn mở thì được gắn.
- Đổi `flow_ml.enabled` sẽ khởi động lại inspection runtime, danh sách security event trong bộ nhớ bắt đầu lại từ đầu.
- Trạng thái: `/api/v1/inspection/health`, mục `sources.ml` (mất heartbeat 60 s là `UNAVAILABLE`); log: `journalctl -u ngfw-flow-ml`.

Phát lại file có sẵn: `suricata -r` ghi thời gian của pcap, chế độ service sẽ bỏ qua vì quá cũ. Dùng `--once` để chấm rồi ghi vào file engine đang đọc:

```bash
sudo -u ngfw-inspect /opt/enel/flow-ml/venv/bin/python /opt/enel/flow-ml/flow/worker.py --once \
  --eve /đường/dẫn/eve.json --output /var/lib/ngfw/inspection/ml/events.json
```
