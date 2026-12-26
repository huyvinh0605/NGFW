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
