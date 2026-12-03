# Kết quả triển khai và nghiệm thu tối ưu M4

Chốt ngày 01/12/2026. Đã hoàn tất triển khai B25, benchmark A/B trên VM và kiểm thử lỗi thực tế. **Chưa đạt nghiệm thu toàn bộ đặc tả:** p99 W1 tải cao còn INCONCLUSIVE; một số kịch bản tích hợp và hardening chưa đủ phạm vi bằng chứng. Kiểm bảo toàn namespace M2 cũ không đạt, chưa xác định nguyên nhân. Không đề xuất phát hành production từ kết quả này.

Code ở `D:\KLTN_M2`, nhánh `m2-refactor`, HEAD `bf8bc50618774b530172a3173a3d3d0c78f0788b`. Giữ các thay đổi M2/M3 có trước; không stage, commit hoặc push. `D:\KLTN` chỉ nhận tài liệu. Đối chiếu [đặc tả](M4_OPTIMIZATION_SPEC.md) và [triển khai theo mô-đun](M4_OPTIMIZATION_IMPLEMENTATION.md).

## 1. Phạm vi code và kết quả đã kiểm

| Mô-đun | Thay đổi | Kết quả quan sát |
|---|---|---|
| Worker Suricata (`requestworker/suricata.go`, `pool.go`) | Session/epoch theo slot; retire đúng worker; kill/close/Wait trước dọn; restart/backoff; chỉ requeue job chưa submit. | 100 chu kỳ pool và 100 chu kỳ qua production proxy/H2; B tiếp tục đúng verdict, C chạy trên slot thay thế; không replay checkout. |
| Supervisor/activation | Giữ runtime/listener qua lỗi sensor tạm thời; generation mới vẫn cần đủ worker và artifact hợp lệ. | H2 khỏe không mất kết nối khi A bị hủy; thiếu coverage không commit được; commit/rollback đang có POST chờ không forward generation cũ. |
| PCAP/admission | Sizing chung serializer, reserve PCAP/scratch trước build, buffer cấp trước, chờ builder trong deadline; ACK TCP tích lũy cho body lớn. | Job bị từ chối trước build có 0 build; golden capture nhỏ giữ nguyên; Suricata thật thấy marker ở 12 tổ hợp kích thước/vị trí. |
| Bộ nhớ HTTP | Ngân sách toàn proxy/theo client, tính cả raw/normalize/decoded/backing capacity, giữ lease qua replay; default tương thích. | Unit/race và upload đồng thời kiểm quota/thu hồi; soak drain hết byte/slot/job. |
| Coverage/EVE/engine | Kiểm cấu hình hiệu lực có deadline/trần output; terminal EVE và ruleset hash phải khớp; retry append chưa trọn. | Không suy sạch từ EVE thiếu; kiểm clean và marker thật; không chấp nhận hash/generation sai. |
| Metrics/API/UI | Probe opt-in, histogram có giới hạn; health worker/byte; giữ ordinal/generation/hash. | Đối soát 128 cell về công đoạn/handshake; 118 web test và web build đạt. UI chưa được nghiệm thu thao tác trực tiếp mọi ca. |

Nguồn production/test Go và Go module/YAML đã đóng băng: 522 file khớp, 0 file đổi; tree SHA-256 B25 `98e1a2624967d7ed2078dacccb60e00534a32a1ede52e859f3d0501cac9e018d`. Các runner bổ sung chỉ là test, được lưu phiên bản `extra-harness-v1/v2` riêng. Giữ polling **25 ms** và filesystem job ban đầu.

## 2. Điều kiện đo và cách đọc

- VM Ubuntu, kernel 6.8.0-151, 2 vCPU, khoảng 6.2 GiB RAM, Suricata 7.0.3. Binary Linux amd64 build Go 1.27, CGO=0, `-trimpath`; race Linux dùng Go 1.22.2. Manifest từng cell lưu phiên bản, config, certificate công khai, ruleset/source/binary hash, mount và quota.
- Production engine/proxy/API được chạy trong namespace WAN–FW–DMZ và cgroup riêng của lab; client xác minh CA/SAN, ledger origin độc lập, không tự retry POST. Client, origin, API và collector được đo CPU riêng.
- Mỗi điều kiện chính: 6 cặp cân bằng 3 AB/3 BA, seed 20261130; warm-up ≥30 s, phát ≥120 s và ≥2.000 request/lượt, có drain. Tải thấp 13.5 RPS, cao 31.5 RPS; burst 54 RPS. A tại 45 RPS đã chạy ổn định nhưng **chỉ là cận dưới đã kiểm**, chưa tìm điểm công suất cực đại theo đặc tả.
- CPU-ms/full = Δ CPU cgroup engine + proxy (đã gồm sensor) / N_full. Không cộng child lần hai. N_full đòi hỏi identity/verdict/coverage/SID và origin khớp fixture.
- PSS chính là tổng đồng thời engine PID/starttime ổn định + proxy PID/starttime ổn định + sensor đang sống, lấy mẫu khoảng 1 s. Giữ nguyên cả PSS raw có helper ngắn hạn. Cgroup trong cửa sổ cũng lấy mẫu; kernel memory.peak cả vòng đời gồm warm-up được lưu riêng, vì VM không reset peak được.
- Tỷ số là **trung vị tỷ số theo cặp B/A**, CI 95% bootstrap theo cặp. CPU/p95/p99 đạt khi cận trên ≤1.05, goodput khi cận dưới ≥0.95, PSS/cgroup khi cận trên ≤1.10. CI cắt ngưỡng được ghi INCONCLUSIVE. Không lấy tỷ số hai trung vị để thay phép so theo cặp.

## 3. CPU, RAM, latency và goodput ở tải thường

**208.080/208.080 request đầy đủ và đúng**, 0 sai SID/verdict/identity, 0 request BLOCK tới origin và 0 forward trùng trong các điều kiện chính.

Bảng là trung vị của 6 lượt mỗi variant; PSS và cgroup là trung vị peak từng lượt, đơn vị MiB. A là nguồn trước M4 tối ưu với YAML coverage chung đã sửa; B là B25.

| Điều kiện | Variant | CPU-ms/full | p95 TTFB ms | p99 TTFB ms | PSS chính MiB | Cgroup proxy MiB | Goodput full/s |
|---|---|---:|---:|---:|---:|---:|---:|
| W1-low | A | 24.282 | 56.144 | 58.377 | 119.528 | 86.734 | 13.499 |
| W1-low | B | 24.414 | 55.900 | 58.163 | 119.537 | 86.562 | 13.499 |
| W1-high | A | 21.117 | 57.366 | 68.752 | 125.095 | 87.102 | 31.486 |
| W1-high | B | 21.119 | 57.629 | 72.485 | 125.259 | 87.180 | 31.481 |
| W2-low | A | 25.372 | 56.549 | 58.679 | 120.992 | 87.926 | 13.498 |
| W2-low | B | 25.096 | 55.909 | 58.418 | 121.299 | 88.102 | 13.498 |
| W2-high | A | 19.686 | 56.618 | 61.686 | 126.667 | 88.553 | 31.483 |
| W2-high | B | 19.300 | 56.006 | 59.557 | 126.735 | 88.545 | 31.485 |
| W3-low | A | 25.884 | 57.592 | 60.679 | 121.621 | 88.551 | 13.500 |
| W3-low | B | 25.459 | 57.181 | 59.857 | 121.832 | 88.865 | 13.497 |
| W3-high | A | 19.509 | 57.158 | 60.304 | 127.222 | 89.457 | 31.485 |
| W3-high | B | 19.380 | 56.837 | 59.965 | 127.718 | 89.490 | 31.479 |

Kết luận theo cặp, ghi `trung vị [CI 95%]`:

| Điều kiện | N_full (A+B) | CPU B/A | p95 B/A | p99 B/A | Kết luận phạm vi PSS chính |
|---|---:|---|---|---|---|
| W1-low | 24,000 | 1.00568 [0.96222; 1.01321] | 0.99613 [0.98696; 1.00744] | 0.99778 [0.98943; 1.01296] | PASS |
| W1-high | 45,360 | 0.99791 [0.96062; 1.01150] | 0.99877 [0.97686; 1.01180] | 1.10344 [0.83886; 1.52031] | INCONCLUSIVE |
| W2-low | 24,000 | 0.97550 [0.91266; 1.01187] | 0.98798 [0.97668; 1.00630] | 0.99338 [0.90844; 1.00859] | PASS |
| W2-high | 45,360 | 0.96599 [0.96256; 0.98726] | 0.99194 [0.98409; 0.99706] | 0.98050 [0.90367; 1.01886] | PASS |
| W3-low | 24,000 | 0.99435 [0.88919; 0.99982] | 0.99460 [0.96843; 1.00316] | 0.99097 [0.79150; 1.00653] | PASS |
| W3-high | 45,360 | 0.99527 [0.98015; 1.01348] | 0.99510 [0.98923; 1.00990] | 1.00377 [0.98976; 1.04084] | PASS |

**W1-high p99 chưa đạt bằng chứng nghiệm thu:** trung vị tỷ số 1.10344 (tăng 10.34%), CI [0.83886; 1.52031], cắt biên +5%. Có đủ 6 cặp; giữ toàn bộ mẫu hợp lệ. Đây không phải kết luận cải thiện latency, cũng chưa đủ để định lượng chắc chắn mức hồi quy thật. Các chỉ số CPU, p95, goodput, PSS chính và cgroup của điều kiện này đạt.

CPU phần trăm ở B25, trung vị 6 lượt. Engine/proxy/API/collector/client/origin đều theo **một vCPU**; proxy đã gồm sensor. VM busy theo tổng 2 vCPU, gồm cả peer và dịch vụ nền, nên không cộng cột VM vào tổng service.

| Điều kiện | Engine % | Proxy+sensor % | API % | Collector % | Client % | Origin % | VM busy % |
|---|---:|---:|---:|---:|---:|---:|---:|
| W1-low | 7.01 | 26.00 | 0.17 | 2.64 | 0.93 | 0.58 | 26.55 |
| W1-high | 9.26 | 57.15 | 0.24 | 2.87 | 1.60 | 1.32 | 45.18 |
| W2-low | 7.37 | 26.50 | 0.19 | 2.79 | 1.05 | 0.58 | 27.30 |
| W2-high | 8.37 | 52.40 | 0.22 | 2.54 | 1.66 | 1.26 | 40.69 |
| W3-low | 6.87 | 27.48 | 0.17 | 2.64 | 1.38 | 0.80 | 27.39 |
| W3-high | 8.00 | 53.01 | 0.21 | 2.48 | 2.09 | 1.70 | 40.67 |

Swap in/out mới ở 72 lượt tải thường: 0 trang. RSS/PSS theo PID/starttime, cgroup memory/stat/events, byte plaintext, CPU ticks/I/O, FD và goroutine nằm trong resources/stages; không suy RAM cư trú từ B/op của Go benchmark.

| Điều kiện | PSS chính B/A [CI] | PSS raw B/A [CI] / trạng thái | Cgroup proxy B/A [CI] | Min MemAvailable % |
|---|---|---|---|---:|
| W1-low | 1.00066 [0.99519; 1.00355] | 1.00492 [0.99373; 1.14278] / INCONCLUSIVE | 0.99849 [0.99354; 1.00250] | 63.42 |
| W1-high | 1.00073 [0.99486; 1.00768] | 0.99950 [0.92027; 1.00335] / PASS | 0.99966 [0.99472; 1.00466] | 61.84 |
| W2-low | 1.00238 [1.00014; 1.00495] | 0.99508 [0.99021; 1.00395] / PASS | 1.00207 [1.00067; 1.00338] | 59.62 |
| W2-high | 0.99948 [0.99797; 1.00157] | 1.00157 [0.91908; 1.00701] / PASS | 0.99901 [0.99815; 1.00188] | 56.68 |
| W3-low | 1.00116 [0.99901; 1.00402] | 0.99638 [0.98936; 1.11913] / INCONCLUSIVE | 1.00384 [0.99934; 1.00439] | 54.69 |
| W3-high | 1.00476 [1.00155; 1.00601] | 1.00449 [0.99611; 1.00601] / PASS | 1.00020 [0.99895; 1.00238] | 45.62 |

5/6 điều kiện đạt tất cả biên trong phạm vi PSS mà mục 6.3 yêu cầu. PSS raw W1-low/W3-low vẫn INCONCLUSIVE vì bao gồm helper ip/nft ngắn hạn trong engine cgroup; audit principal dùng PID/starttime ổn định, không sửa raw, không bỏ CPU helper và không thay ngưỡng. Cgroup vẫn bao quát helper. Số PSS này không bao gồm page cache/tmpfs theo cách cộng thêm lần nữa.

## 4. Calibration và lựa chọn tối ưu

| Phép so | Cỡ mẫu | CPU ratio [CI] | p99 ratio [CI] | Quyết định |
|---|---:|---|---|---|
| A1/A giống binary | 6 cặp, 45,360 full | 0.99727 [0.97573; 1.01546] | 0.99422 [0.98193; 1.02681] | PASS |
| A probe bật / A0 tắt | 6 cặp, 45,360 full | 1.01068 [0.99320; 1.03145] | 1.00815 [0.99312; 1.02718] | PASS |
| D10/B25 | 6 cặp, 45,360 full | 0.95472 [0.80039; 0.97080] | 0.86303 [0.69547; 1.16634] | KHÔNG CHỌN D10 |

D10 có median CPU giảm khoảng 4.53%, chưa đạt mục tiêu tùy chọn ≥10%; median p99 giảm khoảng 13.70% nhưng CI p99 cắt biên hồi quy. Vì vậy giữ 25 ms. C/tmpfs không được chọn: chưa có benchmark hiệu năng đủ ngưỡng, I/O pilot nhỏ; ca hết byte/inode vẫn kiểm riêng. B1/B2 được code cùng nhau, chưa có số tách riêng B1/A và B2/B1; chỉ kết luận hiệu quả kết hợp A/B.

Microbenchmark builder Windows (5 mẫu): JSON 2 KiB A/B 6.243/2.552 ns, 12.036/5.648 B/op, 76/7 allocs; upload 48 KiB 91.052/39.089 ns, 221.657/114.835 B/op, 316/7 allocs. Đây là thời gian/allocation builder, không thay số CPU hoặc RAM toàn tuyến.

## 5. Hủy request, phục hồi worker và quota

- **100/100 chu kỳ qua production proxy và Suricata thật trên một kết nối H2 đã xác minh.** A/B ở hai slot; hủy A sau ACK, giữ B qua heartbeat; B đúng ALLOW; C buộc chạy slot vừa thay, luân phiên sạch/BLOCK và đúng SID. Đối soát 301 đường dẫn origin và 200 RequestID B/C riêng; proxy, listener và kết nối khỏe được giữ.
- Phục hồi qua proxy, tính cả thời gian cố ý giữ startup qua heartbeat: median **2855.802 ms**, p95 **3065.472 ms**, max **3081.748 ms**; đạt p95 ≤12 s. Mốc đo bắt đầu trước khi gửi cancel, không phải timestamp phát hiện lỗi nội bộ.
- Heartbeat báo degraded sau ACK trước cancel trong tối đa **913.511 ms**; là cận trên bảo thủ, đạt ≤2 heartbeat của lab (1 s/heartbeat). Factory mới chạy một lần/chu kỳ; pause startup là fault do test điều khiển.
- Pool Suricata trực tiếp riêng: 100/100, median 426.500 ms, p95 475.150 ms, max 712.000 ms. Không trộn với phép đo toàn proxy ở trên.
- Byte-cap stress: 64 request, status {'503': 62, '200': 2}; peak held HTTP 1,255,936 byte; capacity reject 62, capture build 2. Thiếu quota PCAP được kiểm riêng ở OPEN/CLOSE và có **0 build/0 submit** trước admission; không lấy số build của stress chung để thay assertion này.
- Corpus ba phía identity/gzip/zlib đạt: raw digest client → HTTP decoded từ PCAP thật → raw digest origin; giữ thứ tự header lặp, loại secret khỏi bản detector/evidence. TLS1.2/1.3 none/optional/required-client-auth, origin sai hostname/hết hạn đạt outcome 200/502 mong đợi. Origin đòi mTLS được từ chối với `TLS_UPSTREAM_MTLS_UNSUPPORTED`; chưa thêm tính năng proxy cung cấp client certificate.
- Mất IPC pathname ngắn hạn trên H2 có sẵn: OPEN và CLOSE đều 503, 0 POST ở origin; khôi phục xong cùng kết nối trả 200. Mất cả hai sensor (IPC khỏe) giữ đúng OPEN/CLOSE theo policy. Commit và rollback khi POST đã ACK còn giữ đạt 0 forward generation cũ, control generation mới đạt.

## 6. Burst, diagnostics, đối chứng và soak

**Burst 54 RPS:** 38.880/38.880 full trong 6 lượt, mỗi lượt 6.480; 0 lỗi client/sai SID/origin/OOM/job còn lại. Đây là ca quá tải riêng, không dùng thay CI tải thường.

| Burst | CPU-ms/full | p99 TTFB ms | Client queue max ms |
|---|---:|---:|---:|
| burst-W1-A | 17.478 | 122.582 | 7.891 |
| burst-W1-B | 18.363 | 219.020 | 11.691 |
| burst-W2-A | 18.823 | 254.171 | 8.367 |
| burst-W2-B | 16.826 | 87.973 | 3.680 |
| burst-W3-A | 18.010 | 299.628 | 11.354 |
| burst-W3-B | 18.934 | 181.196 | 7.851 |

11 diagnostic cell đều full/correct; mỗi cell là một lượt tuyệt đối, không dùng kết luận tối ưu theo cặp:

| Cell | CPU-ms/full | p99 TTFB ms | Client queue max ms |
|---|---:|---:|---:|
| W1-H1-keepalive | 18.648 | 2533.885 | 1554.424 |
| W1-many-connections | 19.304 | 58.537 | 9.207 |
| W1-new-TLS | 28.111 | 63.250 | 3.348 |
| W1-stream1 | 19.414 | 3559.828 | 3557.065 |
| W1-stream8 | 18.770 | 59.468 | 6.310 |
| W2-16-clients | 20.892 | 60.682 | 4.261 |
| W2-H1-16-clients | 19.568 | 63.971 | 7.842 |
| W2-H1-4-clients | 20.556 | 62.749 | 24.734 |
| W3-16-clients | 20.133 | 61.734 | 17.796 |
| W3-32-clients | 19.359 | 59.462 | 5.074 |
| W3-gzip | 19.532 | 64.115 | 10.901 |

W1 một stream và H1 một connection bị giới hạn bởi semaphore/máy phát; tail lớn gồm chờ ở client. Các lượt này chưa đủ điều kiện suy hồi quy server. Cell fresh TLS tách chi phí kết nối mới, các cell còn lại kiểm H2 8/32 stream, nhiều connection, H1 4/16 client, upload 16/32 client và gzip.

| Đối chứng xác minh CA/SAN | Request | N_full | CPU engine+proxy ms tổng | p99 TTFB ms |
|---|---:|---:|---:|---:|
| M4-OFF | 3,780 | 0 | 1150.144 | 2.972 |
| BYPASS | 3,780 | 0 | 8048.377 | 3.999 |
| METADATA_ONLY | 3,780 | 0 | 9081.827 | 3.554 |

Mỗi đối chứng warm-up 30 s + tải 120 s, forward đúng một lần, 0 job M4/PCAP/evidence inspect. CPU-ms/full và inspection goodput là **N/A**, vì N_full=0; không dùng chúng để tuyên bố tối ưu gate.

**Soak đạt:** tải hỗn hợp **1800.036 s** + idle **600.638 s**, 24,300 request; outcome {'cancelled': 243, '200': 22846, '403': 972, '503': 239}. Có 29 lần chủ ý kill worker rảnh. Các request `cancelled` là lịch hủy có chủ đích; không khẳng định mọi cancel đều thắng trước completion.

PSS raw warm/final idle **116.113 / 127.692 MiB**, giới hạn **132.113 MiB**; peak **144.447 MiB**. PSS chính endpoint **116.113 / 127.692 MiB**, giới hạn **132.113 MiB**, PASS. Min MemAvailable **43.22%**, cao hơn 15%.

Soak có 0 outcome bất thường, 0 lỗi sampler, 0 OOM kill, 0 job sót; gauges đã drain, 2 worker sẵn sàng. 503 trong cửa sổ fault đã được đối chiếu coverage UNAVAILABLE và origin=0; không gộp thành lỗi tải thường hoặc N_full. FD/goroutine/child, CPU, swap, plaintext/mount và resources theo thời gian được giữ trong raw; một soak không chứng minh không rò rỉ cho mọi thời lượng.

FD warm→final: engine **8→8**, proxy+sensor **23→23**; child Suricata **2→2** (PID thay qua fault). Snapshot Go cuối có **13 goroutine**, heap alloc **0.746 MiB**. Không lưu snapshot goroutine warm-idle của soak, nên chưa có đối chiếu tăng goroutine trước/sau; đây là phần bằng chứng T13 còn thiếu, dù PSS/FD/drain đạt.

## 7. Ma trận nghiệm thu T01–T14

Trạng thái đánh giá toàn phạm vi từng dòng đặc tả; PASS ở một lớp test không tự nâng toàn bộ kịch bản VM.

| Mã | Trạng thái | Bằng chứng và phần còn thiếu |
|---|---|---|
| T01 | PARTIAL | Unit selector; VM DNAT/published-site; M4 OFF/BYPASS/METADATA đạt. Chưa chạy lại đầy đủ tổ hợp policy chồng lấn × M3 OFF/IDS/IPS trên bản cuối. |
| T02 | PASS trong phạm vi lab | TLS H1/H2 CA/SAN, SNI/Host/CA âm tính ở inbound runner; thêm origin sai hostname/hết hạn và TLS1.2/1.3 client-auth none/optional/required thật. Không bao gồm browser UI. |
| T03 | PARTIAL | Body cap−1/cap/cap+1, gzip/decoded/ratio/lỗi encoding và corpus ba phía identity/gzip/zlib đạt; còn thiếu toàn tích Descartes OPEN/CLOSE × BLOCK/ALLOW_PARTIAL × mọi action/corpus ở VM. |
| T04 | PASS theo lớp test | Sizing/golden/admission trước build, thiếu byte, builder contention, hủy/chuyển lease qua unit/race; quota PCAP và held-byte stress ở VM đạt. |
| T05 | PARTIAL | 100 chu kỳ cùng H2 có sạch/BLOCK/hủy, ID/ordinal và ledger; physical hold-before-verdict thật đạt; H1 keepalive diagnostic đạt. Chưa chạy trọn fault-order clean/block/reset tương tự trên H1. |
| T06 | PASS trong phạm vi lab | 100 chu kỳ toàn proxy, A sau ACK, B busy qua heartbeat, C ép đúng slot thay thế; PID/epoch/hash/ID/verdict và origin đối soát. Unit/race kiểm thứ tự Wait/dọn và EVE muộn. |
| T07 | PASS theo lớp test | Hủy trước submit, idle-dequeue race, backoff/factory/shutdown/generation có unit/race; lỗi/phục hồi worker thật và soak đạt. Không khẳng định mọi fault-order đều chạy VM. |
| T08 | PARTIAL | 0/2 sensor OPEN/CLOSE và IPC mất ngắn hạn cả hai mode đạt, heartbeat/API được kiểm; UI render có web test, chưa thao tác UI trực tiếp 0/2→1/2. |
| T09 | PASS theo lớp test | Fake socket/EVE/parser, delayed append, terminal/identity/hash, giới hạn và fuzz; clean/marker Suricata thật đạt với B25. D10 không được chọn. |
| T10 | PARTIAL | Sai reply/hash/generation có unit/web; commit/rollback khi POST đang chờ và evidence correlation thật đạt. Chưa đủ engine-restart cùng generation, TTL/pagination/auth/UI trực tiếp trên VM cuối. |
| T11 | PARTIAL | Hết byte/inode tmpfs OPEN/CLOSE, drain/job cleanup thật đạt; chưa đủ toàn crash-orphan/storage rollback khi có job. C không được chọn, không miễn trừ yêu cầu chức năng của B. |
| T12 | PASS theo phạm vi phép đo | 6 cặp A/A và probe, 128 cell audit count/handshake; fresh TLS/H1/H2 và origin lỗi sau ALLOW được kiểm riêng; histogram A0 N/A. |
| T13 | PARTIAL | Đủ 6 cặp × 6 điều kiện, burst và soak 30+10 phút; correctness/quota/PSS/FD/drain đạt. W1-high p99 INCONCLUSIVE; thiếu snapshot goroutine đầu soak để so trước/sau. |
| T14 | PARTIAL | Reject prepare coverage/hash, reload và commit/rollback đang có ACK-held POST đạt; chưa đủ control M3 bản cuối và rollback storage đang chạy. C/D không chọn. |

Giữ **ECH và liên kết NAT lịch sử PARTIAL** theo ma trận M4 gốc; kết quả DNAT trong lab này không thay nghiệm thu tổng quát NAT. Root lab chưa nghiệm thu đầy đủ user/capability hardening production.

## 8. Chất lượng dữ liệu và giới hạn

- YAML gốc bỏ sót marker giữa body 48 KiB; đã sửa chung cho A/B (HTTP 4 MiB, reassembly 8 MiB). Có preflight cấu hình hiệu lực. Baseline A ở đây có correction này, không dùng coverage yếu của YAML cũ làm lợi thế cho B.
- Các lần hibernate/đổi nguồn host được giữ trong `invalidated-*`; toàn cặp bị ảnh hưởng được đo lại bằng binary/config không đổi. Audit cuối không còn cặp đang được dùng có lỗi power/timing. Polling cohort có thể khác trạng thái nguồn với cohort khác; không so CPU tuyệt đối xuyên cohort.
- Native proxy clean stop/start 06:21:38–41 UTC (13:21 Bangkok) trùng Ubuntu `apt-daily-upgrade` 06:21:06–06:22:09 UTC. User xác nhận không thao tác khác. Chỉ W3-high/W3-02-B trùng cửa sổ này; đã giữ cả cặp 2 và evaluation cũ, đo lại nguyên cặp. Không loại mẫu theo độ cao p99, không quy nguyên nhân cho user.
- Audit principal PSS v3: 129 cell, identities hợp lệ; audit công đoạn v2: 128/128. Bản audit v1 FAIL vì giả định H1 chỉ mở một upstream TLS/client đã giữ lại; đối chiếu connection ID forwarding cho thấy BLOCK đóng H1 và mở kết nối mới. Không sửa số đếm gốc.
- Pilot extra-v1 FAIL vì test giữ control RPC quá timeout 2 s hợp lệ. B25 retire đúng; harness-v2 giữ khả năng thấy EVE thật bằng rename inode, RPC vẫn phản hồi, không giả verdict. Source/log/failure v1 và v2 đều giữ. Fault test dùng deadline 30 s để tạo barrier; không đổi config benchmark chuẩn.
- VM lab engine/proxy/sensor chạy UID0/full capabilities, A/B cùng identity. Dịch vụ production proxy dùng `ngfw-proxy`; quyền file/socket và capability hardening theo user production chưa được nghiệm thu từ lab root này.
- `io.stat` không có ở VM: ghi N/A, lưu `/proc/PID/io` thay thế; logical/plaintext và physical I/O phân biệt. Sample khoảng 1 s có thể bỏ lỡ spike. Collector evidence ở `/dev/shm` tiêu thụ RAM VM, được phản ánh trong MemAvailable; job PCAP vẫn dùng mount `/tmp` đã ghi.
- Không có performance attribution riêng B1/B2, không có full A/B storage C, không đo được công suất cực đại. Những thiếu sót này và các dòng PARTIAL vẫn cần nếu ký toàn bộ đặc tả.

## 9. Bằng chứng và trạng thái bàn giao

Artifact `D:\KLTN_M2\artifacts\m4-optimization-20261130`. Final archive `8c8c132df7f37bad294be9416e8e6f590a1c99f874d1f3b8da0eac6f2d35893f` (SHA-256), đã kiểm hash **5,593 file / 2,229,324,795 byte** tại `collected-final-20261201/m4o-20261130`. Không xóa lần lỗi hoặc invalidated để cải thiện thống kê. Các mục private-key/symlink/secret-marker bị loại được ghi đầy đủ trong manifest, không xuất giá trị secret trong báo cáo.

Các file chính: `numeric-results.json`, `benchmark-cells.csv`, `final-details.json`, `confirmed-v2/spec-scoped-assessments.json`, `pss-scope-audit-v3.json`, `stage-count-audit-final-v2.json`, `power-timing-audit-final.json`, `collection-verification-final.json`, source ZIP/patch/hash, `extra-harness-v1/v2.*`, và manifest/client/origin/evidence/resources/stages/health từng lượt.

Host checks: full Go test + vet; race worker/builder/proxy/IPC/engine trên Windows/Linux; fuzz bounded 622.669 execution; 118 web test + web build; 10 Python harness test; helper mới build+vet. Các lần kiểm trước lỗi do harness/đường temp/giới hạn bộ nhớ Windows được giữ riêng, không thay log đạt cuối.

Cleanup tài nguyên đợt M4 đạt: không còn process/cgroup/job/mount/namespace M4 test. Native engine/API vẫn PID 1493/1501, native proxy PID 1193498 đang active sau đợt update; không khẳng định PID proxy ban đầu còn nguyên. Không redeploy binary/config hoặc chủ động restart dịch vụ production. Chỉ dọn bundle/result tạm do đợt này tạo sau khi host xác minh hash; bộ chống sleep host được giải phóng và có biên bản riêng.

**Kiểm tra bảo toàn lab cũ không đạt:** năm namespace M2 `261129110448-*` có trong biên bản 30/11 18:23:38 UTC nhưng không còn ở lần kiểm cuối 01/12 08:46 UTC, kể cả qua root của PID1 và native services. Chưa xác định thời điểm/nguyên nhân; không quy cho đợt update hay user. M4 runner đang dùng chỉ xóa danh sách namespace `m4o-*` của từng cell; audit không đủ để suy nguyên nhân mất lab cũ. `final-cleanup-verification-20261201.json` vẫn giữ `passed=false`, dù owned-test cleanup và service health đạt; xem `namespace-preservation-audit-20261201.json`. Không tự tạo namespace rỗng rồi gọi là khôi phục cấu hình cũ.

**Quyết định bàn giao:** giữ code B25 và báo cáo để review; chưa ký đạt toàn bộ tiêu chuẩn ban đầu. Việc tiếp theo để ký nghiệm thu là điều tra/đo thêm W1-high p99 theo kế hoạch mới giữ nguyên dữ liệu cũ, hoàn tất các dòng PARTIAL, kiểm user/capability production và bổ sung attribution/capacity nếu yêu cầu bám đầy đủ mục 6/7.
