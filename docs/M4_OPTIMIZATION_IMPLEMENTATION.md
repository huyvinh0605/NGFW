# Triển khai và nghiệm thu tối ưu M4

Mã được sửa trong worktree `D:\KLTN_M2`, nhánh `m2-refactor`, trên HEAD `bf8bc50618774b530172a3173a3d3d0c78f0788b`. Các thay đổi M2/M3 đã có trước được giữ lại. [Đặc tả](M4_OPTIMIZATION_SPEC.md) là tiêu chuẩn đối chiếu; báo cáo số đo được lưu tại `artifacts/m4-optimization-20261130/RESULTS.md` sau khi hoàn tất phép đo.

## Thay đổi theo mô-đun

| Mô-đun | Cách thực hiện | Kết quả cần kiểm |
|---|---|---|
| Worker Suricata | Mỗi slot sở hữu session và epoch riêng. Lỗi submit, hủy sau submit, process chết hoặc EVE không hợp lệ cách ly đúng slot; dừng process và chờ kết thúc trước khi dọn job. Giữ factory và phục hồi với backoff/jitter. Job chưa submit được trả lại cho worker khỏe nếu process chết đúng lúc dequeue. | Worker khỏe tiếp tục nhận verdict; không tự replay job đã submit; không dùng lại kết quả của epoch cũ. |
| Supervisor | Giữ runtime/listener khi heartbeat báo sensor tạm thời không sẵn sàng. Preflight generation mới vẫn yêu cầu đủ worker, listener và hash artifact. | Một worker chết không đóng kết nối H2 đang phục vụ bởi worker khác; worker hồi phục không cần restart proxy. |
| PCAP và admission | Dùng chung phép tính kích thước và serializer; đặt chỗ capture/scratch trước build, giữ quota xuyên queue/run; cấp trước buffer và điền packet trực tiếp. Request chờ slot builder trong deadline thay vì nhận 503 khi nhiều request đến cùng lúc. Thêm ACK TCP tích lũy để body lớn không vượt cửa sổ nhận mô phỏng. | Job bị từ chối do vượt byte trước build có 0 capture được build và 0 file; hết slot builder tạm thời không tạo lỗi quá tải giả; capture nhỏ giữ golden; marker ở đầu/giữa/cuối body được sensor thật phát hiện. |
| Bộ nhớ HTTP | Lease byte toàn proxy và theo client, có default tương thích cấu hình cũ; giữ cả raw/replay, bản normalize, decoder và dung lượng backing array. Buffer raw và buffer giải nén tăng có trần. | Không vượt quota, không trả byte hai lần, không giải phóng lease khi raw body vẫn còn dùng để forward. |
| Phạm vi sensor | YAML chuẩn bật HTTP, reassembly 8 MiB, cửa sổ/body limit 4 MiB và tắt ngẫu nhiên hóa kích thước inspect. Preflight dùng `suricata --dump-config` có timeout/trần output để kiểm cấu hình hiệu lực. Cấu hình theo host riêng bị từ chối khi không chứng minh được cùng phạm vi. | Không thăng Running nếu sensor chỉ kiểm được một phần body M4 đã công bố; mã lỗi `GATE_SENSOR_COVERAGE_INSUFFICIENT`. |
| EVE và verdict | Worker xác minh terminal evidence trước khi tái sử dụng slot; chờ dòng EVE đang ghi dở đến deadline. Engine kiểm hash ruleset đang chạy trước khi chấp nhận cả evidence sạch lẫn chữ ký block. | Không suy sạch từ EVE trống, không nhận hash cũ, giữ đúng RequestID/generation/ordinal. |
| Đo lường | Probe opt-in qua `NGFW_PROXY_METRICS_PATH`, histogram bucket cố định, count/sum, RPC counter, goroutine và heap gauges. File riêng mode 0600 và thay nguyên tử mỗi giây. | Đối soát công đoạn với số request và handshake; đo chi phí probe trước khi dùng để kết luận A/B. |
| API/UI | Health có worker idle/busy/recovering và byte gauges; UI đọc health M4, phân biệt suy giảm/mất sensor/dữ liệu cũ và giữ hash/generation/ordinal của evidence. | UI không coi coverage phía producer là verdict cuối của engine; có kiểm tra web và response API thật trong artifacts. |

## Cách tái lập

Chạy unit/race/web theo đặc tả. Các runner sau dùng binary production trong namespace và cgroup tạm trên Linux, client xác minh TLS thật, origin ghi ledger độc lập:

- `tests/integration/m4/functional_acceptance.py`: body/SID, gzip, hostname, OPEN/CLOSE, cô lập worker, đầy mount và commit thiếu coverage. Ca giữ verdict dừng engine có kiểm tra PCAP thực để xác nhận 0 byte TLS upstream trong khoảng chưa có quyết định.
- `tests/integration/m4/resource_acceptance.py`: từ chối trước build dưới quota PCAP và hạn mức byte HTTP với nhiều upload đồng thời.
- `internal/inspection/requestworker/live_linux_test.go`: 12 vị trí/kích thước body trên Suricata thật, 100 chu kỳ ACK/cancel/replacement và kiểm cấu hình sensor hiệu lực.
- `tests/integration/m4/performance_ab.py`: tải open-loop, đối soát SID/verdict/ID/coverage/origin, cgroup CPU và lấy mẫu tài nguyên mỗi giây.
- `tests/integration/m4/soak_acceptance.py`: 30 phút GET/JSON/upload trộn gzip, hủy và kill worker, rồi idle 10 phút.
- `tests/integration/m4/evaluate_ab.py`: tỷ số theo cặp, bootstrap 95% CI và kết luận PASS/FAIL/INCONCLUSIVE theo ngưỡng ban đầu.
- `tests/integration/m4/extended_acceptance.py` và `suricata_barrier.py`: 100 chu kỳ A hủy sau ACK/B khỏe/C ép slot thay thế trên một H2 connection, commit/rollback khi POST đang giữ. Barrier chỉ trì hoãn khả năng đọc EVE thật, không tạo verdict.
- `tests/integration/m4/extended_tls_acceptance.py`: TLS1.2/1.3, client-auth none/optional/required, origin sai hostname/hết hạn, mất IPC OPEN/CLOSE và corpus ba phía identity/gzip/zlib.
- `tests/integration/m4/control_acceptance.py`: M4 OFF/BYPASS/METADATA_ONLY, xác minh CA/SAN, forward một lần và 0 job inspect; CPU-ms/full N/A.

Artifact `source-A.zip` giữ nguyên nguồn dirty trước tối ưu. A và bản cải tiến dùng chung YAML sensor đã sửa: YAML gốc đã bỏ sót marker ở giữa body 48 KiB trong pilot. Vì vậy A/B không được diễn giải là so với phạm vi kiểm tra không đầy đủ của cấu hình cũ. B25 giữ polling 25 ms; D10 chỉ đổi mặc định polling thành 10 ms. B1/B2 được triển khai cùng nhau, nên phép so A/B không quy riêng hiệu quả cho từng bước B1 hoặc B2.

`source-identities.json`, các source ZIP/patch, checksum binary và `benchmark-registration.json` đóng băng điều kiện đo. Mỗi cell có manifest riêng. CPU M4 là tổng cgroup engine và proxy; child Suricata đã nằm trong cgroup proxy và không được cộng lần hai. CPU API, collector, client và origin được ghi riêng. Kết quả đặt trên `/dev/shm` để tránh đầy đĩa VM; các job vẫn ở filesystem `/tmp` đã khai báo, và RAM toàn VM bao gồm nơi lưu kết quả này.

Không redeploy binary/config hoặc chủ động restart dịch vụ production của VM. Đợt cập nhật tự động Ubuntu trùng lúc native proxy restart đã được ghi nhận, giữ và đo lại toàn cặp ảnh hưởng. Các kết quả thử ngắn, lần lỗi và lần chạy lại được giữ tách biệt. Các giới hạn ECH/NAT lịch sử chưa có bằng chứng nghiệm thu mới vẫn giữ trạng thái PARTIAL. Chỉ báo cáo cuối cùng mới xác định tiêu chí nào đạt; PASS của unit hoặc pilot không thay thế nghiệm thu hiệu năng.

## Kết quả thực tế

Xem [báo cáo nghiệm thu](M4_OPTIMIZATION_RESULTS.md). Đã hoàn tất 6 cặp cho mỗi điều kiện W1/W2/W3 thấp/cao, tổng 208.080/208.080 request full/correct; đủ burst và soak 1.800 s + idle 600 s. Theo PSS đúng phạm vi đặc tả, 5/6 điều kiện đạt toàn biên; W1-high p99 còn INCONCLUSIVE, nên chưa ký đạt toàn bộ tiêu chuẩn ban đầu. Giữ B25/polling 25 ms, không chọn D10 hoặc tmpfs C. Không có performance attribution riêng B1/B2.

Kiểm thêm 100 chu kỳ toàn proxy/H2, generation fencing, TLS/IPC/corpus và ba đối chứng đã đạt trong phạm vi runner. Lab chạy UID0 nên chưa nghiệm thu hardening theo user/capability production. Các dòng PARTIAL khác được ghi rõ trong ma trận T01–T14.

Tài nguyên M4 lab đã drain/dọn; dịch vụ native đang active. Kiểm bảo toàn lab cũ không đạt: năm namespace M2 `261129110448-*` có ở receipt trước nhưng không còn ở lần kiểm cuối; chưa xác định nguyên nhân. Không tuyên bố giữ nguyên hoặc tự dựng namespace rỗng để thay trạng thái cũ. Bằng chứng chi tiết nằm trong báo cáo và `namespace-preservation-audit-20261201.json`.

