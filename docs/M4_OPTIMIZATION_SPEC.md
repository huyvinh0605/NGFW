# Đặc tả cải tiến M4 — kiểm tra HTTP sau giải mã trước khi chuyển đến web server DMZ

**Bản đề xuất ngày 30/11/2026** dùng cho triển khai và nghiệm thu trên project KLTN. Mục tiêu đầu tiên là một worker Suricata hỏng chỉ làm gián đoạn job của worker đó. Đồng thời phải đo được một request tốn thời gian, CPU và RAM ở đâu. Sau đó mới quyết định có bật tmpfs hay đổi cách chờ Suricata. Các ngưỡng hiệu năng bên dưới là tiêu chí đề xuất cho lab. Chưa có phép đo A/B của các thay đổi này.

## 1. Đường xử lý và mốc đối chiếu

Với một giao dịch như `POST /checkout`, M2 chọn policy và đích sau DNAT. Proxy M4 kết thúc TLS bằng chứng thư của website, giữ request, tạo bản biểu diễn HTTP và giao cho một worker. Suricata cung cấp bằng chứng phát hiện. Engine kiểm lại policy, cấp verdict cho đúng request. Proxy chỉ chuyển dữ liệu ứng dụng tới origin khi nhận được `ALLOW` hợp lệ. Nếu origin có lỗi sau đó, kết quả chuyển tiếp được ghi riêng.

~~~mermaid
flowchart LR
    C["Client HTTPS"] --> S["M2 chọn policy và đích DMZ"]
    S --> P["M4 kết thúc TLS và giữ từng request"]
    P --> W["Worker khỏe xử lý PCAP và trả EVE"]
    W --> E["Engine đối chiếu evidence với policy"]
    E -->|ALLOW đúng request| F["Proxy gửi request gốc"]
    F --> O["Origin DMZ"]
    E -->|BLOCK| X["Proxy trả lỗi cho client"]
    E --> U["Evidence theo request → API và UI"]
~~~

| Mốc hiện có trong KLTN | Ý nghĩa đối với đợt cải tiến |
|---|---|
| Gate mặc định có 2 worker, hàng đợi 256 item, ngân sách PCAP 4 MiB, 128 request đồng thời, 32 request/client và 64 H2 stream theo cấu hình. Body raw 64 KiB, sau giải nén 256 KiB, tỷ lệ 20, deadline request 2.000 ms. | Ghi **giá trị hiệu lực** trong mỗi lượt. Trên một kết nối H2, code còn lấy giá trị nhỏ hơn giữa giới hạn stream và giới hạn request/client. [Cấu hình](../internal/domain/request_gate_config.go) · [Gate production](../internal/proxy/http1_gate.go) |
| Mỗi worker có tiến trình và socket riêng, tái sử dụng qua nhiều job. `Pool.Inspect` dựng PCAP trước khi kiểm `QueueBytes`. `Pool.run` đặt `pool.failed` khi `Session.Run` lỗi. Heartbeat báo sensor lỗi khi thiếu worker và supervisor có thể đóng cả runtime. | Phải thay cả cách đặt chỗ, vòng đời worker và cách supervisor xử lý heartbeat. Chuẩn bị ban đầu của một generation vẫn phải kiểm đầy đủ worker và artifact. [Pool](../internal/inspection/requestworker/pool.go) · [Heartbeat proxy](../internal/proxy/runtime_factory.go) · [Supervisor](../internal/proxy/runtime.go) · [Activation](../internal/engine/gate_activation.go) |
| Suricata 7 nhận đường dẫn PCAP qua Unix socket. Mặc định worker hỏi trạng thái mỗi 25 ms, đọc `eve.json` tối đa 1 MiB rồi kiểm bản ghi flow kết thúc. | Dùng đường hiện tại làm đối chứng cho cả request sạch lẫn request có alert. [Vòng chờ](../internal/inspection/requestworker/suricata.go) · [Chuẩn hóa EVE](../internal/inspection/requestworker/eve.go) |
| Ledger M4 lịch sử ghi 41 PASS và 2 PARTIAL, gồm M4-12 về ECH và M4-30 về liên kết NAT. M4-42 đã đo kết nối mới tuần tự, body 1.025 byte. Ba lượt bật gate H2/TLS có p99 `curl time_total` từ 66,367 đến 71,094 ms. | Dùng để kiểm tra cách dựng lab. Đây là thời gian toàn giao dịch trong ca cũ. Baseline cho H2 nhiều stream, CPU/request và RAM phải đo mới trên cùng tải với bản cải tiến. Số liệu M2/M3 không dùng làm baseline M4. [Ma trận M4](m4-acceptance-matrix.md) · [Báo cáo VM](../artifacts/m4-continuation-20261105T162636Z/RESULTS.md) |

M3 sở hữu quan sát hoặc thực thi theo gói/flow trên đường mạng. M4 sở hữu bằng chứng và thi hành theo từng HTTP request sau giải mã. Liên kết hai nguồn theo policy, generation và session khi xác định được. Nếu sau này gửi bản sao plaintext cho telemetry, quyền chuyển request tới origin vẫn thuộc về cặp engine–proxy.

## 2. Đặc tả theo mô-đun

Các mã T01–T14 thuộc riêng đợt tối ưu này và trỏ tới ca nghiệm thu ở mục 4. Các mã M4-xx thuộc ma trận nghiệm thu gốc. Thứ tự triển khai và điều kiện chọn từng phương án ở mục 7.

### 2.1. Chọn policy và kích hoạt đường vào DMZ

**Chức năng cần cải tiến.** Mang xuyên suốt định danh instance engine, generation, policy, profile và đích thật đã được M2 chọn. Với website công bố qua DNAT, TPROXY lấy đích sau DNAT. Chỉ policy `ALLOW` phù hợp và có gate mới đưa luồng vào inspection. Policy ưu tiên cao hơn, luồng ngoài phạm vi, `BYPASS`, `METADATA_ONLY` và M4 tắt phải giữ đúng hành động đã cấu hình. Khi commit/rollback, preflight xác minh listener, *đủ số worker*, hash ruleset/YAML và chứng thư liên quan trước khi công bố generation mới. [Chọn policy](../internal/connectivity/request_gate.go) · [TPROXY](../internal/dataplane/compiler_m4_tproxy.go) · [Preflight](../internal/engine/gate_activation.go)

**Kết quả cần đạt.** Request đi đúng website DMZ. Luồng ngoài phạm vi có 0 job M4. Một `ALLOW` của generation cũ không thể chuyển tiếp request sau khi proxy đã phát hiện đổi generation. Thử policy chồng lấn, thay policy khi request đang chờ, commit lỗi và rollback rồi đối chiếu generation, log origin, M3 và trạng thái Running tại T01, T10, T14.

### 2.2. TLS phía client và xác minh origin

**Chức năng cần cải tiến.** Dùng `InboundTLSBinding` cho website quản trị được. Client thông thường xác minh chuỗi và SAN của chứng thư website bằng trust store của client. Proxy kiểm SNI và HTTP Host theo binding. Chặng HTTPS tới IP thật kiểm tên origin, CA cấu hình hoặc CA hệ thống, thời hạn chứng thư và ALPN. Ghi thời gian handshake phía client, handshake tới origin, số kết nối mở mới, dùng lại hoặc resume. Mỗi handshake gắn với kết nối của nó. [TLS inbound](../internal/proxy/inbound_tls.go) · [TLS upstream](../internal/proxy/upstream_tls.go) · [Chuyển tiếp HTTP](../internal/proxy/http1_gate.go)

**Kết quả cần đạt.** HTTPS hợp lệ chạy được ở H1.1 và H2. Sai SNI bị từ chối ở kết nối, sai Host sau TLS trả 421. Origin sai hostname, CA hoặc hết hạn không nhận HTTP, proxy báo 502 và ghi lý do chuyển tiếp nếu đã có verdict. Thử thêm origin yêu cầu mTLS theo khả năng hiện tại. Chứng minh bằng client có xác minh TLS thật và bộ đếm HTTP tại origin ở T02. Chi phí handshake dùng chung chỉ được ghi một lần ở T12.

### 2.3. Giữ request, định danh và hạn mức bộ nhớ

**Chức năng cần cải tiến.** Gate cấp slot toàn cục và theo địa chỉ client, giữ `ConnectionID`, `RequestID` ngẫu nhiên và ordinal theo kết nối. `StreamID` là tùy chọn khi transport cung cấp. Duy trì deadline xuyên qua đọc body, đợi worker và gọi engine, kể cả khi client hủy một stream. Gate hiện dành khoảng một phần tư thời gian còn lại cho engine. Slot đang được lấy theo kiểu nhận hoặc từ chối ngay. [Gate](../internal/proxy/http1_gate.go) · [Định danh](../internal/proxy/request_model.go) · [Body và replay](../internal/proxy/request_body.go)

Thêm ngân sách cho số byte HTTP đang giữ toàn proxy và theo client. Đề xuất hai trường cấu hình `max_held_http_bytes` và `max_held_http_bytes_per_client` với giá trị thử đầu tiên 32 MiB và 8 MiB. Khi hai trường vắng mặt trong cấu hình cũ, lấy mặc định đủ chứa ít nhất một request hợp lệ theo các giới hạn đã lưu. Kiểm tra `0 < per_client ≤ global` và khả năng chứa một request ở đường cấp phát lớn nhất. Ghi giá trị vào descriptor cùng generation. Tính cả raw, bản sao chuẩn hóa, header và buffer giải nén thuộc gate còn sống. Đặt chỗ trước khi cấp phát hoặc tăng buffer, tính theo dung lượng thực sự giữ. Với body chưa biết độ dài, đọc theo khối đến `MaxRawBodyBytes + 1`. Không tin `Content-Length` để giảm lượng hạch toán. Hạch toán PCAP ở mục 2.4, tmpfs ở mục 2.7.

**Kết quả cần đạt.** Số byte đang giữ toàn proxy và theo từng client đều không vượt trần. Một client upload song song chỉ chiếm phần cho phép. Trả slot và byte đúng một lần khi bị từ chối, hủy, timeout, lỗi decode hoặc gửi xong body. Phần raw còn dùng để replay vẫn tính cho đến khi đóng reader. Từ chối tại admission trước khi có định danh và bản replay hợp lệ trả 503 tại proxy, tăng `capacity_rejected`, origin nhận 0. Quá tải tại hàng đợi detector sau khi đã giữ được request đi theo bảng policy ở mục 3. Kiểm T03, T04, T07, T13.

### 2.4. Chuẩn hóa HTTP, dựng PCAP và xếp hàng

**Chức năng cần cải tiến.** Giữ riêng bản dùng cho detector và bản raw dùng để forward. Detector nhận HTTP/1.1 tương đương cho từng request, gồm method, host, đường dẫn đã escape, query, các giá trị header được phép và body đã giải nén nếu hỗ trợ. Giữ thứ tự giá trị của header lặp trong phạm vi ngữ nghĩa đã cam kết. Header bí mật và hop-by-hop được lọc trên bản dành cho detector, độ dài được tính lại. Origin nhận byte body gốc sau `ALLOW`, kể cả gzip và phần đuôi upload khi policy cho phép `PARTIAL`. [Chuẩn hóa](../internal/inspection/http_gate.go) · [Giải nén](../internal/inspection/decompress_gate.go) · [Dựng PCAP](../internal/inspection/requestpcap/builder.go)

Đưa kiểm tra dung lượng lên trước `Build`. Dùng chung phép tính chiều dài HTTP với serializer, tính cả 24 byte đầu PCAP, 16 byte đầu mỗi record, header Ethernet/IP/TCP, phân đoạn 1.200 byte và các packet cố định của hội thoại. Kiểm tràn số và trần capture. Đặt chỗ nguyên tử cho PCAP trước build, chuyển quyền giữ chỗ qua builder → queue → worker, trả phần dư sau khi biết chiều dài thật. Nếu ước lượng nhỏ hơn thực tế, dừng job trước khi ghi/submit, ghi lỗi nội bộ và thu hồi chỗ. Scratch là dung lượng tạm để serialize HTTP và tạo packet, gồm cả lúc buffer tăng dung lượng. Dùng ngân sách riêng toàn pool. Mức thử ban đầu bằng số builder × cận trên scratch của một request hợp lệ. Ghi cận và peak sử dụng theo MiB, thử trần nhỏ hơn để kiểm nhánh từ chối. Có thể ghi vào buffer cấp sẵn sau khi phép tính kích thước đã qua test golden.

**Kết quả cần đạt.** Job thiếu ngân sách PCAP không gọi builder, không tạo file. Tổng byte PCAP đã đặt chỗ của các job đang build, chờ và chạy luôn ≤ `QueueBytes`. So ba bản client → HTTP tái dựng từ PCAP → origin cho từng fixture. Các SID đã cam kết theo request cho kết quả tương đương ở H1/H2. Rule đòi byte gốc trên dây, HPACK/thứ tự frame, trạng thái giữa nhiều giao dịch hoặc nội dung response phải ghi riêng trong bảng phạm vi ruleset. Preflight đối chiếu giới hạn ứng dụng của Suricata (độ sâu reassembly và giới hạn body HTTP hiệu lực) với phạm vi M4 công bố. Dùng marker vô hại ở đầu và gần cuối body trong giới hạn để kiểm trực tiếp bằng SID. Đóng băng danh sách SID kỳ vọng cùng [ruleset M4](../deploy/request-gate/rules/request-gate.rules). Nếu sensor chỉ phân tích được một phần độ dài cam kết, sửa cấu hình sensor hoặc từ chối kích hoạt cấu hình đó. Response 204 trong PCAP là dữ liệu mô phỏng. `COMPLETE` chỉ mô tả việc kiểm xong bản request trong phạm vi đã công bố. Kiểm T03–T05, T09.

### 2.5. Worker Suricata, cô lập lỗi và phục hồi

**Chức năng cần cải tiến.** Mỗi slot worker sở hữu một session, một tiến trình, một socket, tối đa một job và một số phiên bản nội bộ tăng mỗi lần thay tiến trình. Pool giữ factory để tạo lại đúng slot. Chỉ worker rảnh đã qua handshake mới lấy job tiếp theo. Dùng deadline gốc của job khi chờ. Giữ giới hạn số job, số builder và byte kể cả khi chỉ còn một worker. [Vòng đời pool](../internal/inspection/requestworker/pool.go) · [Tiến trình và socket](../internal/inspection/requestworker/suricata.go)

| Trạng thái hoặc biến cố | Xử lý bắt buộc |
|---|---|
| Khởi động → sẵn sàng → bận | Xác minh đúng generation, ruleset/config hash và lệnh socket cần thiết. Chỉ một chủ sở hữu gọi `Run` cho slot. Worker *khỏe* gồm sẵn sàng hoặc bận. Worker *rảnh* nhận được job ngay. |
| Hủy trong queue hoặc lỗi trước khi giao cho detector | Hoàn tất job một lần, thu hồi chỗ khi đã tách job khỏi queue hoặc khi worker bỏ qua job đã hủy. Worker khỏe tiếp tục chạy. |
| Đang submit, đã submit, socket đứt hoặc trạng thái hoàn tất mơ hồ | Cách ly riêng slot. Cấm giao job tiếp theo. Suricata có thể vẫn đang đọc PCAP sau khi client hủy. Không tự chạy lại job mơ hồ. Gạt kết quả muộn của đời worker cũ. |
| Cách ly → khôi phục | Dừng tiến trình, đóng kết nối điều khiển và xác nhận `Wait` hoàn tất trước khi dọn dữ liệu hoặc dùng lại socket. Nếu chưa xác nhận được, giữ cách ly, giữ quota file và báo lỗi. Worker khác giữ kết nối và job đang chạy. |
| Khởi động lại lỗi nhiều lần | Một lần khởi động đồng thời mỗi slot. Đề xuất backoff 250 ms, nhân đôi đến 5 s, thêm jitter giới hạn, đặt lại backoff sau một job hợp lệ hoặc 60 s khỏe liên tục. Xác minh artifact của generation trước khi nhận job. Khi không còn worker khỏe, kết thúc sớm các job chưa giao với lý do sensor unavailable để engine còn thời gian áp policy. |
| Shutdown, rollback hoặc thay generation | Ngừng cấp job, hủy lịch phục hồi, đợi các job/tiến trình cũ kết thúc, giải phóng quota và socket. Callback cũ không được làm worker mới chuyển sang sẵn sàng. |

**Kết quả cần đạt.** Với hai worker, hủy A sau submit vẫn cho B trên worker kia nhận đúng verdict. C chạy thành công trên worker thay thế. PID của worker khỏe, listener và kết nối H2 của B giữ nguyên qua ít nhất một heartbeat báo suy giảm. Mất toàn bộ worker vẫn báo được `UNAVAILABLE` và hành động OPEN/CLOSE thực tế. Thử bằng đồng bộ tại thời điểm submit, handshake, `Wait` và heartbeat ở T06–T08, T14. Mục tiêu thời gian phục hồi ở mục 6.

### 2.6. Chứng minh Suricata đã kiểm xong đúng job

**Chức năng cần cải tiến.** Giữ đường chuẩn Suricata 7 gồm ACK của `pcap-file`, quan sát `pcap-current`, `pcap-file-list`, `pcap-file-number`, đọc EVE từ đúng thư mục job rồi gọi `NormalizeEVE`. Khi đọc các lệnh socket tuần tự, trạng thái có thể đổi giữa hai lần trả lời. Điều kiện trả `COMPLETE` còn cần EVE hợp lệ đến hết dòng, tuple synthetic đúng (cả chiều reply), `pcap_filename` khớp nếu có, `flow_id` EVE nhất quán nếu có và bản ghi `flow.state=closed`. ID flow của Suricata và ID dùng dựng tuple là hai định danh khác nhau. Duy trì ràng buộc `RequestID`, generation, ruleset/hash và đời worker đến lúc bàn giao kết quả. Hiện parser EVE chạy sau khi `Pool.Inspect` trả về. Khi evidence có thể lẫn job, cần chuyển kết quả xác minh về slot trước khi nó nhận job mới để cách ly đúng worker. [Socket client](../internal/inspection/suricata_socket/client.go) · [Thu kết quả](../internal/inspection/requestworker/suricata.go) · [Parser](../internal/inspection/requestworker/eve.go)

**Kết quả cần đạt.** Job sạch trả `COMPLETE` với 0 alert chỉ khi có bằng chứng hoàn tất. ACK đơn lẻ, EVE rỗng/thiếu/hỏng, file của job khác, dòng cuối dở hoặc timeout cho kết quả có lý do và không tăng bộ đếm kiểm tra đầy đủ. Giữ giới hạn 1 MiB/file, 64 KiB/dòng, 4.096 bản ghi và 128 alert ở parser. Chỉ thử giảm polling sau khi số liệu cho thấy thời gian chờ đáng kể. Tín hiệu file hoặc timer có thể đánh thức việc kiểm tra. Biến thể thay vòng chờ phải vượt T05, T06, T09 và tiêu chí hiệu năng mục 6.

### 2.7. Thư mục job, plaintext và thử nghiệm tmpfs

**Chức năng cần cải tiến.** Đối chứng filesystem hiện hành với tmpfs hữu hạn trên cùng đường dẫn `NGFW_REQUEST_WORKER_ROOT` trong lab, mặc định `/var/lib/ngfw/request-workers`. Giữ `ReadWritePaths`, user `ngfw-proxy`, thư mục 0700, PCAP 0600 và quyền của child như cấu hình production. Unit hiện đặt `MemoryMax=2G` cho proxy cùng các child. Ghi giới hạn thật của cgroup sau mọi override. Đặt hạn mức byte và inode cho mount. Chọn quota từ peak baseline cộng headroom ghi trong manifest, tính cả PCAP, EVE đang ghi và job cách ly. Tách dung lượng socket/log sống lâu với plaintext theo job trong phép đo. Duy trì một owner cho mỗi root, tên job do worker tạo. [Factory production](../cmd/ngfw-proxy/main.go) · [Unit systemd](../deploy/ngfw-proxy.service) · [Cấu hình sensor](../deploy/request-gate/suricata.yaml)

**Kết quả cần đạt.** Khi drain xong, số thư mục `job-*` trở về 0. Sau crash/restart, chỉ dọn job mồ côi dưới root do runtime sở hữu khi xác nhận tiến trình cũ đã dừng. ENOSPC, hết inode, thư mục không ghi được hoặc EVE quá trần không sinh `COMPLETE`. Báo byte plaintext đồng thời, thời gian tồn tại, shmem, swap và RAM toàn VM. Có đường quay lại filesystem gốc sau khi drain. Chọn tmpfs theo T11–T14 và số đo ở mục 6.

### 2.8. Engine quyết định và proxy thi hành

**Chức năng cần cải tiến.** Engine nhận `RequestContext` và `RequestInspectionResult` hữu hạn qua `evaluate_request`, ràng buộc instance/generation, request/connection, session khi đã xác định, policy/profile và ruleset/hash đã kích hoạt. Khi phục hồi worker hoặc đổi ruleset, bằng chứng thuộc bộ rule cũ không được tính `COMPLETE`. Engine kiểm lại policy trước khi cấp verdict. Proxy xác minh `DecisionID`, `RequestID`, generation, coverage và trạng thái hợp lệ trước `ReplayAfterAllow`. Tách verdict nội dung với `forward.reason_code` và HTTP status thực sau chuyển tiếp. [IPC](m4/GATE_IPC_V1.md) · [Quyết định](../internal/engine/gate_request.go) · [Kết quả chuyển tiếp](../internal/engine/gate_result.go)

**Kết quả cần đạt.** Khi origin khỏe, origin nhận đúng một bản của giao dịch được cho phép trong fixture, 0 giao dịch bị chặn hoặc chưa có quyết định hợp lệ. `ALLOW` theo fail-open lưu coverage và lý do thực, kể cả khi origin trả 200. Reply sai ID, hết hạn, IPC mất hoặc generation cũ không cấp quyền gửi. Kiểm bằng sổ giao dịch tại origin và tạm giữ reply engine với một `POST` có tác dụng đếm được ở T05, T08–T10.

### 2.9. Heartbeat, API, UI và bằng chứng theo request

**Chức năng cần cải tiến.** Sửa `Snapshot` và `RuntimeSupervisor` để phân biệt worker đang phục hồi với lỗi buộc thay toàn runtime như listener mất, descriptor/instance đổi hoặc shutdown. Khi generation đã active, giữ listener và pool còn phục hồi được, kể cả khi số worker khỏe tạm bằng 0 để engine còn áp được policy lỗi. Khi chuẩn bị generation mới vẫn đòi đủ worker. Heartbeat mặc định 1 s, TTL engine 5 s. Giữ trường `workers_ready` theo nghĩa worker *khỏe* cho client cũ, bổ sung gauge hữu hạn `idle`, `busy`, `recovering` và số restart. UI hiển thị `2/2`, `1/2 suy giảm`, `0/2 không thể kiểm tra` và heartbeat cũ/mất riêng. Cả hai worker bận là tải bình thường. [Supervisor](../internal/proxy/runtime.go) · [Health engine](../internal/engine/request_gate_runtime.go) · [Heartbeat](../internal/domain/request_gate_runtime.go)

Dùng các endpoint hiện có `/api/v1/request-gate/health`, `/api/v1/request-gate/capabilities` và `/api/v1/request-gate/evidence`. Từ session mở từng request bằng `RequestID`/ordinal, xem policy/generation, ruleset/hash, SID nếu có, coverage, lý do, verdict và kết quả forward nếu đã có. Khi chưa liên kết được session, giữ định danh request/connection và trạng thái chưa liên kết. RuntimeStore M2 vẫn ở phạm vi session. Evidence có TTL, giới hạn item/byte, phân trang và quyền truy cập hiện có. Không đưa raw query, header, body, PCAP hay khóa TLS vào IPC, log, UI hoặc nhãn metric. [DTO evidence](../internal/domain/request_gate.go) · [API](../internal/management/request_gate_api.go) · [Bộ đọc sự kiện](../web/src/useEventFeed.ts) · [Test UI M4](../web/tests/m4-events.test.tsx)

**Kết quả cần đạt.** Cùng một session H2 hiện được một request `ALLOW`, một `BLOCK` và một trường hợp coverage giảm với đúng lý do. Khi engine mất, UI báo dữ liệu cũ/không khả dụng. Giữ khả năng đọc evidence cũ thiếu trường mới. Các counter mới phải qua allowlist/giới hạn heartbeat và schema OpenAPI. Xuất histogram hữu hạn theo công đoạn ở kênh đo của lab để tránh tràn giới hạn 32 tên counter của heartbeat hiện tại. Kiểm T06–T08, T10, T12.

## 3. Bảng quyết định tại biên proxy–origin

Các hàng dưới giả định policy hiện hành vẫn chọn gate. `OPEN` cho lỗi inspection chỉ có tác dụng khi engine còn cấp được quyết định hợp lệ, request còn sống và proxy có thể replay an toàn. `PARTIAL` và `UNAVAILABLE` là mức coverage. HTTP status thành công là status thực của origin. [Hợp đồng engine](../internal/engine/gate_request.go) · [Replay](../internal/proxy/request_body.go)

| Tình trạng của request | Quyết định bắt buộc | Dấu hiệu dùng để nghiệm thu |
|---|---|---|
| Đã kiểm đủ, không có SID chặn | `ALLOW / COMPLETE` | Origin nhận một lần, body/hash và nonce đúng. |
| Đã xác nhận SID chặn của ruleset đang chạy | `BLOCK / COMPLETE` nếu đã kiểm đầy đủ, HTTP 403, `GATE_SIGNATURE_BLOCK` cả OPEN và CLOSE | Origin nhận 0, có SID và request ID. |
| Raw quá trần, decoded quá trần hoặc chạm tỷ lệ giải nén | `PARTIAL`. Chỉ `OPEN + OversizeAction=ALLOW_PARTIAL` được forward toàn body gốc. Các tổ hợp còn lại `BLOCK` 413. | Phân biệt `GATE_REQUEST_TOO_LARGE` với `GATE_DECOMPRESSION_LIMIT`, báo đúng byte đã giữ/đã giải nén. |
| Content-Encoding không hỗ trợ hoặc dữ liệu nén hỏng | Encoding không hỗ trợ có coverage `UNAVAILABLE`. Chỉ `OPEN + UnsupportedEncodingAction=ALLOW_PARTIAL` được forward, còn lại 503. Dữ liệu nén hỏng trả 400 với lý do `GATE_REQUEST_MALFORMED`. | Không tính sạch. Ca forward đối chiếu byte gốc. |
| Detector timeout, hết worker, đầy queue detector, EVE thiếu/sai | `UNAVAILABLE` với lý do tương ứng. Khi còn engine và deadline, OPEN cho phép chuyển, CLOSE chặn 503. | Origin tương ứng 1 hoặc 0. Khi client hủy trước verdict, 0 lần chuyển ở cả hai mode. |
| IPC engine hỏng, reply không hợp lệ hoặc stale | Không có `ALLOW` dùng được. Proxy trả 503 nếu client còn kết nối. Policy mới từ chối trả lý do policy phù hợp. | 0 request ứng dụng tại origin, không dựng giả verdict của engine. |
| `ALLOW` hợp lệ nhưng xác minh TLS origin thất bại | Giữ nguyên verdict nội dung, kết quả forward 502 và `TLS_UPSTREAM_VERIFY_FAILED`. | Có thể có TCP/TLS tại origin, phải có 0 HTTP request. |

## 4. Test và nghiệm thu chức năng

Mỗi ca dùng fixture vô hại, có nonce duy nhất trên đường dẫn thử và một bản ghi kỳ vọng chuẩn bị *trước* khi phát tải. Trong harness, nối nonce này với `RequestID` của gate qua đường dẫn đã rút gọn còn đủ nonce. Client không tự cấp ID cho engine. Origin đếm riêng lúc bắt đầu nhận HTTP và lúc xử lý xong giao dịch, ghi nonce, số byte, digest body raw và số lần thực hiện. Giữ một request đối chứng chạy được trước/sau mỗi ca chặn, chờ drain rồi đối soát cả hai sổ. Nhờ vậy một body bị gửi dở hoặc một origin đang tắt không thể làm ca chặn đạt nhầm. Với ca giữ verdict, test tạm dừng ở điểm đồng bộ ngay trước khi trả quyết định. Kiểm sổ origin trước rồi sau khi nhả điểm đồng bộ.

| Mã | Ca thử và cách tạo tình huống | Tiêu chí PASS và bằng chứng |
|---|---|---|
| T01 | Unit cho selector và VM WAN → địa chỉ công bố → DNAT → DMZ. Trộn policy chồng lấn, ALLOW có gate, deny ưu tiên hơn, BYPASS/metadata, M4 tắt và control M3 OFF/IDS/IPS tương thích. | Policy/đích/generation đúng với manifest. Job M4 chỉ xuất hiện ở nhánh cần inspect. Giữ kết quả M2/M3 và ghi snapshot route, counter cùng log origin. |
| T02 | TLS thật với trình duyệt hoặc client chuẩn xác minh chuỗi/SAN, H1.1 và H2. Thử sai SNI, sai Host, origin sai tên, sai CA, hết hạn, origin yêu cầu client certificate. | Ca hợp lệ nhận đúng site. Các ca lỗi có kết quả theo mục 2.2, không có HTTP ở origin. Lưu ALPN, loại lỗi và evidence forward tương ứng. |
| T03 | Corpus ba phía gồm URI percent-encoded, tham số query lặp, header lặp, cookie/token giả, body identity, gzip và zlib-deflate. Kiểm raw limit −1/đúng/+1, decoded-byte cap và ratio cap độc lập, encoding lạ và gzip hỏng. Thử cả bốn tổ hợp OPEN/CLOSE × BLOCK/ALLOW_PARTIAL ở các action liên quan. | Bảng fixture ghi URI/headers/body mà worker được phép thấy, digest raw/decoded và SID mong đợi. Suricata thật đọc PCAP golden, origin chỉ nhận nội dung được phép, kể cả phần raw sau prefix. Khớp mục 3, dữ liệu bí mật thử không xuất hiện trong evidence. |
| T04 | Unit/race cho sizing và admission với chiều dài HTTP 1.199/1.200/1.201 byte, hết item, thiếu 1 byte, đầy builder, request chunked, nhiều client, lỗi build, hủy đúng lúc chuyển quyền giữ chỗ. | Kích thước golden bằng kết quả serializer hoặc trong cận đã khai báo. Đếm build/submit bằng 0 nếu không giữ được chỗ PCAP. Không vượt trần và mọi gauge về 0 sau drain. Client thứ hai còn phần tài nguyên đã cấu hình khi client đầu chạm hạn mức riêng. |
| T05 | Trên **một** kết nối H2, phát song song checkout sạch, request khớp SID của ruleset test và stream bị reset trước verdict. Đảo thứ tự kết thúc. Lặp biến thể H1 keep-alive. | Cùng connection/session khi liên kết được, ID/ordinal riêng, đúng SID và verdict từng request. Khi giữ reply engine, origin chưa nhận byte HTTP nào của checkout. Sau `ALLOW` có đúng 1 giao dịch, request `BLOCK` và stream đã hủy có 0. |
| T06 | Hai worker thật. Hủy A sau ACK và trước verdict trong khi B đang xử lý trên slot khác. Giữ cửa sổ lỗi qua heartbeat, nhả B, chờ worker thay thế, gửi C và xác nhận C thực chạy trên slot vừa phục hồi. Dùng test đồng bộ để đảo thứ tự hủy/đọc EVE. | A không đến origin, B đúng verdict của B, C đúng verdict của C. Ghi worker ID, số đời, PID cũ/mới, thứ tự `Wait` → dọn job → tái dùng slot. PID khỏe, listener và kết nối của B không đổi. Không dùng EVE muộn của A. |
| T07 | Hủy trước submit, client rớt khi đang đọc body, queue đầy và worker chết lúc rảnh. Cho factory thất bại liên tiếp rồi phục hồi. Thử shutdown hoặc đổi generation lúc đang backoff. | Hủy trước submit có 0 submit. Đúng một tiến trình/slot và một lần giải phóng/job. Backoff có giới hạn, không bận vòng lặp. Số lần restart và số slot đang phục hồi khớp nhật ký. Sau shutdown không có child hay callback nhận job. |
| T08 | Với listener/engine khỏe, làm cả hai worker không thể inspect. Gửi request mới ở OPEN và CLOSE, sau đó cho một worker hồi phục. Chạy ca độc lập khi engine IPC mất. | Với OPEN, ghi `ALLOW / UNAVAILABLE` và origin nhận 1. Với CLOSE, ghi `BLOCK / UNAVAILABLE`, proxy trả 503 và origin nhận 0. Mất IPC trả 503 với 0 request tới origin ở cả hai mode. API/UI hiển thị đúng 0/2 rồi 1/2, reason/counter xuất hiện trên heartbeat mới. |
| T09 | Socket giả xác định thứ tự ACK, queue và EVE. Dùng EVE trống, file muộn, dòng dở, sai tuple/tên file nếu có, hai `flow_id` mâu thuẫn, thiếu closed-flow, vượt giới hạn, kết quả của đời cũ. Chạy cặp clean/marker trên Suricata 7 thật cho mỗi cơ chế chờ. | Chỉ job có chuỗi bằng chứng hợp lệ mới `COMPLETE`. Kiểm cả SID khi có alert và terminal flow khi 0 alert. Mọi ca thiếu/sai ghi reason ổn định, kể cả timeout. |
| T10 | Commit đổi policy/ruleset khi đang inspect, replay reply IPC cũ hoặc sai request, restart engine cùng generation lưu trên đĩa. Kiểm API/UI với nhiều request cùng session, evidence cũ thiếu trường mới và truy vấn evidence thiếu xác thực. | Không forward bằng quyết định cũ. UI truy được policy/generation/ruleset/SID/coverage/verdict/forward đúng request. Quyền đọc, TTL và phân trang hoạt động. JSON/CSV/log không chứa token/body/query thô của fixture. |
| T11 | Cùng corpus trên filesystem chuẩn và tmpfs. Làm đầy byte và inode riêng trên mount lab. Thử EVE quá trần, lỗi ghi trước submit và restart khi còn job. | Không sai verdict hay mất kiểm soát quota. Quét root sau drain/restart xác nhận dọn đúng job của mình. Không gỡ socket của worker sống. Có số liệu plaintext, shmem và hành vi OPEN/CLOSE đối với lỗi inspection. |
| T12 | Kiểm phép đo với một kết nối TLS mới mang nhiều stream, xen clean/block/timeout và origin lỗi sau ALLOW. Lặp A/A cùng cấu hình để đo độ nhiễu, sau đó so A bật/tắt probe ở cùng tải để đo chi phí theo dõi. | Số handshake bằng số handshake quan sát thật. Số request khớp ledger và histogram có số mẫu, đơn vị. Với request có verdict, đo thêm từ lúc nhận request đến ngay trước khi proxy trả chặn hoặc bắt đầu forward để được tổng thời gian giữ request. Chi phí probe được định lượng trước khi so A/B. |
| T13 | Ba tải ở mục 6, thêm 30 phút tải ổn định trộn upload, hủy và restart lặp lại, sau đó idle 10 phút. | Không OOM, hết inode ngoài các ca chủ đích hoặc mất worker quá thời hạn hồi phục đã chốt. Slot/byte logic/job còn lại bằng 0 sau drain. Kiểm RAM theo ngưỡng mục 6, ghi cả FD, goroutine và số child trước/sau soak. |
| T14 | Thử rollback từ biến thể tmpfs hoặc chờ mới, cả khi có job đang chạy. Thử prepare thiếu worker/sai hash, reload generation và phục hồi lại cấu hình cũ. | Candidate lỗi không được thăng Running. Sau rollback chỉ generation hợp lệ phục vụ, đúng ruleset, đúng worker, không còn job/socket mồ côi hay request chuyển hai lần. Chạy lại clean/block, một H2 connection và control M3. |

**Các lớp test.** Unit/golden và fake socket chạy trên máy phát triển để tái lập thứ tự sự kiện. Dùng Go race cho pool, supervisor và IPC trên Linux. Dùng VM/netns có TPROXY, DNAT, Suricata 7, client TLS và origin thật cho kết luận về đường đi dữ liệu. Dùng test web và một lần đối chiếu UI với response API thật cho health/evidence. Những lệnh dưới có sẵn để chạy hồi quy. Khi triển khai, bổ sung T04, T06–T09 và bộ đo vào harness rồi lưu lệnh/phiên bản thực chạy.

~~~sh
go test -count=1 ./internal/proxy ./internal/inspection/... ./internal/gateipc ./internal/engine ./internal/management
go test -race -count=1 ./internal/inspection/requestworker ./internal/proxy ./internal/gateipc
go test ./internal/inspection/requestworker -run '^$' -fuzz FuzzNormalizeEVENoPanic -fuzztime 30s
go vet ./...
npm --prefix web test
npm --prefix web run build
python -m unittest discover -s tests/integration/m4 -p test_health_poll.py -v
~~~

Kế thừa runner cho inbound DNAT/TLS và các suite `h2-isolation`, `body-limits`, `mtls-recheck` trong lab Linux. Collector `verify-m4-linux.sh` thu preflight. PASS của ca traffic cần assertion client, engine và origin của chính ca đó. Một ca `SKIP` cần ghi lý do và chạy lại ở môi trường hỗ trợ trước khi ký. [Hướng dẫn lab và lệnh](../tests/integration/m4/README.md) · [Runner inbound](../tests/integration/m4/lab_inbound_tls.py) · [Mẫu bằng chứng](../tests/integration/m4/EVIDENCE_TEMPLATE.md)

## 5. Mô-đun đo lường và định nghĩa chỉ số

**Chức năng cần cải tiến.** Đặt timestamp monotonic ở hai đầu từng công đoạn tại đúng tiến trình. Xuất histogram số bucket cố định, count/sum và số lỗi. Lấy mẫu trace trong lab để truy một request chậm. Chỉ dùng nhãn hữu hạn như công đoạn, H1/H2, trạng thái cuối và biến thể. `RequestID`, nonce, URI, client IP và PID không làm nhãn histogram. Mốc UTC dùng đối soát ledger giữa máy, khoảng thời gian được tính trên cùng đồng hồ.

| Đồng hồ | Mốc bắt đầu → kết thúc | Số đi kèm để đọc kết quả |
|---|---|---|
| TLS downstream và upstream | Bắt đầu → xong từng handshake thực. Upstream đo cả dial TCP và TLS riêng khi mở mới. | Kết nối mới, resumed, reuse, ALPN, handshake lỗi. H2 tách request/stream khỏi kết nối. |
| Admission, đọc, chuẩn hóa, giải nén | Đo riêng từ lúc vào gate đến khi lấy hoặc bị từ chối slot, từ trước khi đọc body đến khi đủ raw/prefix, và thời gian chạy normalize, decode từng bước. | Slot từ chối, số byte đã giữ/raw/decoded, tỷ lệ nén, lý do partial. |
| PCAP, queue, I/O | Đo riêng thời gian ước lượng/đặt chỗ, thời gian build, thời gian enqueue → dequeue và thời gian tạo job → đóng PCAP trước submit. | Byte đặt chỗ/thực, scratch peak, độ sâu queue, số file và byte đã ghi. Trong code hiện tại build đứng trước enqueue. |
| Sensor và EVE | Đo riêng từ gửi `pcap-file` đến ACK, từ ACK đến lần đầu *quan sát* queue/current rỗng và depth=0, rồi thời gian đọc, kiểm terminal và chuẩn hóa EVE. Ghi thêm tổng từ submit → evidence dùng được. | Số vòng poll và RPC/job, thời gian chờ EVE xuất hiện, lỗi, SID và completed. Khoảng ACK→quan sát gồm cả scheduling, polling và độ trễ ghi file. |
| Quyết định và forward | Đo từ gửi `evaluate_request` đến khi proxy kiểm xong reply. Với request được chuyển, đo đến byte phản hồi đầu tiên từ origin và đến khi xong body. | Số IPC lỗi, verdict, coverage, status origin, reuse upstream và lần forward. Request chặn không có mẫu upstream. |
| Trải nghiệm phía client | Thời điểm phát theo lịch → byte phản hồi đầu tiên (TTFB), rồi → xong giao dịch. Ghi thêm lúc thực gửi để thấy độ trễ ở máy tạo tải. | p50/p95/p99 theo workload/protocol/outcome, số timeout/reset và mẫu thực. Không cộng các p99 của từng bước để suy ra p99 toàn tuyến. |

**Kết quả cần đạt.** Đối chiếu được số request đã phát với outcome cuối và chi phí của lượng công việc đó. Định nghĩa `N_selected` từ manifest client cho mọi request thuộc policy cần inspect, kể cả bị từ chối, timeout và hủy. `N_full` đếm đúng một lần mỗi request có evidence `completed=true`, `coverage=COMPLETE`, đúng ruleset/generation và verdict khớp fixture (cả ALLOW lẫn BLOCK). `N_eligible` là tập con xác định trước từ fixture hợp lệ nằm trong giới hạn, không bỏ mẫu chỉ vì quá tải. Báo `N_full/N_selected` và tỷ lệ full trong `N_eligible`. Liệt kê riêng PARTIAL, UNAVAILABLE, hủy, lỗi trước định danh, BYPASS/NOT_REQUESTED và lỗi chuyển tiếp. Một lỗi origin sau ALLOW là thuộc tính của forward, không tạo request thứ hai. Thiếu outcome hoặc mất trang evidence làm lượt đối soát không hợp lệ. Khi tải vượt sức chứa lịch sử, đọc theo cursor đủ nhanh, cùng tần suất ở các bản, và lưu sổ test đã rút gọn.

## 6. Benchmark CPU, RAM, độ trễ và công suất

### 6.1. Các bản so sánh và điều kiện chạy

| Bản | Thay đổi duy nhất của phép so | Quyết định cần trả lời |
|---|---|---|
| A | KLTN hiện hành, M4 bật, Suricata 7, filesystem xác định bằng `findmnt -T`. Chạy A/A cùng cấu hình bằng chỉ số ngoài tiến trình, rồi bật/tắt probe ở bản A để định lượng chi phí. Các cặp so bản triển khai dùng cùng bộ probe. | Chi phí nền, độ nhiễu và công suất bền của từng workload. |
| B1 so A | Cô lập/khôi phục theo worker và sửa heartbeat/supervisor, cùng đường PCAP, storage và polling. | Request đang chạy ở worker khỏe và request tiếp theo ở worker thay thế có nhận đúng verdict qua proxy thật? |
| B2 so B1 | Thêm admission theo byte cho HTTP, scratch và PCAP trước build. Giữ filesystem và polling của B1. | Khi nhiều upload đồng thời, có giảm build vô ích và RAM mà vẫn kiểm đủ request hợp lệ? |
| C so B2 | Cùng binary và config của B2, chỉ đổi backing filesystem job sang tmpfs có quota. | Lợi ích latency/CPU có đáng với shmem và headroom VM đã tiêu thụ? |
| D so bản được chọn | Chỉ thử nếu phép đo công đoạn cho thấy chờ kết quả chi phối. Thay duy nhất chiến lược chờ, giữ điều kiện hoàn tất ở mục 2.6. | Có giảm p99 hoặc số RPC mà vẫn xác nhận được đúng job sạch/có marker? |

Manifest mỗi cặp phải ghi source hash **và diff hoặc hash cây nguồn nếu dirty**, checksum binary, Go/kernel/nft/Suricata và build flags, vCPU/RAM, CPU governor/quota, hệ thống file/mount/swap, `MemoryMax`, ruleset/YAML/hash, policy/profile/fail mode/generation tương ứng, chứng thư công khai, topology, số worker, timeout, ngưỡng body và quota. So cùng máy/VM, cùng seed, lịch phát, số kết nối, tỷ lệ TLS dùng lại, nội dung, mức log và chế độ M3. Khi lab dùng namespace chung kernel, tách client/origin bằng cgroup riêng và ghi CPU của chúng. Chạy đối chứng TLS relay hoặc M4 OFF riêng để ước lượng chi phí TLS/mạng. Quyết định tối ưu luôn so giữa hai bản cùng bật gate.

### 6.2. Ba tải bắt buộc

| Tải | Fixture và cách phát | Kết quả cần đọc |
|---|---|---|
| W1 — nhiều GET nhỏ H2 | `GET /products/<id>` không body, response cố định 1 KiB. Đo H2 với 1, 8, 32 stream trên một kết nối, rồi nhiều kết nối. Giữ một cell H1.1 keep-alive và một cell TLS mới/request để định lượng handshake. | Chi phí PCAP/request, số poll/job, p95/p99 khi nhiều stream và độ trễ khi tải thấp. |
| W2 — checkout JSON | `POST /checkout` với JSON 2 KiB, 4 và 16 client đồng thời, H1.1 và H2. Dùng manifest seed cố định với 95% ca sạch và 5% ca khớp SID thử đã biết. Origin đếm giao dịch theo nonce. Tắt tự retry ở máy phát. | CPU-ms/full, p99, goodput, độ chính xác SID và số giao dịch thực. |
| W3 — upload đồng thời | 4, 16 và 32 upload từ nhiều client, thêm một client chạm hạn mức riêng. Cell chuẩn dùng raw 48 KiB khi trần 64 KiB, thêm gzip hợp lệ có decoded size và ratio nằm trong trần. Cell ép giới hạn riêng dùng cap−1/cap/cap+1, body vượt trần và stream hủy có chủ đích. | Peak PSS/cgroup/VM, byte đang giữ, lượng build tránh được, quota plaintext, khả năng phục vụ client khác và outcome theo policy. |

Trong pilot A, tăng tốc độ phát đến khi queue tăng liên tục, mất coverage hoặc vượt deadline. Chọn mức cao nhất còn ổn định đã kiểm làm **mức tải bền** của workload. Cố định lịch phát ở 30% và 70% mức đó cho mọi biến thể. Thêm một lượt burst ở 120% để đo ứng xử quá tải. Ghi offered/achieved RPS, concurrency thực, request bỏ lỡ lịch và CPU máy phát. Máy phát phải giữ lịch cả khi server chậm, ghi request chờ, timeout hoặc bị hủy. Khi máy phát là nút thắt, lượt đó chưa đủ điều kiện so sánh.

Đề xuất ít nhất 6 cặp cho mỗi điều kiện đo dùng để quyết định (mỗi cell), cân bằng 3 AB/3 BA, lưu thứ tự chọn ngẫu nhiên. Warm-up tối thiểu 30 s và đến khi worker/queue ổn định, đo tối thiểu 120 s và 2.000 request/cell/lượt để đủ mẫu đuôi, kéo dài nếu tải thấp. Drain hoàn toàn, xác minh worker, job root và health trước mỗi lượt. Dùng cùng cách warm cache filesystem, session TLS và cấu hình GC ở A/B. Cold start, phục hồi sau lỗi và soak chạy riêng. Báo trung vị của chênh lệch hoặc tỷ số **theo cặp**, khoảng giữa các lượt và khoảng tin cậy 95% lấy mẫu lại theo cặp. Lưu p95/p99 từng lượt với số mẫu, báo timeout bên cạnh latency của các request hoàn thành.

### 6.3. CPU, RAM và I/O cần thu

| Đại lượng | Cách lấy trên Linux và đơn vị | Cách đọc |
|---|---|---|
| CPU của đường M4 | Dùng `systemctl show -p ControlGroup --value` để tìm cgroup v2 của proxy và engine, lấy chênh `usage_usec` trong `cpu.stat` ở hai biên cửa sổ. Ghi user/system, throttling. Worker Suricata là child trong cgroup proxy. Dùng `pidstat` hoặc `/proc/<pid>/stat` để phân bổ giữa proxy và từng child, theo cặp PID/starttime khi restart. | `CPU-ms/full = (Δusage_usec_proxy_cgroup + Δusage_usec_engine_cgroup) / (1000 × N_full)`. `% một vCPU = 100 × Δusage_usec / (1.000.000 × giây đo)`, có thể trên 100%. Báo CPU API/collector, M3, client và origin riêng. Không cộng child lần hai. Nếu `N_full=0` ghi N/A và tổng CPU thực. |
| CPU toàn VM | Lấy `/proc/stat` hoặc `mpstat` mỗi giây trên guest, ghi busy, iowait, steal và số vCPU. | Báo % theo tổng vCPU của VM cùng với % một vCPU của từng service. Ghi riêng phần phát tải khi các peer chung VM. |
| RAM tiến trình | Mỗi 1 s đọc `Rss` và `Pss` từ `/proc/<pid>/smaps_rollup` của proxy, engine và toàn bộ worker sống. Ghi PID/đời worker, baseline idle và số mẫu. | Cộng PSS **cùng thời điểm** rồi lấy peak. Báo MiB, median và peak đã lấy mẫu. Dùng cgroup để bao quát spike giữa hai mẫu hoặc child sống ngắn. |
| RAM cgroup và toàn VM | Thu `memory.current`, `memory.peak`, `memory.max`, `memory.events`, `memory.stat` (anon/file/shmem), swap cgroup. Tạo cgroup lab mới mỗi cell hoặc reset peak đúng khả năng kernel trước khi đo. Tại VM lấy `MemTotal`, `MemAvailable`, `Shmem` và swap in/out mỗi 1 s. | Báo peak tuyệt đối, chênh idle, min MemAvailable, OOM/oom_kill, swap. Nếu peak không reset được, ghi rõ cửa sổ hợp lệ và peak lấy mẫu riêng. Không cộng dung lượng tmpfs một lần nữa vào PSS hay cgroup để ra tổng RAM. |
| I/O và plaintext | `io.stat`/`pidstat -d`, số file, byte logic PCAP/EVE ghi/đọc, inode và block dùng trên mount. Đo byte sống đồng thời tại các mốc tạo, submit, đọc xong và dọn. Chụp `df -B1`, `df -i` và `findmnt`. | Báo I/O vật lý và byte logic riêng. Lấy peak plaintext và thời gian từ tạo đến dọn, kể cả khi worker bị cách ly. Đối chiếu byte đặt chỗ với bộ nhớ và file thực. |
| Công suất và chất lượng | `goodput = N_full / giây đo`, request/s được phát, nhận, ALLOW/BLOCK, reject/timeout và tỷ lệ coverage mục 5. Ghi p50/p95/p99 của thời gian giữ request, TTFB và toàn giao dịch. | Đọc cùng sổ origin, CPU-ms/full, RAM đỉnh và tỷ lệ lỗi. Công bố kết quả tải hợp lệ, burst, fail-open và request bị hủy. |

Dùng cùng tần suất thu trên mọi bản. `cpu.stat` đọc trước/sau cửa sổ, các chuỗi tài nguyên lấy mỗi 1 s và lưu UTC + monotonic. Mở cửa sổ khi hết warm-up và không còn job warm-up. Dừng phát ở cuối cửa sổ, drain các request đã phát và thu tiếp CPU/byte tới job cuối. Dùng cùng khoảng thời gian đã bao gồm drain để tính goodput và CPU, xuất thêm thời gian phát và drain riêng. Thu `pprof`/trace chi tiết ở lượt chẩn đoán riêng nếu số liệu gợi ý một công đoạn.

### 6.4. Ngưỡng chấp nhận đề xuất

Ghi các ngưỡng vào manifest trước khi đo trên VM đã chọn. Đây là tiêu chí quyết định phát hành. Kết quả thực tế của mỗi bản phải đi kèm số mẫu và độ dao động.

| Điều kiện | Ngưỡng đề xuất | Khi không đạt |
|---|---|---|
| Tính đúng và coverage | 0 request bị chặn hoặc chưa có ALLOW đến origin, 0 forward trùng, 0 nhầm ID/SID/generation, 0 báo sạch thiếu terminal evidence. Ở tải thường, 100% fixture đủ điều kiện được kiểm đủ, outcome của tất cả fixture khớp kỳ vọng. | Dừng phát hành. Giữ bằng chứng lần lỗi kể cả khi recheck đạt. |
| Cô lập/phục hồi | 100/100 chu kỳ hủy sau submit không ảnh hưởng verdict của B. Với lab 2 worker, factory khởi động lại thành công ngay lần đầu và startup timeout 10 s, mục tiêu p95 từ phát hiện lỗi tới slot sẵn sàng ≤12 s. Báo cả max và số lần thử. Health hiển thị suy giảm trong ≤2 heartbeat khi IPC khỏe. | Chưa nghiệm thu B1. Lỗi factory kéo dài được đánh giá bằng giới hạn backoff, báo suy giảm và khả năng hồi phục sau khi bỏ lỗi. |
| Chi phí theo dõi và hồi quy | Ở tải thường, bật probe trên A chỉ được làm trung vị CPU-ms/full và p99 TTFB tăng ≤5% so với tắt probe. Với bản chọn so A, mỗi W1–W3 ở cùng offered load có p95/p99 TTFB và CPU-ms/full tăng ≤5%, goodput giảm ≤5%, không thêm lỗi/timeout. | Nếu nhiễu A/A vượt biên, chỉnh collector hoặc tăng số lượt. Nếu CI cắt qua biên hồi quy, ghi chưa đủ bằng chứng. |
| RAM và tải lâu | Các trần logic không bị vượt, 0 OOM/oom_kill, 0 child/job mồ côi. Peak tổng PSS và peak cgroup proxy ở tải thường tăng ≤10% so A. Tại đỉnh, VM lab còn `MemAvailable ≥15% MemTotal`. Sau soak + 10 phút idle, PSS gộp ≤ mốc idle đã warm của cùng bản + số lớn hơn giữa 10% mốc đó và 16 MiB. | Truy phần tăng qua heap, shmem, file cache, child và FD. Ghi swap phát sinh mới. Nếu baseline thiếu headroom, điều chỉnh lab rồi đo lại cả cặp. |
| Giá trị của thay đổi hiệu năng | B2 ở cell ép hạn mức có 0 build cho job bị từ chối trước build. Để chọn tối ưu tùy chọn C hoặc D, cần ít nhất một tải mục tiêu đăng ký trước cải thiện ≥10% p99 TTFB hoặc CPU-ms/full, CI 95% của chênh lệch nằm về phía có lợi, đồng thời vượt các điều kiện trên. | Có thể phát hành B1 vì tính sẵn sàng dù hiệu năng trung tính. Nếu tmpfs/polling chỉ cải thiện số RPC hoặc byte ghi mà không đạt ngưỡng, giữ phương án đã đạt trước đó. |

## 7. Trình tự bàn giao, bằng chứng và quay lại phiên bản trước

1. **Thu baseline và khóa kết quả kỳ vọng.** Chốt manifest, catalog fixture/SID, phiên bản ruleset, sơ đồ VM, ba tải và ngưỡng. Cài probe của mục 5, vượt T12 và chạy A/A. Chụp Running/Candidate, listener, route, worker, mount và trạng thái M3 trước thử nghiệm.
2. **Bàn giao độ sẵn sàng.** Thực hiện vòng đời worker và cập nhật supervisor/heartbeat trong cùng bản B1. Chạy T01, T02, T05–T10, T14 ở lớp test phù hợp, kể cả Suricata thật, rồi đo B1/A. Pha prepare cần toàn bộ worker sẵn sàng.
3. **Bàn giao giới hạn byte.** Bổ sung default/validation, tính kích thước, hạch toán và test hồi quy cho config/snapshot cũ. Vượt T03, T04, T07, T13. Đo B2/B1 và so lại bản chọn với A, cùng corpus, policy và origin.
4. **Thử storage, sau đó xét cơ chế hoàn tất.** Dùng cùng binary B2 để thử C, gồm ca đầy mount. Chỉ mở thử D khi trace cho thấy thời gian chờ chi phối. Ghi quyết định chọn hoặc loại từng phương án và lý do.
5. **Nghiệm thu bản chọn.** Khởi tạo T01–T14 ở trạng thái `NOT_RUN`, chạy trên cùng phiên bản bàn giao, cập nhật ma trận với `PASS`, `FAIL`, `PARTIAL` hoặc `NOT_RUN`, ghi rõ unit, VM hay A/B. Giữ trạng thái các hạn chế ECH và NAT lịch sử đến khi có bằng chứng riêng. Nếu một thử nghiệm C/D bị loại, N/A chỉ áp cho nhánh tùy chọn đó. Bản gốc được chọn vẫn phải đạt các ca chức năng liên quan. Khi lỗi, ngừng cấp job cho generation thử, drain hoặc kết thúc job theo policy, đợi child dừng rồi mới tháo tmpfs/đổi binary. Khôi phục cấu hình và artifact cũ, kiểm preflight, health, routing, M3 và clean/block với log origin trước khi kết thúc.

Bộ bằng chứng dự kiến đặt dưới `artifacts/m4-optimization-<run-id>/`. Mỗi cell lưu `manifest.json`, lịch/tập request có seed, `client.jsonl`, `origin.jsonl`, evidence rút gọn theo ID, `stages.json`, `resources.csv`, health trước/trong/sau, kết quả per-case và lệnh kèm exit code. `RESULTS.md` ghi cỡ mẫu, trung vị/CI và giới hạn phép đo. Mỗi dòng có workload, tải, variant/cặp, số gửi, số đủ điều kiện, `N_full`, coverage, SID/verdict sai, số tới origin sai, p95/p99, CPU-ms/full, peak PSS/cgroup, min RAM còn khả dụng, peak plaintext và quyết định. Lưu trace chi tiết bằng fixture tổng hợp theo nhu cầu lab, tránh lưu khóa TLS, token hoặc payload thật.

**Tài liệu tham chiếu.** Giao thức PCAP/socket dựa trên [Suricata 7 Unix socket](https://docs.suricata.io/en/suricata-7.0.12/unix-socket.html). Cách mô tả ranh giới buffer/tiếp tục của HTTP proxy tham khảo [Envoy External Processing](https://www.envoyproxy.io/docs/envoy/v1.38.5/api-v3/extensions/filters/http/ext_proc/v3/processing_mode.proto). Bộ test chứng thư và phép đo tách chi phí TLS tham khảo [NDSS — The Security Impact of HTTPS Interception](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/security-impact-https-interception/) và [USENIX ATC — mmTLS](https://www.usenix.org/conference/atc24/presentation/yoon). Với nhu cầu quan sát thụ động bằng key material do endpoint cung cấp, xem [nghiên cứu về giải mã TLS có chọn lọc](https://arxiv.org/abs/2104.09828).
