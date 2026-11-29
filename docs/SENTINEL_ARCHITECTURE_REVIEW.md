# Kiến trúc SENTINEL NGFW — bản rà soát M1–M5

**Cập nhật:** 29/11/2026 · **Trạng thái:** Đề xuất để duyệt.

Tài liệu mô tả code trong workspace, các bằng chứng đã có và những thay đổi có thể cân nhắc. Các đề xuất ở phần 9 chưa được triển khai trong lượt này. Build đang chạy ở mỗi môi trường cần được đối chiếu riêng với source.

## 1. Tổng quan

SENTINEL là firewall Linux. Kernel thực hiện chuyển tiếp, theo dõi kết nối và áp luật nftables. `ngfw-engine` tạo và kích hoạt cấu hình, theo dõi trạng thái và điều phối các dịch vụ. Mỗi luồng chỉ đi vào nhánh kiểm tra mà policy của luồng đó yêu cầu.

```mermaid
flowchart LR
    Client["LAN / WAN / DMZ"] --> K["Linux: nftables, conntrack, routing"]
    K -->|"FORWARD sau khi được phép"| Dest["Máy đích"]
    K -->|"NFLOG hoặc NFQUEUE"| M3["Suricata M3"]
    M3 -. "packet verdict trong IPS" .-> K
    M3 -. "EVE" .-> E["ngfw-engine"]
    K -->|"TPROXY khi policy chọn M4"| P["ngfw-proxy"]
    P <-->|"quyết định kết nối và request"| E
    P -->|"request cần kiểm tra"| W["Suricata Request Worker"]
    W -->|"kết quả kiểm tra"| P
    P -->|"kết nối upstream"| Dest
    K -->|"INPUT tới listener được công bố"| LB["HAProxy M5"]
    LB --> Dest
    K -. "conntrack events" .-> E
    UI["Web UI"] <-->|"HTTP / WebSocket"| API["ngfw-api"]
    API <-->|"Unix IPC"| E
    E -->|"apply / reconcile"| K
    E -->|"cấu hình và trạng thái"| R["FRR / Keepalived"]
    R -->|"route / VIP"| K
```

Nhánh M3 trong sơ đồ là đường quan sát hoặc kiểm tra inline của gói FORWARD. IDS nhận bản sao và gói tiếp tục đi tới đích. IPS trả verdict cho gói trong queue.

### 1.1 Thành phần chạy và quyền sở hữu

| Thành phần | Trách nhiệm | Quyền và giao tiếp |
|---|---|---|
| Linux nftables | M1/M2 filter, NAT và guard, điểm chọn M3/M4, admission cho một số dịch vụ M5 | Engine tạo luật. Kernel áp luật. |
| Linux conntrack | Tuple hai chiều, NAT, TCP state và timeout của kernel | Engine đọc event/snapshot, có thao tác thu hồi theo đúng định danh. |
| `ngfw-engine` | Running, lần kích hoạt cấu hình, session runtime, giám sát sensor, quyết định M4 và điều phối M5 | Sở hữu dataplane của SENTINEL. Unit giới hạn `CAP_NET_ADMIN`. |
| `ngfw-api` | HTTP/WS, xác thực, Candidate, chuyển yêu cầu quản trị qua IPC | Unit chạy user `ngfw` với capability bound rỗng. |
| Web UI | VLAN, zone, route, NAT, policy, security profile, Sessions, Events và trạng thái M5 | Gọi API; runtime và trạng thái áp dụng do engine cung cấp. |
| Suricata M3 | Kiểm tra gói và luồng mạng theo ruleset; phát EVE | IDS qua NFLOG, IPS qua NFQUEUE. |
| `ngfw-proxy` và Request Worker | Xử lý kết nối được chọn bởi TPROXY, HTTP/TLS và kiểm tra request đồng bộ | Proxy gọi engine qua Gate IPC; worker Suricata chạy theo pool. Unit proxy có capability riêng để dùng transparent socket. |
| FRR | BGP, OSPFv2, BFD, RIB/FIB động | Chạy service riêng; FRR ghi route học được, M1 quản lý static route. |
| HAProxy | Listener TCP/HTTP, TLS delivery, backend pool, kiểm tra sức khỏe | User dịch vụ riêng. Engine giới hạn ingress/egress bằng nftables. |
| Keepalived | VRRP, role và VIP; gọi helper kiểm chứng readiness | Keepalived sở hữu VIP. Helper `ngfw-ha-health` đọc readiness của engine. |

Nguồn: [startup engine](../cmd/ngfw-engine/main.go), [startup API](../cmd/ngfw-api/main.go), [unit engine](../deploy/ngfw-engine.service), [unit API](../deploy/ngfw-api.service), [unit proxy](../deploy/ngfw-proxy.service).

### 1.2 Phân loại đường đi

| Đường đi | Ví dụ | Thành phần xử lý |
|---|---|---|
| `IN` | Máy quản trị vào SSH/Web của NGFW | Gói đến địa chỉ local. Kernel và dịch vụ local xử lý. Engine có thể quan sát conntrack. |
| `OUT` | Bản thân firewall mở kết nối ra mạng | Socket tạo tại firewall. Kernel định tuyến gói OUTPUT. |
| `FORWARD` trực tiếp | LAN truy cập máy WAN, hoặc WAN qua DNAT đến DMZ | Kernel định tuyến và áp M1/M2. Chỉ có M3 khi policy chọn IDS/IPS. |
| Dịch vụ qua M4 | WAN truy cập HTTPS công bố, Request Gate bật | Gói vào được chuyển đến proxy local. Proxy sở hữu hai đầu kết nối, áp quyết định M4 trước khi gửi HTTP tới origin. |
| Dịch vụ qua HAProxy | Một frontend cân bằng tải M5 | Gói vào listener local. HAProxy chọn backend và tạo kết nối ra. |

Với phiên DNAT, engine dùng đích hiệu lực sau DNAT để phân loại. Vì vậy đích công bố mang IP firewall vẫn có thể là một phiên FORWARD nếu origin thực tế nằm sau firewall. Dòng session liên kết với M4 cũng có thể biểu diễn kết nối logic qua firewall. Đọc tuple và evidence đi kèm trước khi suy ra hook kernel từ một dòng UI.

Nguồn: [phân loại runtime](../internal/engine/runtime_tracking.go), [ánh xạ kết nối M4 với session](../internal/engine/gate_lookup.go).

## 2. M1 — Mạng, forwarding và NAT

**Thành phần:** `internal/config` nhận và kiểm tra intent; `internal/dataplane` biên dịch và áp cấu hình Linux; `internal/connectivity` chuẩn hóa thông tin zone và so khớp policy; màn hình Mạng thao tác Candidate.

- **Interface/VLAN:** interface mang địa chỉ và mode, zone gom các interface theo vai trò. VLAN interface cần đúng parent và VLAN ID. Phân loại zone phụ thuộc cấu hình thực tế của các interface và prefix.
- **Định tuyến:** cấu hình IP forwarding và static route. Linux chọn interface/next hop từ FIB. Khi có M5, FIB có thể chứa cả route động do FRR cài đặt.
- **Giới hạn và NAT:** block nguồn sớm ở PREROUTING, DNAT đổi đích cho dịch vụ công bố, forward policy quyết định quyền đi qua, SNAT/MASQUERADE đổi nguồn ở POSTROUTING nếu khớp. DNAT còn có guard giới hạn phạm vi zone.
- **Kích hoạt:** dataplane controller giữ thông tin snapshot được áp dụng. Thay đổi được biên dịch và đối chiếu với runtime. Rollback quay về cấu hình đã ghi nhận bằng cùng cơ chế áp dụng.

### 2.1 Thứ tự các hook chính của gói IPv4 đi qua

| Giai đoạn | Priority | Xử lý |
|---|---:|---|
| PREROUTING | `-150` | Guard block nguồn M1. |
| PREROUTING | `-100` | DNAT khi cấu hình khớp. |
| PREROUTING | `-95`, `-90` | Guard và selector M4, nếu đã cài. Selector có thể đưa gói vào proxy local. |
| Routing | — | Chọn đích local, TPROXY hoặc tuyến FORWARD. |
| FORWARD | `-20`, `-15`, `-5` | Runtime guard, guard ứng dụng M3 nếu bật, guard phạm vi DNAT. |
| FORWARD | `0` | Luật L3/L4 M1/M2, kể cả cache cho phiên đủ điều kiện. |
| FORWARD | `+10` | Hook inspection M3 cho policy được chọn. Một accept ở base chain trước vẫn có thể đi tới hook này. |
| POSTROUTING | `+100` | SNAT/MASQUERADE nếu được cấu hình. |

Các bảng và chain trên phụ thuộc tính năng đã bật. Khi M4 chọn TPROXY, kết nối client rẽ vào socket local trước khi đến các chain FORWARD. Guard DNAT cần có tương đương ở đường chọn proxy vì lý do đó.

Nguồn: [compiler M1](../internal/dataplane/compiler.go), [compiler M2](../internal/dataplane/compiler_m2.go), [schema M3](../internal/dataplane/inspection_schema.go), [selector TPROXY](../internal/dataplane/compiler_m4_tproxy.go), [kích hoạt M4](../internal/dataplane/activation_m4.go).

## 3. M2 — Phiên, tuple và quyết định L3/L4

| Thành phần | Dữ liệu và nhiệm vụ |
|---|---|
| `internal/conntrack` | Đọc event, truy vấn theo tuple/identity và dump có giới hạn. Giữ thông tin thiếu trường thay vì tự điền bằng suy đoán. |
| `internal/flow` và `internal/session` | Định danh, original/reply/translated tuple, danh mục tra cứu và aliases phục vụ tương quan NAT. |
| `internal/connectivity` | Sắp xếp và đánh giá policy theo địa chỉ, zone, protocol và service; tạo ngữ cảnh cho quyết định L3/L4. |
| `internal/engine` | Nhập dữ liệu conntrack vào RuntimeStore, suy ra loại kết nối, thực thi vòng đời và cập nhật trạng thái. Khoảng resync mặc định trong source là 30 giây. |
| `compiler_m2.go` | Gắn và kiểm tra `ct mark` cho các quyết định cache đủ điều kiện. Guard thu hồi chạy ở priority sớm hơn đường accept. |
| `runtime_service.go` và `session_updates.go` | Cung cấp danh sách, chi tiết, thao tác theo dõi và thu hồi. Chỉ phiên được theo dõi mới có bộ đệm riêng; TTL cập nhật mặc định 10 giây. |

**Vòng đời.** Khi có kết nối, RuntimeStore lưu phiên với định danh kernel và các tuple đã xác nhận. Update cập nhật state, counter và metadata theo bằng chứng nhận được. Destroy, expiry đã xác minh hoặc snapshot đầy đủ không còn flow làm phiên rời tập đang theo dõi. Khi drop lưu lượng, conntrack và lịch sử điều tra vẫn có vòng đời riêng. Quyết định `DROP` và việc xóa bản ghi là hai hành động khác nhau.

**TCP INPUT.** Code hiện dọn bản ghi `IN` khi có đủ bằng chứng đích là chính NGFW và conntrack báo trạng thái tương ứng `CLOSING`: `FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, `TIME_WAIT` hoặc `CLOSE`. Một dấu nhận dạng nhỏ, có giới hạn, chặn update trễ làm tái tạo phiên. Phiên có guard hoặc đã bị thu hồi đi qua cơ chế dọn theo vòng đời của guard. Phiên `ESTABLISHED` còn được theo dõi. Bản đã triển khai trên lab `5174` được quan sát tại `FIN_WAIT`.

**Timeout.** File cài đặt đặt conntrack TCP `ESTABLISHED` là 86.400 giây rảnh. Giá trị hiệu lực phụ thuộc máy/namespace; lab từng đọc được 432.000 giây. Timeout conntrack khác thời điểm TCP đóng, khác TTL của phiên đã đóng trong RuntimeStore và khác timeout HTTP proxy.

**Điểm tốn tài nguyên thấy ngay trong code.** `RuntimeStore.Query` giữ khóa đọc để clone toàn bộ phiên, rồi lọc, sort và cắt trang. Việc chỉ lấy 100 dòng ở API vẫn có chi phí theo tổng số phiên ở store.

Nguồn: [RuntimeStore](../internal/session/runtime_store.go), [dọn TCP IN](../internal/engine/runtime_tracking.go), [chống tái tạo sau dọn](../internal/session/telemetry_retirement.go), [timeout cài đặt](../deploy/92-ngfw-conntrack-timeouts.conf).

## 4. M3 — Suricata theo gói và theo luồng

### 4.1 Các thành phần

| Thành phần | Nhiệm vụ |
|---|---|
| Policy và Security Profile | Chọn kết nối cần `IDS` hoặc `IPS`, cùng các điều kiện như application restriction. |
| Inspection plan của engine | Tạo rule chọn gói đúng zone/service/policy và quản lý health/lease của đường IPS. |
| Sensor Suricata | Phân tích giao thức và nội dung nhìn thấy trên gói. Ruleset tạo signature, SID, severity và action. |
| EVE reader | Đọc và chuẩn hóa output Suricata, quản lý vị trí đọc và bổ sung metadata. |
| Correlation/reducer | Ghép sensor flow với session dựa trên identity và aliases NAT. Ghi trạng thái inspection, security event và bằng chứng enforcement. |
| Session guard | Chặn theo định danh phiên khi có điều kiện và toàn bộ bằng chứng cần thiết, ví dụ IPS application mismatch. |

### 4.2 Tách luồng IDS, IPS và event

1. Lưu lượng khớp policy FORWARD và có inspection profile vào đúng nhánh. IDS gửi bản sao NFLOG. IPS đưa gói vào NFQUEUE để nhận verdict.
2. Suricata phân tích dữ liệu gói, tái ráp luồng và áp rule. HTTP thuần có thể được kiểm tra ở tầng HTTP. TLS chưa giải mã cung cấp tín hiệu nhìn thấy như metadata bắt tay, còn nội dung HTTP nằm trong ciphertext.
3. Sensor ghi EVE. Engine sử dụng log này để hiển thị sự kiện và liên kết với phiên. EVE là đầu ra của sensor.
4. Alert, packet DROP và session guard được hiển thị với phạm vi khác nhau. Severity là thuộc tính cảnh báo. Chữ ký `alert` và chữ ký `drop` có hành động khác nhau. Việc sensor báo packet DROP không đồng nghĩa engine tự thu hồi toàn bộ phiên.

Cấu hình hiện có cơ chế kiểm tra readiness cho NFQUEUE và hành vi khi sensor không sẵn sàng. Khi benchmark, phải đối chiếu health, counter queue và evidence cùng throughput để tránh tính một đường bypass thành IPS đang kiểm tra tốt.

Nguồn: [inspection plan](../internal/dataplane/inspection_plan.go), [EVE](../internal/inspection/eve/reader.go), [correlation](../internal/inspection/correlation/resolver.go), [reducer](../internal/engine/inspection_reducer.go), [kết quả IPS theo packet](../artifacts/m3-policy-ids-check-20261123/ips-live-check/RESULTS.md).

## 5. M4 — Proxy và Request Gate

### 5.1 Đường kết nối

1. **Selector kernel.** Dựa trên L3/L4 và policy, sau DNAT, chọn TCP đủ điều kiện. Loopback, đích local và các đường quản trị đã được loại ở selector. Với gói được chọn, TPROXY và policy routing chuyển vào listener của `ngfw-proxy`. Nếu một kết nối buộc phải qua gate mà listener biến mất, selector có rule chặn thay cho rơi qua FORWARD.
2. **Metadata và quyết định.** Với TLS, proxy đọc ClientHello có giới hạn. Proxy gửi kiểu kết nối, đích hiệu lực và metadata qua Gate IPC. Engine kiểm tra policy, generation, profile và quyết định cách xử lý.
3. **Cách xử lý.** `BYPASS` và `METADATA_ONLY` đã vào proxy thì đi qua đường tunnel TCP. `INSPECT_HTTP` đưa HTTP thuần vào gate. `DECRYPT` kết thúc TLS phía client và xử lý HTTP đã giải mã. `BLOCK` từ chối kết nối. Tắt Request Gate trong policy phù hợp sẽ để luồng đi FORWARD theo selector.
4. **Hai đầu TLS.** Với inbound HTTPS đã cấu hình chứng chỉ dịch vụ, proxy trình chứng chỉ cho client, xác minh SNI theo binding và xác minh hostname/CA ở hướng upstream. Kiểu giải mã bằng CA nội bộ là cấu hình khác. Source đặt tối thiểu TLS 1.2 ở các nhánh TLS tương ứng và hỗ trợ ALPN HTTP/1.1 hoặc h2 trong gate. Phải đối chiếu tính năng theo binding và build; không suy từ một lần bắt tay ra mọi phiên bản HTTP/TLS.

### 5.2 Đường request đã được gate chọn

```text
Client HTTP hoặc HTTPS đã giải mã tại proxy
  → đọc và chuẩn hóa request trong giới hạn header/body
  → cấp RequestID, ràng buộc với ConnectionID và generation
  → admission vào pool theo số việc và byte
  → dựng PCAP tổng hợp
  → worker Suricata chạy native inspection; đọc EVE theo đúng job
  → engine nhận kết quả và trả verdict
      ALLOW → proxy chuyển request đến upstream
      BLOCK → trả lỗi cho client theo policy
      timeout / lỗi → giải quyết theo fail mode và loại lỗi
```

| Thành phần | Chi tiết |
|---|---|
| HTTP gate | Quản lý header/body, huỷ khi quá hạn, phân luồng HTTP/2, HTTP transport phía upstream. Source đặt idle phía client 3 phút cho HTTP/1 và HTTP/2. Đây là thời gian rảnh giữa các request. |
| Request Worker | Pool tối đa 4 worker theo giới hạn hiện tại. Worker giữ tiến trình/socket Suricata để tái sử dụng. Mỗi job có PCAP và EVE tạm. Có deadline bao gồm thời gian chờ và giới hạn byte/số job. |
| Engine verdict | Giữ ràng buộc request/kết nối/generation, kiểm tra kết quả có đủ coverage và áp fail mode. HTTP/1 có nhánh trả lỗi chủ động đóng kết nối. |
| Evidence | Kho riêng trong RAM engine. Giữ tuple, HTTP/TLS metadata, hash/kích thước body, alert và kết quả. Evidence thường có TTL 10 phút, evidence có alert có TTL 24 giờ và chịu giới hạn tổng. |
| Payload | Proxy xử lý trong bộ đệm. Worker dùng PCAP tạm và dọn job theo luồng bình thường. RuntimeStore và IPC telemetry giữ metadata, không lưu nguyên body. Tệp tồn dư sau crash thuộc phạm vi vận hành worker. |

**Quan hệ M2/M3/M4.** Kernel và engine vẫn áp policy kết nối cho M4. Luồng đã rẽ vào proxy không đi tiếp qua hook M3 FORWARD trên cùng gói. Suricata Request Worker nhận biểu diễn HTTP của request, còn sensor M3 quan sát gói/luồng mạng. Quyết định chặn request M4 không mặc nhiên là chặn IP hoặc thu hồi một session M2. UDP/443 và QUIC cần policy riêng; Request Gate TCP không cung cấp kiểm tra payload HTTP/3.

Nguồn: [proxy và tunnel](../internal/proxy/gate_connection.go), [HTTP gate](../internal/proxy/http1_gate.go), [engine gate](../internal/engine/gate_service.go), [worker pool](../internal/inspection/requestworker/pool.go), [hợp đồng M4](m4/CODE_CONTRACTS.md), [lượt cửa hàng](../artifacts/UI_Testing/M4_Real_Testing.md).

## 6. M5 — Dịch vụ mạng và HA

| Phân hệ | Cách hoạt động | Trạng thái quản trị |
|---|---|---|
| Dynamic Routing | Engine biên dịch intent và route policy; FRR cung cấp OSPFv2, BGP IPv4, BFD, lọc/quảng bá/redistribute. FRR cài route động vào kernel; engine bảo vệ quyền sở hữu static route M1. | Đọc trạng thái adjacency, BGP/BFD, RIB và FIB qua adapter, công bố theo generation. |
| WAN Failover | BGP route policy chọn đường chính/dự phòng; BFD phản ánh reachability của peer. Kernel dùng FIB sau hội tụ. | View WAN hiển thị lựa chọn thực của kernel. TCP probe theo source/interface bổ sung quan sát. |
| WAN ECMP | FRR cài nhiều next hop, kernel chia theo flow. Engine sở hữu lease cho hash và các sysctl interface cần thiết. Giá trị cũ được ghi nhận để trả khi tắt. | Đọc đúng nexthop kể cả đường có zebra nexthop object. Trạng thái thiếu bằng chứng hiển thị unknown/degraded. |
| HAProxy | Dịch vụ TCP/HTTP với backend pool, health check, định tuyến theo Host/SNI/path, TLS và chuyển tiếp theo cấu hình. | Status từ daemon. Chỉ áp dụng vào listener đã cấu hình `DELIVERY_ONLY`. |
| Keepalived VRRP | Quyền sở hữu VIP theo role, peer, priority, preemption và điều kiện track. Readiness ngắn hạn từ engine quyết định điều kiện để giữ VIP. | Xác nhận role/VIP bằng dữ liệu daemon và kernel. Dừng gia hạn readiness có thể làm node nhường VIP. |
| Adapter và dịch vụ hỗ trợ | Thực thi công cụ native có giới hạn; nạp bí mật từ reference, dựng artifact, giữ cấu hình trước và journal; guard dành riêng cho local services. | API đọc cache theo generation, không chạy lệnh hoặc đọc trực tiếp socket quản trị daemon. |

**Đường dữ liệu.** FRR và Keepalived cập nhật trạng thái kernel ở control plane. Gói FORWARD sử dụng FIB/VIP hiệu lực mà kernel nhìn thấy. HAProxy là ngoại lệ có chủ ý: request được gửi vào listener local mới đi qua tiến trình delivery đó. Cấu hình overlap HAProxy và M4 trên cùng đường được validator kiểm tra để bảo toàn ranh giới kiểm tra.

**Giao dịch.** Chuẩn bị artifact rồi ghi WAL; hạ readiness và đóng admission liên quan; đối chiếu tài nguyên đã sở hữu; áp dataplane và từng adapter; kiểm tra; publish Running và mở lại admission theo cấu hình đã xác nhận. Khi lỗi, coordinator dùng journal để bù ngược hoặc báo cần recovery. Restart đọc Running và journal. Các nhánh M5 tùy capability/cấu hình.

**Giới hạn nghiệm thu.** FRR, hai chế độ WAN, HAProxy và Keepalived đã chạy với engine thật trong lab systemd cô lập. Lab đó có hai interface WAN và một peer Keepalived. Nghiệm thu VMware với hai appliance độc lập, toàn bộ kịch bản lỗi/reboot và phối hợp với M1–M4 vẫn cần evidence riêng. VRRP chuyển quyền VIP cho flow mới; trạng thái TCP ứng dụng hiện chưa có cơ chế đồng bộ sang peer theo phạm vi M5 này. IPVS là tùy chọn; VRF, PBR và conntrackd thuộc phạm vi tương lai.

Nguồn: [kiến trúc M5](m5/M5_ARCHITECTURE.md), [coordinator](../internal/engine/network_services.go), [WAN](../internal/wan/observer.go), [composition](../cmd/ngfw-engine/routing_services.go), [bằng chứng](../artifacts/m5-core-check-20261128/RESULTS.md).

## 7. Quản trị, quan sát và vòng đời trạng thái

### 7.1 Đường ghi cấu hình

```text
UI sửa VLAN / rule / profile / network services
  → API lưu Candidate và chạy Validate
  → Commit kèm expected version
  → engine chuẩn bị snapshot và kiểm tra tài nguyên/capability
  → áp và xác minh runtime
  → Running mới và generation mới
  → UI đọc lại Running, trạng thái áp dụng và lỗi nếu có
```

Candidate là bản nháp. Validate kiểm tra tính hợp lệ của intent, còn hiệu lực bắt đầu sau Commit thành công. Rollback cũng cần áp lại dataplane và đồng bộ generation. Tách biên cache và guard theo generation là điều kiện để chính sách mới có hiệu lực đúng.

### 7.2 Đường đọc và dữ liệu giữ lại

| Dữ liệu | Nguồn và nơi giữ | Dùng để |
|---|---|---|
| Running, Previous và snapshot đã áp | File do config manager/dataplane lưu; M5 có journal riêng | Commit, rollback, khôi phục sau restart. |
| Conntrack | Kernel | Trạng thái NAT/flow, TCP state và thời hạn thực tế. |
| Runtime Sessions | RAM engine, có chỉ mục identity/tuple và phân trang API | Xem phiên đang quan sát, chi tiết và thu hồi. |
| Theo dõi riêng | Bộ đệm ngắn trong engine, chỉ cấp khi theo dõi | Xem thay đổi của một phiên. |
| Runtime events | Ring có giới hạn, sequence và bộ lọc | Xem lifecycle/policy/health theo sự kiện được giữ lại. |
| M3 security events | Dữ liệu EVE chuẩn hóa và tương quan, kho có giới hạn | Điều tra SID, tuple, mức độ và phạm vi verdict. |
| M4 request evidence | Kho riêng trong RAM engine | Đối chiếu request, coverage và kết quả sau khi phiên TCP rời bảng. |
| M5 operational status | Cache observer có generation và freshness | Xem backend, FIB/BGP/BFD và role/VIP. |
| Audit quản trị | API và kho quản trị | Ai làm gì và kết quả của thao tác. |

UI dùng REST và WebSocket cho các view live. Có polling để bắt kịp dữ liệu khi cần. Trong lab `5174`, đường Web qua relay `169.254.81.1 → 169.254.81.2:5173` tự sinh phiên `IN` từ zone `unknown`. Đây là lưu lượng quan sát phát sinh khi dùng giao diện.

Nguồn: [Candidate/Commit/Rollback](../internal/config/manager.go), [API](../internal/management/api.go), [feed sự kiện](../web/src/useEventFeed.ts), [theo dõi session](../internal/engine/session_updates.go), [trang M5](../web/src/networkServices/Page.tsx).

### 7.3 Biên lỗi giữa các tiến trình

| Khi xảy ra lỗi | Tác động cần phân biệt |
|---|---|
| UI hoặc API ngừng | Mất thao tác quản trị hoặc quan sát. Gói vẫn chịu luật đã được cài trong kernel. Lượt lab M5 đã quan sát restart riêng API giữ chủ VIP. |
| Engine restart hoặc mất event conntrack | Engine dựng lại dữ liệu phiên từ kernel và đối chiếu Running/applied state. Các kho event/evidence trong RAM có thể mất dữ liệu qua restart. |
| Sensor M3 xuống | IDS có thể mất khả năng quan sát. IPS cần đọc health và kiểm tra hành vi thực của policy/cấu hình queue để biết gói được xử lý thế nào. |
| Proxy hoặc worker M4 lỗi | Phân biệt listener mất, IPC không cấp verdict, queue đầy, kết quả thiếu coverage và upstream lỗi. Mỗi loại đi qua nhánh xử lý riêng của selector hoặc gate. |
| Daemon M5 xuống hoặc đổi role | Theo dõi route/VIP/backend thực tế, readiness và generation. Mất route hoặc mất VIP ảnh hưởng kết nối khác với một backend bị DOWN. |

Nguồn: [khởi động engine](../cmd/ngfw-engine/main.go), [inspection plan](../internal/dataplane/inspection_plan.go), [selector M4](../internal/dataplane/compiler_m4_tproxy.go), [lab M5](../artifacts/m5-core-check-20261128/RESULTS.md).

## 8. Khả năng giữ, tắt hoặc rút gọn theo nhu cầu

| Nhu cầu khai thác | Phần tối thiểu nên dùng | Điều kiện để giảm tải |
|---|---|---|
| Phân vùng LAN/DMZ, route và NAT | M1 và M2 | Policy thường đi qua kernel và dùng cache L3/L4 khi đủ điều kiện. |
| Cảnh báo theo chữ ký mạng | M1/M2 và IDS M3 trên các policy cần quan sát | Chọn scope interface/service rõ. Tránh thu log vòng đời dày ở luồng quản trị thông thường. |
| Chặn gói inline | M1/M2 và IPS M3 trên policy cần chặn | Giữ đủ gói theo flow và theo dõi queue/health. Tăng thông lượng cần giữ kết quả kiểm tra tương đương. |
| Kiểm tra HTTP trong HTTPS | Request Gate M4 theo policy và binding | Chọn đúng dịch vụ cần giải mã. Có thể giảm chi phí phụ của job, TLS và quản lý pool theo số liệu đo. |
| Cân bằng tải đơn thuần | HAProxy M5 theo listener `DELIVERY_ONLY` | Chỉ bật các pool/check cần thiết; nếu cần kiểm tra lớp ứng dụng, chọn thiết kế có hợp đồng rõ cho đường đó. |
| Có nhiều đường hoặc HA | FRR/WAN hoặc Keepalived theo topology | Poll trạng thái theo cache; giữ luồng thay đổi route/readiness đúng thời hạn đã thiết kế. |
| Quản trị NGFW | API/UI, audit và Sessions giới hạn | Tách snapshot, sự kiện quan trọng và theo dõi chi tiết. Dọn TCP `IN` theo trạng thái đã phát triển. |

Các mô-đun thử nghiệm như ML/Risk Engine không phải tầng bắt buộc trên đường gói của bản M1–M5 mô tả ở đây. Tài liệu coi chúng là hướng riêng nếu được chốt thành yêu cầu sau này.

## 9. Đề xuất tối ưu để duyệt

Ưu tiên dưới đây dựa trên code, chưa phải kết luận đo hiệu năng.

| ID | Việc đề xuất | Giá trị mong đợi | Rủi ro hoặc điều kiện nghiệm thu |
|---|---|---|---|
| P0 | Đo baseline phân đường. Tách microbenchmark của API, forwarding, IDS, IPS và HTTPS qua M4. | Biết chi phí ở kernel, engine, sensor, proxy hay UI. | Đo cùng topology, vCPU, MTU, policy và tập traffic. Lưu phiên bản code/cấu hình và counter bỏ gói. |
| P1 | Đổi `RuntimeStore.Query` sang chỉ mục theo hướng và thứ tự, chọn trang rồi clone giá trị cần xuất. Có thể thêm cursor và delta theo revision sau. | Giảm cấp phát và thời gian giữ khóa khi UI đọc nhiều. | Giữ filter, thứ tự, total/phân trang và tính nhất quán với update concurrent. Chi tiết phiên vẫn đọc đúng snapshot. |
| P2 | Gắn thời gian theo pha M4: parse/normalize, xếp hàng, dựng/ghi PCAP, worker hoàn tất và upstream. | Xác định phần làm tăng p95/p99. | Có deadline, queue-full và coverage counter. Không ghi raw payload làm metric. |
| P3 | Nếu I/O của M4 chiếm đáng kể, thử vùng tệp tạm giới hạn dung lượng, có thể là tmpfs. Nghiên cứu cơ chế hoàn tất job ít polling hơn nếu adapter có bằng chứng đáng tin cậy. | Giảm chờ I/O và số lần kiểm tra trạng thái. | So các máy cùng tài nguyên. Giữ hạn mức byte, cô lập job, xóa file, kiểm tra tương quan EVE và hành vi khi hết dung lượng. |
| P4 | Gom poll UI và giữ cache khi trang không mở. Cập nhật các dòng thay đổi thay vì kéo snapshot lớn theo chu kỳ ngắn. | Giảm CPU ở API/engine và giảm lưu lượng do chính giao diện sinh ra. | Reconnect/cursor gap phải bắt kịp dữ liệu. Cảnh báo mới và trạng thái stale vẫn đến đúng hạn. |
| P5 | Nếu M3 bão hòa ở một queue hoặc core, đánh giá chia nhiều queue theo flow. | Tăng số flow kiểm tra đồng thời. | Giữ thứ tự và hai chiều của cùng flow để ráp TCP đúng. Đo drop queue, độ trễ, alert/verdict và CPU từng lõi. |
| P6 | Thử `nftables flowtable` cho tập nhỏ flow chỉ cần L3/L4 sau khi đã có baseline. | Có thể tăng packet/s của forwarding thuần. | Flowtable bỏ qua hook sau ingress. Phải chứng minh thu hồi khi Commit, block và M5 đổi next hop; loại các flow bắt buộc M3/M4/guard chưa được chứng minh bảo toàn. |
| P7 | Nếu dump conntrack mới là điểm nghẽn, đo số lần dump, kích thước, độ trễ và event loss, rồi mới điều chỉnh chu kỳ hoặc phạm vi resync. | Giảm công đọc lại trạng thái lớn. | Phải có đường phục hồi khi mất event. Dump không đầy đủ không được dùng để kết luận flow đã biến mất. |

Nguồn đối chiếu: [RuntimeStore](../internal/session/runtime_store.go), [counter resync/dump](../internal/engine/runtime_service.go), [worker M4](../internal/inspection/requestworker/pool.go), [Linux flowtable](https://docs.kernel.org/networking/nf_flowtable.html).

### 9.1 Đo trước khi chọn

| Cấu hình baseline | Chỉ số chính | Đối chứng chức năng |
|---|---|---|
| Forwarding L3/L4 và NAT | Gbit/s, packet/s, kết nối mới/s, CPU kernel | Policy, deny, NAT, thu hồi phiên. |
| IDS và IPS riêng | Throughput, độ trễ, CPU sensor, queue drops | Alert/verdict và tỷ lệ gói thực sự được sensor kiểm tra. |
| HTTPS trực tiếp và HTTPS qua M4 | Request/s, p50/p95/p99, CPU/RSS proxy, worker và engine | HTTP status, request đến origin, evidence ALLOW/BLOCK và coverage. Tách TLS bắt tay mới khỏi phiên tái sử dụng. |
| Sessions khi có tải | p95 API, CPU engine/API, RSS, số byte trả về | Tổng và thứ tự bản ghi, phân trang, correlation, đóng phiên và reconnect. |
| M5 | Lưu lượng khi hội tụ, thời gian chuyển đường/VIP, backend health | Phân biệt flow mới và TCP đang mở. Xác minh generation khi Commit hoặc startup. |

Kịch bản benchmark dùng traffic hợp lệ trong lab, các profile và giới hạn tài nguyên được ghi rõ. Lặp lại mỗi ca đủ để xem độ dao động, ghi tải nền và thời gian làm nóng. So sánh với firewall khác theo chế độ tương đương và ghi riêng chi phí từng chức năng. Giữ cùng điều kiện đo trong một cặp trước/sau.

### 9.2 Điểm để duyệt

- [ ] Chọn mục tiêu đầu tiên: **Sessions**, **p95 HTTPS M4** hay **throughput FORWARD**.
- [ ] Chốt dịch vụ nào chạy L3/L4, IDS, IPS hoặc M4. Chốt listener nào giao riêng cho HAProxy.
- [ ] Chọn chỉ số đạt yêu cầu và bộ đối chứng policy/verdict trước khi sửa.
- [ ] Duyệt P0 và P1/P2 trước. Quyết định P3–P7 sau khi có số đo.

## 10. Tài liệu đối chiếu

- [Ranh giới runtime và dataplane ban đầu](architecture.md).
- [Ma trận M3](m3-acceptance-matrix.md) và [trạng thái triển khai](m3/IMPLEMENTATION_STATUS.md).
- [Hợp đồng M4](m4/CODE_CONTRACTS.md), [trạng thái triển khai](m4/IMPLEMENTATION_STATUS.md) và [kịch bản cửa hàng](../artifacts/UI_Testing/M4_Real_Testing.md).
- [Kiến trúc M5](m5/M5_ARCHITECTURE.md), [tiến độ theo đặc tả](m5/M5_EXECUTION_MAP.md) và [ma trận VMware](m5/M5_ACCEPTANCE_MATRIX.md).

## 11. Rà soát hiệu năng dựa trên mã nguồn và nghiên cứu

**Quyết định đề xuất ngày 29/11/2026.** Ưu tiên giảm công việc do một lượt đọc Sessions tạo ra, sau đó đo và tối ưu đường nhận request của M4. Hai việc này cải thiện hai trải nghiệm khác nhau. Trang quản trị nhanh hơn chỉ chứng minh API phục vụ tốt hơn. Muốn kết luận website sau firewall nhanh hơn phải đo ở client đi xuyên qua NGFW. Các nhận xét dưới đây dựa trên mã nguồn và artifact hiện có. Mức tiết kiệm CPU, RAM và độ trễ còn cần đo trên VMware.

### 11.1 M2 và Web UI — giảm số lần đọc trước khi đổi cấu trúc phiên

**Một lượt đọc có thể làm gì?** Khi trang có kết quả và engine có nguồn conntrack, `ListSessions` gọi `Query`, làm mới counter cho tối đa 8 phần tử đầu với ngân sách chung 750 ms, rồi gọi `Query` lần nữa. Mỗi lượt query clone mọi session dưới khóa đọc, sau đó lọc và sắp xếp. Ví dụ với 10.000 session và trang 100 dòng, riêng hai lần duyệt tạo 20.000 lần gọi clone. Đây là phép đếm từ code, chưa phải số đo độ trễ. Ngoài ra, với từng dòng đủ điều kiện xác minh kernel cache, adapter lấy `CurrentProgram()` (clone chương trình policy) rồi tìm rule theo ID. Tải do đọc có thể tăng theo cả số session lẫn số policy. [Query](../internal/session/runtime_store.go) · [ListSessions và xác minh cache](../internal/engine/runtime_service.go) · [Refresh và CurrentProgram](../internal/engine/runtime.go) · [Program.Clone](../internal/connectivity/inspection.go).

**Thay đổi đầu tiên.** Chọn trang theo khóa thứ tự hiện hữu `(CreatedAt, SessionID)`, lọc theo hướng sớm, chỉ sao chép chi tiết của các dòng được trả. Thử trước với bản ghi tóm tắt gọn và đo chi phí ghi trước khi thêm nhiều chỉ mục. Tách refresh counter khỏi truy vấn danh sách bằng cách gom các yêu cầu trùng và hiển thị thời điểm quan sát counter. Nếu API vẫn cam kết refresh đồng bộ, chỉ đọc lại các dòng liên quan khi tập kết quả còn hợp lệ, hoặc truy vấn lại trang khi phiên bị xóa hay đổi điều kiện lọc. Chụp thông tin xác minh policy một lần cho cả trang, tra ID trong bảng bất biến theo generation. Khi Commit đổi generation giữa chừng, chỉ công bố xác minh khi thế hệ policy, epoch và cấu hình kernel còn khớp.

**Đánh đổi.** Chỉ mục và bảng tóm tắt đều tiêu tốn RAM và công cập nhật. Chạy cả tải mở/đóng nhiều kết nối trong khi UI đang đọc. Đối chiếu total, thứ tự, tuple sau NAT, quyết định hiệu lực và các trang có session bị thu hồi giữa hai lần đọc. Bổ sung giao diện tóm tắt theo cách tương thích với client hiện có. mOS cho thấy theo dõi flow bằng sự kiện và trạng thái dùng chung là hướng khả thi cho middlebox. Áp dụng cho SENTINEL là để nhiều người theo dõi cùng dùng một lần cập nhật thay vì nhân công việc theo số tab. [Jamshed và cộng sự, NSDI 2017](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/jamshed).

### 11.2 RuntimeStore — dữ liệu nào đáng rút gọn?

| Dữ liệu đang có | Đề xuất cụ thể | Kiểm chứng khi thay đổi |
|---|---|---|
| Tuple ở cấp session và các tuple lồng trong `NAT` | Ưu tiên sau tối ưu query. `makeNAT` tạo lại original, sao chép reply, tính translated bằng đảo reply và tạo bốn chuỗi IP khi có reply, kể cả khi cả hai cờ NAT đều false. Giữ một biểu diễn tuple chuẩn trong store. Dựng phần NAT phục vụ JSON khi có người đọc chi tiết. Có thể giữ khóa translated gọn trong chỉ mục cho truy vấn nóng. | Kiểm đủ không NAT, SNAT, DNAT, đổi riêng port và thiếu reply. Giữ phân biệt “chưa có bằng chứng” với “đã xác nhận không NAT”. Đối chiếu JSON cũ và tương quan M3/M4. |
| `Inspection`, `RequestGate` | Inspection đã là con trỏ tùy chọn. Chi tiết M4 được ghép từ kho evidence khi gọi `GetSession`, tối đa 32 mục ở đường này. Đừng tính dung lượng 32 evidence cho mỗi session khi ước lượng RAM. Đo heap giữ lại bởi từng loại session rồi mới quyết định có cần tách thêm. | So bytes/session của IN, FORWARD thuần, M3 có alert và M4. Đo thêm cấp phát tạm thời mỗi lần đọc chi tiết. |
| Identity, generation, mark, reason, counter và thời gian | Giữ identity/generation để chống nhầm flow tái sử dụng tuple. Giữ `LastObservedAt` và `LastSeen` theo đúng ngữ nghĩa quan sát và hoạt động. Có thể mã hóa reason và các trường thiếu thường lặp thành mã nội bộ sau khi profile chứng minh đáng làm. | Kiểm thu hồi đúng flow, update trễ, Commit khi còn session và hiển thị lý do thiếu dữ liệu. |

Ẩn cột UI chỉ giảm dữ liệu truyền khi API cũng trả bản tóm tắt gọn. Muốn giảm RAM thường trú của engine phải thay đổi dữ liệu được giữ sống rồi đo heap sau GC ở cùng mật độ session. [Kiểu và hàm clone](../internal/domain/session_m2.go) · [Tạo NAT và cập nhật tuple](../internal/session/runtime_store.go) · [Ghép evidence khi lấy chi tiết](../internal/engine/runtime_service.go).

### 11.3 M4 — giữ nhánh proxy, giảm công việc trên từng request

**Vì sao giữ nhánh riêng?** M3 quan sát hoặc chặn gói FORWARD. Với HTTPS, M4 kết thúc TLS, kiểm tra HTTP và chỉ gửi request upstream khi đã có quyết định cho phép theo policy. Hai vị trí này nhìn thấy dữ liệu khác nhau. Điểm đáng tối ưu là sau khi proxy đã có HTTP rõ, SENTINEL lại dựng một hội thoại TCP/HTTP tổng hợp, ghi PCAP, giao cho Suricata rồi đọc EVE. Đây là chi phí đổi lấy khả năng tái sử dụng parser và ruleset. Nguyên tắc xử lý dùng chung của kiến trúc thương mại gợi ý tìm nơi giải mã hoặc biểu diễn lại dữ liệu nhiều lần. Tài liệu của hãng mô tả một nền tảng phần cứng/phần mềm khác nên không dùng số liệu của hãng dự báo cho VM. [Builder](../internal/inspection/requestpcap/builder.go) · [Palo Alto Networks, Single Pass Architecture](https://www.paloaltonetworks.com/resources/whitepapers/single-pass-parallel-processing-architecture).

1. **Giữ ngân sách byte trước khi dựng PCAP.** Hiện pool đã giới hạn số slot và số builder. Tuy nhiên `requestpcap.Build` cấp phát trước khi so kích thước PCAP với `QueueBytes`. Khi gần đầy, một request vẫn có thể tốn CPU/RAM để tạo PCAP rồi bị từ chối. Thử đặt trước ngân sách theo cận trên đã kiểm chứng của builder, quyết toán theo kích thước thực và hoàn lại trên mọi đường hủy/lỗi. Đo cả tỷ lệ từ chối request nhỏ nếu cận ước lượng quá rộng. Đây là ứng dụng cụ thể của điều tiết tải ngay tại công đoạn tiêu thụ tài nguyên. [Pool.Inspect](../internal/inspection/requestworker/pool.go) · [Welsh, Culler và Brewer, SEDA, SOSP 2001](https://people.eecs.berkeley.edu/~brewer/papers/SEDA-sosp.pdf).
2. **Tách thời gian inspect khỏi thời gian biết rằng inspect đã xong.** Worker đã tái sử dụng tiến trình Suricata. Sau khi submit, adapter hỏi current, danh sách chờ và độ sâu queue ngay lần đầu, rồi mới chờ tick nếu chưa xong. Chu kỳ mặc định ở factory là 25 ms. Giá trị này không phải độ trễ tối thiểu của mỗi request. Đo số vòng poll/job, thời gian build, chờ worker, ghi file, submit đến thấy EVE hợp lệ, chuẩn hóa EVE và thời gian tới origin. Nếu chờ hoàn tất chiếm p95/p99, thử thay lịch poll trước khi thay giao thức. Nếu ghi/đọc file chiếm ưu thế, so vùng tạm hiện tại với tmpfs giới hạn theo tổng RAM của VM. EVE rỗng hoặc file mới xuất hiện đều chưa đủ cấp ALLOW. [Adapter Suricata](../internal/inspection/requestworker/suricata.go) · [Chuẩn hóa EVE](../internal/inspection/requestworker/eve.go) · [OISF, Unix socket Suricata 7](https://docs.suricata.io/en/suricata-7.0.13/unix-socket.html).
3. **Cô lập worker lỗi nếu yêu cầu sẵn sàng cao.** Khi `session.Run` trả lỗi, mã hiện tại đánh dấu `pool.failed` và đóng process của worker đó. Ưu điểm là tránh tái sử dụng một process có thể còn job cũ. Với pool có nhiều worker, cân nhắc cách ly riêng slot lỗi nếu những worker khác vẫn chứng minh cùng ruleset/generation và có thể hoàn tất job độc lập. Chỉ đưa worker mới vào sử dụng sau khi xác minh readiness, xử lý job đến muộn và dọn tệp. Phải giữ đúng fail mode và phản ánh năng lực xử lý còn lại. Đo riêng số request hợp lệ bị ảnh hưởng khi một job bị hủy. [Pool.run và Stats](../internal/inspection/requestworker/pool.go).

**Giới hạn khi cân nhắc thay cả adapter.** Mỗi job hiện tạo flow tổng hợp riêng, có cả response 204 tổng hợp để kết thúc hội thoại cho sensor. Do đó evidence có phạm vi request. Trạng thái TCP liên request, phản hồi thật của origin và đặc trưng wire HTTP/2 thuộc phạm vi khác. Nếu thử adapter nhận trực tiếp giao dịch HTTP, so sánh method/path/header/body byte, chuẩn hóa gzip, SID, verdict, coverage và request đến origin trên cùng fixture. Chỉ chọn kiến trúc mới sau khi chứng minh tương đương với tập rule được cam kết. [Biểu diễn PCAP](../internal/inspection/requestpcap/builder.go) · [Hợp đồng M4](m4/CODE_CONTRACTS.md).

### 11.4 M1, M3 và M5 — điều kiện để đổi đường chuyển tiếp

| Nhánh | Quyết định đề xuất | Chỉ số để mở lại quyết định |
|---|---|---|
| M1/M2 forwarding | Giữ cache `ct mark` hiện có. Nếu profiling cho thấy phân loại policy chiếm CPU đáng kể, đo theo số rule và số kết nối mới trước khi thêm fast path. Nghiên cứu Open vSwitch cho thấy cache phân loại flow có thể tiết kiệm tài nguyên. Linux flowtable bỏ qua các hook sau ingress khi hit, nên phạm vi đủ điều kiện phải được chứng minh riêng cho SENTINEL. | packet/s, kết nối mới/s và CPU kernel, cùng ca đổi policy, block IP, thu hồi và chuyển next hop ngay khi flow còn sống. [Pfaff và cộng sự, NSDI 2015](https://www.usenix.org/conference/nsdi15/technical-sessions/presentation/pfaff) · [Linux flowtable](https://docs.kernel.org/networking/nf_flowtable.html). |
| M3 inspection | Đo riêng IDS và IPS. Khi một lõi hoặc NFQUEUE bão hòa, thử phân phối theo flow với cả hai chiều cùng worker. Nếu backlog nằm ở đọc EVE và ghép session, ưu tiên consumer đó. | Queue drops, CPU từng lõi, độ trễ từ gói đến verdict và từ EVE đến UI. Giữ SID, action và tỷ lệ gói thực sự được inspect. |
| M5 điều phối | Giữ cache trạng thái theo generation và đường cập nhật readiness/VIP độc lập với tần suất mở UI. Chỉ tăng khoảng poll cho trạng thái hiển thị sau khi đo được chi phí. | CPU của engine/daemon ở trạng thái nghỉ, độ cũ của status trên UI, thời gian chuyển VIP/route và request thành công trong lúc hội tụ. |

### 11.5 Hai thí nghiệm để quyết định bản sửa đầu tiên

| Thí nghiệm trên VMware | Thiết kế A/B | Quyết định từ kết quả |
|---|---|---|
| A. Chi phí của Sessions | Giữ cùng build, số vCPU/RAM và tập flow. So đóng UI, mở một tab, mở nhiều tab cùng trang. Đổi số session và số rule độc lập. Thu p95 API, allocations/đọc, heap sống/phiên, profile chờ khóa, CPU engine và số lần lấy counter từ kernel. Sau đó lặp lại với bản sửa query. | Nếu chi phí tăng theo số lần đọc và heap sống gần như giữ nguyên, làm query trước. Nếu heap sống tăng mạnh theo số phiên khi UI đã đóng, thực hiện thử nghiệm thu gọn NAT. |
| B. Chi phí của HTTPS M4 | Cùng origin, chính sách nội dung, CA, ruleset và tập request khi so hai bản M4. Tách bắt tay TLS mới, keep-alive HTTP/1.1, các stream HTTP/2 đồng thời, body nhỏ/lớn. Dùng HTTPS trực tiếp như mốc chi phí của dịch vụ. Ghi p50/p95/p99 ở client, request thành công/s, queue-full/timeout, CPU/RSS từng process và các pha ở 11.3. | Chọn đúng công đoạn chiếm thời gian hoặc tạo đỉnh bộ nhớ. Đối chiếu kết quả HTTP, SID/verdict, coverage và origin cho từng request. Theo dõi cả request bị từ chối khi tính kết quả tải cao. |

Bộ mua sắm hiện có xác nhận 59/59 request tới origin, đúng mã HTTP và có evidence M4 COMPLETE trong một lượt lịch sử. Có thể dùng lại làm đối chứng chức năng cùng các fixture chặn đã có. Tập này chưa cung cấp p99 dưới tải hay khả năng chịu tải tối đa. Với khóa luận, công bố workload, kích thước object, tỷ lệ TLS reuse, các tính năng bảo vệ đang bật, số lần lặp và độ dao động. RFC 9411 là phương pháp tham khảo trực tiếp cho benchmark NGFW/NGIPS. [Bằng chứng cửa hàng](../artifacts/UI_Testing/M4_Real_Testing.md) · [IETF RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html).

## 12. Suricata trong firewall hiện có và các phương án cho SENTINEL

### 12.1 Triển khai có tài liệu công khai

| Hệ thống | Tích hợp đã xác minh | Phần áp dụng được |
|---|---|---|
| **IPFire** | Firewall Linux dùng Suricata IPS. Mã dự án cho thấy chain iptables chọn gói chuyển sang NFQUEUE. | Tham chiếu gần nhất với M3 ở ranh giới Linux kernel ↔ Suricata. SENTINEL có thể dùng nftables để giới hạn tập traffic cần kiểm tra và giữ đường chuyển tiếp thông thường trong kernel. [Tài liệu IPS](https://www.ipfire.org/docs/configuration/firewall/ips) · [Mã NFQUEUE của IPFire](https://patchwork.ipfire.org/project/ipfire/patch/20240910143748.3469271-6-michael.tremer%40ipfire.org/) |
| **OPNsense** | FreeBSD PF giữ state và gắn số thứ tự rule. Suricata có IDS thụ động, IPS qua Netmap, hoặc IPS qua Divert để PF chọn lưu lượng theo rule. Màn Alerts đọc EVE. Màn States làm việc với PF và có thể hủy state theo định danh. | Học cách đọc flow, rule và alert từ các nguồn phù hợp. Cơ chế Divert là mẫu chọn traffic theo policy, tương tự về mục đích với NFQUEUE. Số thứ tự rule trong PF có thể lệch sau khi cấu hình thay đổi. [IPS](https://docs.opnsense.org/manual/ips.html) · [PF States](https://docs.opnsense.org/manual/diagnostics_firewall.html#states) · [Mã đọc Alerts](https://github.com/opnsense/core/blob/master/src/opnsense/scripts/suricata/queryAlertLog.py) |
| **AWS Network Firewall** | Classic có stateless engine đi trước stateful inspection dùng Suricata. Next Generation dùng firewall engine dựa trên Suricata firewall mode và một IPS engine dùng rule tương thích Suricata. Tài liệu TLS mô tả xét kết nối, SNI và HTTP đã giải mã theo từng giai đoạn, rồi mã hóa lại khi chuyển tiếp. | Tiền lệ cho tách quyền mở kết nối khỏi quyền gửi request. Tài liệu AWS mô tả thứ tự và hành vi quan sát được. Cơ chế đưa plaintext vào detector và cách lưu session nội bộ của AWS chưa được xác nhận từ các nguồn này. Khi chặn trong TLS inspection theo tài liệu Next Generation, AWS đóng kết nối. SENTINEL hiện có verdict theo request và có thể trả HTTP 403. [Classic](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-rules-engines.html) · [Next Generation engines](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-policy-v2-engines.html) · [Các giai đoạn TLS](https://docs.aws.amazon.com/network-firewall/latest/developerguide/tls-inspection-policy-v2-tls-gate.html) |
| **Arista NG Firewall** | Tài liệu mô tả lựa chọn vị trí kiểm tra IPS trước hoặc sau xử lý mạng, cùng biến cấu hình Suricata. SSL Inspector là chức năng riêng. | Đặt điểm quan sát theo mục tiêu. Chặn kết nối sai policy sớm giúp giảm khối lượng IPS. Muốn quan sát cả lưu lượng bị firewall từ chối cần nguồn counter/log riêng. Tài liệu công khai xác nhận hai chức năng và chưa xác nhận một pipeline Suricata nhận toàn bộ HTTP đã giải mã từ SSL Inspector. [Intrusion Prevention](https://www.arista.com/en/ug-etm-ngf/etm-ngf-ng-firewall-protect-apps) · [SSL Inspector](https://edge.arista.com/shop/ssl-inspector/) |

### 12.2 Paper và cách dùng trong khóa luận

| Nguồn gốc | Kết quả liên quan | Cách dùng |
|---|---|---|
| Eric Leblond và Giuseppe Longo, *Suricata IDPS and its interaction with Linux kernel*, Netdev 1.1, 2016 | Mô tả trực tiếp Netfilter gửi bản sao qua NFLOG hoặc gửi gói qua NFQUEUE để nhận verdict. Giải thích yêu cầu giữ luồng khi chia tải và giới hạn một queue. | Nguồn kỹ thuật sát nhất cho sơ đồ M3 hiện tại. Dùng để giải thích cơ chế. Hiệu năng trong bài phụ thuộc phiên bản và phần cứng được dùng khi đó. [Kỷ yếu Netdev, mục Interaction with Netfilter](https://netdevconf.info/1.1/proceedings/papers/Suricata-IDPS-and-its-interaction-with-Linux-kernel.pdf) |
| Luigi Rizzo, *netmap: A Novel Framework for Fast Packet I/O*, USENIX ATC 2012 | Chỉ ra ba chi phí của packet I/O mà Netmap xử lý bằng cấp phát trước, xử lý theo lô và chia sẻ buffer. | Giải thích đường I/O của OPNsense khi chọn Netmap. Dùng số liệu paper như kết quả của prototype Netmap trong điều kiện bài đo. [USENIX ATC](https://www.usenix.org/conference/atc12/technical-sessions/presentation/rizzo) |
| Thomas Lukaseder, Jessika Fiedler và Frank Kargl, *Performance Evaluation in High-Speed Networks by the Example of Intrusion Detection*, 2018 | So sánh cảm biến nguồn mở với cùng tài nguyên và dữ liệu đầu vào, đánh giá độ chính xác theo băng thông. | Khi tăng throughput, đo cả tỷ lệ dữ liệu được kiểm tra và chất lượng alert. Bài đánh giá IDS, còn SENTINEL cần phép đo riêng cho IPS inline và proxy. [Bản của tác giả](https://arxiv.org/abs/1805.11407) |
| Junghan Yoon và cộng sự, *mmTLS: Scaling the Performance of Encrypted Network Traffic Inspection*, USENIX ATC 2024 | Phân tích chi phí của TLS proxy hai đầu. Prototype dùng TLS end-to-end và chia sẻ khóa với middlebox theo cơ chế của nhóm tác giả. | Dùng làm cơ sở tách chi phí bắt tay, relay/mã hóa và DPI trong benchmark M4. Mô hình chia sẻ khóa cần cơ chế hợp tác từ endpoint, khác với dịch vụ inbound cần phục vụ trình duyệt thông thường của SENTINEL. [USENIX ATC](https://www.usenix.org/conference/atc24/presentation/yoon) |
| *Development of hybrid intrusion detection system based on Suricata with pfSense method for high reduction of DDoS attacks on IPv6 networks*, 2023 | Nghiên cứu ứng dụng tách phát hiện ở Suricata và thực thi ở pfSense. | Dùng như ví dụ tích hợp firewall–IDS. Phần tóm tắt có mâu thuẫn giữa phát biểu throughput tăng và các giá trị được liệt kê, nên ưu tiên nguồn khác cho kết luận định lượng. [Bài báo](https://journals.uran.ua/eejet/article/view/285275/) |

### 12.3 Kiến trúc đề xuất để điều chỉnh

```mermaid
flowchart LR
    C["Client"] --> N["nftables và conntrack"]
    N -->|"FORWARD được phép"| O["Máy đích"]
    N -->|"FORWARD chọn IDS hoặc IPS"| S["Suricata M3"]
    S -. "Verdict NFQUEUE khi inline" .-> N
    N -->|"TCP được chọn cho Request Gate"| P["Proxy TLS và HTTP M4"]
    P <-->|"Request và kết quả kiểm tra"| W["Suricata Request Worker"]
    P -->|"Request được phép"| O
    N -. "State và counter" .-> E["Engine và kho evidence"]
    S -. "EVE" .-> E
    P -. "IPC kiểm tra và kết quả upstream" .-> E
    E --> UI["API và Web UI"]
```

1. **Giữ M1/M2 làm chủ NAT, routing và quyền chuyển tiếp.** Giữ M3 là bộ kiểm tra mạng được policy chọn và phân biệt rõ IDS quan sát bản sao với IPS inline. Nếu cần thống kê lưu lượng bị loại trước inspection, sử dụng counter hoặc log có giới hạn từ chính firewall. Một cảnh báo EVE có thể tồn tại độc lập với một phiên đang sống. [Compiler M3](../internal/dataplane/inspection_schema.go) · [Ghi cảnh báo trước khi ghép phiên](../internal/engine/inspection_runtime.go).
2. **Giảm dữ liệu giữ cho session.** Dùng conntrack làm nguồn cho tuple, state và counter. Trong RAM giữ bản ghi đủ nhỏ để tra nhanh, bảo toàn định danh cho hành động lên phiên. Dựng thông tin NAT khi trả chi tiết, lưu tham chiếu đến policy/generation nếu cần truy vết lịch sử, ghép EVE và evidence M4 theo định danh phù hợp. Với alert đến muộn, giữ dấu vết phiên đã đóng theo TTL và giới hạn dung lượng. So sánh query nhẹ với bản hiện tại khi có nhiều kết nối, nhiều tab và mất event phải resync. [Tuple và NAT](../internal/session/runtime_store.go) · [Ghép phiên còn sống và đã đóng](../internal/session/inspection.go).
3. **Giữ M4 làm chủ verdict theo request, thay adapter sau khi đo.** Đo mốc dựng/ghi PCAP, chờ worker, EVE và TLS trước. Nếu công đoạn vận chuyển dữ liệu chiếm p95/p99, có thể khảo sát một đường nạp packet trong bộ nhớ để giữ các chữ ký đang dùng. Nếu cân nhắc TLS termination rồi chuyển plaintext qua một IPS inline, đó là phương án kiểm tra stream có verdict cấp gói. Cần kiểm chứng hành vi với request truyền nhiều phần, các stream HTTP/2 dùng chung kết nối, dữ liệu được phép xuất hiện ở origin và đơn vị bị chặn. Một packet DROP không cung cấp hợp đồng giữ cả request trước khi gửi hoặc trả HTTP 403 như M4 hiện có. [Worker M4](../internal/inspection/requestworker/pool.go) · [Hợp đồng M4](m4/CODE_CONTRACTS.md).
4. **Đánh giá Suricata firewall mode ở một nhánh thử nghiệm nếu muốn xét policy ở tầng giao thức.** OISF giới thiệu chế độ này là thử nghiệm trong dòng 8.0. Nó thêm hook và luật truy cập bên cạnh threat detection. Ứng dụng rõ nhất cho SENTINEL là đánh giá policy L7 trên một nhóm traffic đã chọn. NAT, routing, conntrack và quyền sở hữu cấu hình kernel vẫn thuộc M1/M2 trong phương án này. Cần benchmark cùng coverage và kiểm tra khi sensor mất hoặc policy thay đổi. [Thông báo phát hành OISF](https://suricata.io/2025/07/08/suricata-8-0-0-released/) · [Thiết kế firewall mode](https://docs.suricata.io/en/suricata-8.0.8/firewall/firewall-design.html).

Khi so SENTINEL với OPNsense hoặc IPFire trên VMware, ghép các cấu hình cùng chức năng như firewall/NAT và IPS trên traffic nhìn thấy được. Đo chi phí TLS inspection của SENTINEL bằng cặp HTTPS trực tiếp và HTTPS qua M4 trên cùng origin. Ghi phiên bản sensor/ruleset, vCPU, RAM, vNIC, kích thước request và tỷ lệ bắt tay mới. Báo cáo throughput và p95/p99 cùng số drop tại queue, số request được kiểm tra hoàn tất và số request tới origin. [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html).

## 13. M4 — nghiên cứu về giải mã TLS và đưa plaintext vào Suricata

### 13.1 Thành phần nào thực sự giải mã?

Với inbound HTTPS, proxy M4 là TLS server đối với trình duyệt, dùng chứng chỉ được cấp cho tên miền dịch vụ. Proxy đồng thời là TLS client đối với origin, thiết lập một phiên TLS riêng và xác minh chứng chỉ upstream. Sau khi thư viện TLS ghép luồng TCP và giải mã TLS records, bộ xử lý HTTP mới thấy method, path, header và body. Worker Suricata nhận biểu diễn HTTP đã rõ để so chữ ký. Một capture ciphertext cộng với khóa riêng của chứng chỉ không đủ để giải mã lại các kết nối dùng ECDHE như TLS 1.3 xác thực bằng chứng chỉ. Giải mã thụ động trong lab cần traffic secrets do endpoint cung cấp hoặc một thiết kế có quyền truy cập khóa phiên. [RFC 8446, Forward Secrecy](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-E.1.1) · [Cấu hình TLS hai đầu và Request Gate](m4/CODE_CONTRACTS.md).

### 13.2 Tài liệu trực tiếp kết hợp TLS và Suricata

| Nguồn | Cách đưa plaintext vào Suricata | Liên hệ với M4 |
|---|---|---|
| **NIST NCCoE SP 1800-37**, bản cuối 2025, cùng tài liệu triển khai công khai | Mô hình *break and inspect* kết thúc TLS rồi mã hóa lại, chuyển bản sao plaintext qua kênh `DECRYPTED` cô lập để phân tích. Phần Shared Components ghi rõ Suricata sinh sự kiện trong nền tảng NetScout và công bố cấu hình/rule dùng cho các ca chứng minh. | Tiền lệ có TLS 1.3 và Suricata đo được nội dung sau giải mã. Bằng chứng ở phần phân tích chung là phát hiện trên kênh quan sát. Cam kết chặn từng HTTP request trước origin cần kiểm chứng riêng. [NIST SP 1800-37](https://csrc.nist.gov/pubs/sp/1800/37/final) · [Kiến trúc](https://pages.nist.gov/nccoe-tls-visibility/D_Architecture.html) · [Cấu hình Suricata](https://pages.nist.gov/nccoe-tls-visibility/N0_Shared_Components.html). |
| **Soner Tari, SSLproxy + icapsuricata**, triển khai mã nguồn mở và trình bày tại SuriCon | Proxy kết thúc TLS rồi gửi HTTP đã giải mã qua ICAP. Dịch vụ tạo luồng TCP/IP mô phỏng trong RAM, đưa vào `libsuricata` và trả kết quả cho proxy. Theo README, H2/H3 do proxy kết thúc và ánh xạ header sang H1 cho kiểm tra nội dung theo từng stream. | So sánh gần nhất với cách M4 đang dựng TCP tổng hợp. Hiện thực cho thấy có thể chuyển packet mô phỏng trong RAM. Hành vi streaming của PoC, quyền giữ toàn request, thời điểm trả verdict và khả năng dùng với Suricata đang đóng gói cần đối chiếu trước khi chọn. Tác giả mô tả đây là PoC đang phát triển. [SuriCon](https://suricon.net/agenda-lisbon/) · [Mã icapsuricata](https://github.com/sonertari/icapsuricata) · [Ghi chú tác giả](https://forum.suricata.io/t/update-on-icap-integration-proposal-working-implementation-of-sslproxy-icap-branch-icapsuricata-libsuricata-service/6357). |
| **OISF, tích hợp Symantec SSL Visibility** | Appliance giải mã và trình bày plaintext dưới dạng TCP packets cho Suricata. Ở IPS mode, khi Suricata báo DROP, appliance gửi RST để kết thúc phiên. | Ví dụ cụ thể của kiểm tra stream cấp gói. Thay Request Gate bằng đường này sẽ đổi phạm vi thực thi từ quyết định HTTP của proxy sang verdict trên gói và khả năng đóng kết nối. [Tài liệu tích hợp OISF](https://docs.suricata.io/en/suricata-7.0.12/3rd-party-integration/symantec-sslv.html). |
| **Netresec PolarProxy** | TLS proxy xuất traffic đã giải mã thành PCAP hoặc stream PCAP; tài liệu nêu dùng Suricata để tạo alert từ PCAP. | Đối chứng cho kiến trúc TLS termination → dữ liệu plaintext → detector. Đường xuất PCAP dùng cho quan sát và benchmark độc lập với quyền gửi request của forward path. [Tài liệu PolarProxy](https://www.netresec.com/?page=PolarProxy). |

### 13.3 Paper về phương án giải mã và chi phí

- **Yoon và cộng sự, *mmTLS: Scaling the Performance of Encrypted Network Traffic Inspection*, USENIX ATC 2024.** Phân tích chi phí kết thúc hai phiên TLS và chuyển tiếp dữ liệu. Prototype chọn chia sẻ khóa để giữ một phiên end-to-end và cần endpoint tham gia. Với cửa hàng SENTINEL, bài này giúp thiết kế phép đo riêng HTTPS trực tiếp, proxy TLS có cùng giao thức hai đầu, và proxy TLS có worker. Chênh lệch giữa hai cấu hình proxy cùng workload giúp ước lượng chi phí riêng của inspection. [Paper mmTLS](https://www.usenix.org/conference/atc24/presentation/yoon).
- **Wilkens và cộng sự, *Passive, Transparent, and Selective TLS Decryption for Network Security Monitoring*, IFIP SEC 2022.** Endpoint cung cấp chọn lọc khóa phiên cho hệ thống giám sát. Prototype là Zeek và minh họa quan sát thụ động với endpoint được quản lý. Có thể dùng giải mã thụ động làm đường đối chứng nghiên cứu để xem nội dung TLS trong môi trường lab. Enforcement trước origin thuộc cơ chế khác. [Bản công khai của tác giả](https://arxiv.org/abs/2104.09828).
- **Durumeric và cộng sự, *The Security Impact of HTTPS Interception*, NDSS 2017.** Đo các TLS interception proxy thực tế, phát hiện những kết nối bị giảm mức bảo vệ và các lỗi xác minh chứng chỉ. Đây là cơ sở để đưa xác minh hostname, chuỗi CA upstream và kiểm tra hai đầu TLS vào tiêu chí nghiệm thu, kể cả khi mục tiêu sửa chỉ là tăng tốc worker. [Paper NDSS](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/security-impact-https-interception/).

### 13.4 Phương án cụ thể cho M4

1. **Giữ TLS termination và gate ở proxy.** Đường hiện tại giữ toàn bộ request trong giới hạn cấu hình, dựng một cuộc hội thoại cho worker rồi chỉ gửi khi engine trả ALLOW tương ứng. PCAP mô phỏng mô tả nội dung HTTP và dùng tuple tổng hợp. M4 đưa semantics của HTTP/2 vào biểu diễn H1 để kiểm tra nội dung. Response 204 trong PCAP là tín hiệu tổng hợp để đóng hội thoại worker. Phạm vi hiện tại là kiểm tra nội dung request, còn phân tích wire HTTP/2, response thật và trạng thái Suricata xuyên nhiều request cần thiết kế riêng. [Hợp đồng M4](m4/CODE_CONTRACTS.md#11-synthetic-request-pcap-t19) · [Builder](../internal/inspection/requestpcap/builder.go).
2. **Thử adapter trong RAM nếu số đo cho thấy đường PCAP/EVE chiếm độ trễ.** Học mô hình inject packet của icapsuricata và ví dụ C từ OISF. Thử nghiệm trong process worker riêng với phiên bản detector cố định, đầu vào cùng biểu diễn HTTP và cùng ruleset. Ưu tiên thử giữ nguyên phạm vi từng request để so sánh trước và sau. Điều kiện nhận kết quả gồm đúng request, generation, sensor/ruleset, bằng chứng detector đã xử lý xong và ánh xạ đúng khi nhiều request cùng chạy. Một queue nhận job hoặc một callback chấp nhận packet chỉ xác nhận nhận dữ liệu. Proxy vẫn cần tín hiệu hoàn tất hợp lệ trước khi chuyển tiếp. Đánh giá cả thời gian chuyển giao, RSS, reset worker, deadline và ảnh hưởng khi guard/cấu hình thay đổi. [Ví dụ C từ OISF](https://github.com/OISF/suricata/blob/main/examples/lib/custom/main.c) · [Triển khai icapsuricata](https://github.com/sonertari/icapsuricata).
3. **Thử theo ba chế độ có cùng corpus đã gán nhãn hoặc fixture lưu sẵn.** M3 quan sát HTTPS mã hóa để lấy mốc nhìn thấy metadata. Worker kiểm tra nội dung HTTP tương đương để làm đối chứng phát hiện. M4 chạy HTTPS thực qua proxy để đối chiếu kết quả phát hiện, verdict và request đến origin. Trên M4, ghi riêng TLS handshake/ALPN, `COMPLETE` hoặc coverage khác, SID, verdict engine và log origin. Thêm TLS 1.2 ECDHE, TLS 1.3, HTTP/1.1 tái sử dụng kết nối, HTTP/2 nhiều stream, body nén hợp lệ và worker timeout. Báo riêng p95/p99 khi kết nối mới và khi reuse. Kiểm chứng upstream sai chứng chỉ và request bị chặn vẫn theo đúng hợp đồng. [NIST functional demonstrations](https://pages.nist.gov/nccoe-tls-visibility/F_Demonstrations.html) · [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html).

Bằng chứng SENTINEL hiện có gồm 59/59 request cửa hàng hợp lệ được giải mã và ghi `COMPLETE`, cùng hai ca HTTPS lịch sử có SID, HTTP 403 và request tương ứng vắng ở origin. Các kết quả đó dùng được để làm mốc hồi quy khi đổi adapter. Việc tính độ bao phủ phát hiện cần thêm corpus có nhãn và thống kê theo từng kiểu xử lý nội dung. [Kết quả lab cửa hàng và evidence lịch sử](../artifacts/UI_Testing/M4_Real_Testing.md).

## 14. Thứ tự cải tiến đề xuất cho SENTINEL

Thứ tự này ưu tiên giảm CPU/RAM trên VM khi người vận hành mở UI và giảm độ trễ HTTPS của cửa hàng. Đường chuyển tiếp L3/L4 dựa trên nftables và conntrack. M3 kiểm tra gói và flow theo policy. M4 kiểm tra nội dung HTTP sau khi proxy kết thúc TLS và engine cấp verdict cho từng request. Ba đường đo có đơn vị khác nhau gồm chi phí đọc session, packet/s và request/s. [Sơ đồ đường dữ liệu](#123-kiến-trúc-đề-xuất-để-điều-chỉnh) · [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html).

| Ưu tiên | Thay đổi đề xuất | Bằng chứng để chọn và nghiệm thu |
|---|---|---|
| **1 · M2 và API Sessions** | Dùng bản ghi gọn để lọc và sắp thứ tự, rồi chỉ dựng dữ liệu trả về cho các dòng trong trang. Đọc policy snapshot một lần cho cả trang. Gom refresh counter trùng giữa các lượt đọc cùng flow và cho UI biết tuổi dữ liệu. Sau khi đo RAM mỗi phiên, dựng phần NAT trùng lặp khi trả chi tiết từ hai tuple đã lưu. | `ListSessions` có thể gọi `Query` hai lần, mỗi lần clone toàn bộ phiên. So p95 API, CPU và cấp phát theo số phiên và số tab. Giữ kết quả lọc, thứ tự và tổng bản ghi, định danh phiên kể cả khi tuple tái sử dụng, liên kết EVE và thao tác kết thúc phiên. [Mã ListSessions](../internal/engine/runtime_service.go#L412) · [Mã Query](../internal/session/runtime_store.go#L1009) · [OPNsense States](https://docs.opnsense.org/manual/diagnostics_firewall.html#states) · [mOS, USENIX NSDI](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/jamshed). |
| **2 · M4 và ngân sách bộ nhớ** | Đặt trước ngân sách byte của PCAP trước khi dựng, giữ cận trên kiểm chứng được, quyết toán theo số byte thật và trả ngân sách trên mọi kết quả. Đo riêng peak RSS do HTTP body, giải nén và PCAP để biết giới hạn queue áp lên phần nào. | Pool có giới hạn slot và builder. `QueueBytes` hiện được kiểm sau `requestpcap.Build`. So peak RSS, request hoàn tất/s, queue-full và timeout ở cùng tải. Giữ hành vi giới hạn lớp HTTP, deadline và fail mode của profile. [Mã pool](../internal/inspection/requestworker/pool.go#L135) · [SEDA, SOSP](https://people.eecs.berkeley.edu/~brewer/papers/SEDA-sosp.pdf). |
| **3 · M4 và đường xử lý chiếm nhiều thời gian nhất** | Đo TLS hai đầu, chuẩn hóa HTTP và giải nén body, dựng PCAP, xếp hàng, I/O, chờ hoàn tất và kiểm tra policy. Chọn cách cải tiến từ số đo. | Ca cửa hàng có 59/59 `COMPLETE`, gồm 5 request H2 cùng một kết nối. Dùng lại làm baseline chức năng và bổ sung tải có nhiều stream đồng thời để đo p95/p99. [Lượt cửa hàng](../artifacts/UI_Testing/M4_Real_Testing.md#lượt-live-ngày-28112026) · [mmTLS, USENIX ATC](https://www.usenix.org/conference/atc24/presentation/yoon). |
| **4 · M3 và chuyển tiếp** | Nếu NFQUEUE bão hòa dưới tải mục tiêu, thử nhiều queue theo flow và giữ hai chiều của một flow cùng đường xử lý khi tái ráp. Nếu có backlog ở EVE/ghép phiên, tập trung vào consumer quan sát. Chỉ khảo sát `flowtable` khi forwarding L3/L4 thuần là điểm nghẽn đo được. | Đo traffic thực sự được kiểm tra, packet/s, queue drops và CPU mỗi lõi. Với flowtable, xác minh tác động của commit, block, thu hồi phiên và chuyển tuyến M5 vì hook phía sau ingress có thể bị bỏ qua. [Compiler NFQUEUE](../internal/dataplane/inspection_plan.go#L151) · [Leblond và Longo, Netdev](https://netdevconf.info/1.1/proceedings/papers/Suricata-IDPS-and-its-interaction-with-Linux-kernel.pdf) · [Linux flowtable](https://docs.kernel.org/networking/nf_flowtable.html). |

### 14.1 Chọn thay đổi M4 từ số đo

- **Chờ PCAP/EVE chiếm p95/p99.** Đối chiếu thời gian I/O với thời gian chờ polling. Worker hiện là tiến trình được tái sử dụng, nhưng mỗi request có thư mục job riêng. Nếu I/O chiếm ưu thế, thử thư mục tạm trong RAM có giới hạn trước. Nếu polling hoặc đường truyền PCAP vẫn chiếm ưu thế, thử worker riêng nạp packet tổng hợp vào `libsuricata` trong RAM theo hướng icapsuricata. Giữ cùng biểu diễn HTTP và ruleset để đo riêng tác động của adapter. M4 chỉ gửi body tới origin khi nhận verdict ALLOW hợp lệ cho đúng request. Việc hoàn tất kiểm tra, timeout, policy generation và fail mode là một phần của phép so. [Mã vòng đời job](../internal/inspection/requestworker/pool.go#L288) · [Mã polling](../internal/inspection/requestworker/suricata.go#L145) · [icapsuricata](https://github.com/sonertari/icapsuricata) · [NIST NCCoE, TLS 1.3](https://pages.nist.gov/nccoe-tls-visibility/N0_Shared_Components.html).
- **Bắt tay TLS upstream chiếm thời gian.** Kiểm tra tỷ lệ mở mới và tái sử dụng kết nối. M4 hiện tạo HTTP transport upstream theo kết nối client, nên chi phí mở TLS upstream có thể lặp khi nhiều client gửi ít request. Thử pool dùng chung trong một nhóm kết nối có cùng backend, SNI, CA, thế hệ cấu hình và ngữ cảnh định tuyến. Đo riêng TLS 1.2/1.3, kết nối mới và keep-alive. [Mã tạo transport](../internal/proxy/http1_gate.go#L196) · [mmTLS](https://www.usenix.org/conference/atc24/presentation/yoon) · [NDSS, HTTPS Interception](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/security-impact-https-interception/).
- **Tra policy sau inspection chiếm CPU.** `EvaluateRequest` gọi lại `OpenConnection`, rồi đọc chương trình policy để lấy plan theo policy ID. Thử chia sẻ snapshot policy bất biến theo generation giữa các request. Mỗi lần cấp ALLOW vẫn đối chiếu generation, source block và thu hồi phiên theo trạng thái hiện tại. [Mã quyết định request](../internal/engine/gate_request.go#L338) · [Mã đánh giá kết nối](../internal/engine/gate_service.go#L106).

### 14.2 Phép đo trước và sau

Đo M2 với cùng tập flow và lần lượt mở 0, 1 và nhiều tab Sessions. Đo M4 với cùng ca cửa hàng qua HTTPS trực tiếp, qua proxy kết thúc TLS hai đầu trong cấu hình lab đối chứng và qua Request Gate đầy đủ. Cặp proxy có cùng thiết lập TLS giúp ước lượng phần chi phí do DPI. Tách kết nối TLS mới khỏi kết nối tái sử dụng và giữ cùng tài nguyên VM, workload, ruleset và tải đưa vào. Báo p95/p99 cùng số request thực sự hoàn tất và loại evidence. Chạy lại các fixture phòng thủ hiện có và đối chiếu SID, verdict, mã HTTP và log origin, gồm trường hợp nhiều stream và worker hết hạn. [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html) · [Hợp đồng Request Gate](m4/CODE_CONTRACTS.md) · [Kịch bản cửa hàng](../artifacts/UI_Testing/M4_Real_Testing.md).

## 15. M2 — đồng bộ conntrack, cập nhật phiên và truy vết policy

Rà soát mã nguồn ngày 29/11/2026. Conntrack giữ tuple theo hai chiều, NAT, trạng thái, timeout và bộ đếm khi bật accounting. RuntimeStore là bản chiếu phục vụ quản trị. Phần dữ liệu riêng của SENTINEL cần cho biết phiên thuộc policy và generation nào, có evidence M3/M4 nào và có thể thao tác an toàn lên phiên hiện tại hay không. Các hướng bên dưới bổ sung cho tối ưu truy vấn ở mục 11. Mức tiết kiệm tài nguyên cần được đo trên VM. [Kiểu phiên](../internal/domain/session_m2.go#L71) · [Sysctl conntrack](https://docs.kernel.org/networking/nf_conntrack-sysctl.html).

### 15.1 Tách dung lượng RuntimeStore khỏi ngân sách đồng bộ

`dumpLimits()` dùng `Store.Capacity()` làm giới hạn số bản ghi đọc từ conntrack. Mặc định store chứa tối đa 50.000 phiên và engine có thể nhận giá trị khác từ cấu hình Running. Lượt dump tính cả entry trước khi lọc các phiên được giữ trong store. Vì vậy, bảng conntrack có thể vượt giới hạn đọc dù số phiên cần hiện trên UI còn thấp. Khi dump thiếu hoặc có tín hiệu mất event trong lúc đọc, `resync` đánh dấu degraded và bỏ qua bước đối soát những phiên vắng mặt. Đây là hành vi an toàn cần giữ. Nếu lần đọc tiếp theo gặp cùng giới hạn, nó vẫn có thể thất bại. [Mặc định store](../internal/session/runtime_store.go#L36) · [Cấu hình engine](../cmd/ngfw-engine/main.go#L120) · [Giới hạn dump](../internal/engine/runtime.go#L440) · [Đọc multipart](../internal/conntrack/source_linux_transport.go#L187).

`resync` giữ `applyMu` trong suốt dump. `applyEvent` cần cùng khóa, nên thời gian chờ I/O và xử lý bản ghi có thể dồn sự kiện vào queue. Đây là khả năng suy ra từ code, cần đo trước khi kết luận tần suất xảy ra. Hiện đã có lịch dự phòng 30 giây, chỉ một lượt resync được chạy tại một thời điểm và có `lossVersion` để phát hiện mất event trong lúc đọc. Linux conntrack cho thấy áp lực bảng kernel có thể làm mất entry hoặc ảnh hưởng tạo kết nối. Netlink có cơ chế báo mất thông điệp riêng. [Resync](../internal/engine/runtime.go#L262) · [Consumer](../internal/engine/runtime.go#L452) · [Westphal, Netdev 2017](https://www.netdevconf.org/2.1/papers/conntrack.pdf) · [Neira Ayuso và cộng sự, Netlink](https://people.netfilter.org/pablo/netlink/netlink.pdf).

1. **Đo riêng ba tầng.** Thêm `nf_conntrack_count/max` và delta `insert-failed`, `drop`, `early-drop` nếu kernel cung cấp. Tách tín hiệu mất netlink, queue áp dụng conntrack đầy và số ghi đè trong ring sự kiện UI. `Stats()` hiện gộp hai loại sau vào `EventDrops` dù ảnh hưởng của chúng khác nhau. Giữ `CapacityDrops` riêng, thêm thời điểm hoàn thành đối soát gần nhất và thời gian chờ khóa. `nf_conntrack_count` đếm entry được cấp phát, do đó số này có thể khác số session UI. [Thống kê hiện tại](../internal/engine/runtime.go#L967) · [Bộ đếm kernel](https://docs.kernel.org/7.1/netlink/specs/conntrack.html#get-stats) · [Sysctl conntrack](https://docs.kernel.org/networking/nf_conntrack-sysctl.html).
2. **Tách hai ngân sách.** Giữ giới hạn RAM của store. Cho lượt đọc có giới hạn riêng theo số bản ghi, byte và thời gian. Duyệt theo luồng và chỉ giữ dấu đã thấy cho các identity thuộc phạm vi đối soát, gồm các phiên đang theo dõi và dấu phiên đã ẩn nếu cơ chế dọn dẹp còn cần. Khi phải chia phạm vi đọc, chỉ kết luận phiên vắng mặt trong phạm vi đã đọc đủ. Nếu lượt đọc chưa hoàn chỉnh, báo trạng thái dữ liệu và dùng `Get` có giới hạn cho ca cần xác minh. Thử tăng khoảng lùi giữa các lần lỗi lặp khi vượt ngân sách. [Xác minh hết hạn](../internal/engine/runtime.go#L384) · [Đối soát phiên vắng mặt](../internal/session/runtime_store.go#L1235).
3. **Thu ngắn vùng giữ khóa nếu số đo xác nhận queue dồn trong dump.** Thử đọc ngoài khóa và áp dụng theo lô có giới hạn, ghi nhận mốc bắt đầu đọc, thay đổi xảy ra trong lượt đọc và trạng thái mất event. Khi hợp nhất, đối chiếu đúng phiên theo identity, bỏ snapshot đến trễ đã bị event mới hơn thay thế. Với phiên vắng mặt còn mơ hồ, xác minh lại trước khi đóng. Ca bắt buộc gồm `DESTROY` xen vào dump, tuple được tái sử dụng, mất event giữa lượt đọc, giới hạn đọc bị chạm và Commit khi refresh đang chạy. [Mốc `LastObservedAt` và xử lý `DESTROY`](../internal/engine/runtime.go#L463).

### 15.2 Cập nhật counter theo nhu cầu và giảm việc trên mỗi lần đọc

Welte mô tả lấy bộ đếm từ conntrack lúc kết thúc flow và kết hợp lấy mẫu trong khi flow còn hoạt động. Cơ chế sự kiện của mOS cho phép ứng dụng đăng ký đúng loại chuyển trạng thái cần xử lý. SENTINEL đã bật accounting và giới hạn refresh mỗi trang ở tối đa 8 truy vấn `Get` trong ngân sách chung 750 ms. Tuy vậy, byte/packet tăng cũng làm `changed` bật trong store. `applyRecord` vẫn chạy phân loại zone và nhánh đó có thể đánh giá lại policy, gọi `OnSessionChanged` của inspection. [Welte, OLS 2005](https://www.kernel.org/doc/ols/2005/ols2005v2-pages-273-278.pdf) · [Jamshed và cộng sự, mOS, NSDI 2017](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/jamshed) · [Accounting](../deploy/91-ngfw-conntrack.conf) · [Cập nhật counter](../internal/session/runtime_store.go#L414) · [Điều phối cập nhật](../internal/engine/runtime.go#L537).

Tách cập nhật chỉ có bộ đếm khỏi cập nhật thay đổi identity, NAT, state, mark hoặc generation. Đường chỉ có bộ đếm cập nhật số liệu và thời điểm lấy mẫu. Các thay đổi có ảnh hưởng đến policy, retry quyết định hoặc ghép với inspection vẫn đi qua đường đầy đủ. Gom các truy vấn counter trùng nhau khi nhiều tab mở cùng phiên. Hiển thị độ mới theo từng chiều có dữ liệu. Nếu mất `DESTROY`, số byte cuối của phiên có thể chưa biết. Chỉ tính tốc độ bằng delta giữa hai mẫu hợp lệ của cùng một phiên. [Refresh có kiểm tra identity](../internal/engine/runtime.go#L93) · [Consumer inspection](../internal/engine/inspection_runtime.go#L480).

Nghiên cứu của Ghag và cộng sự dùng eBPF để quan sát vòng đời conntrack và nhận diện các flow chiếm nhiều băng thông. SENTINEL có thể thử bảng lưu lượng theo delta của các phiên được lấy mẫu trước. Nếu netlink vẫn là nút thắt hoặc độ phân giải lấy mẫu chưa đủ, mới so eBPF với ctnetlink về chi phí CPU, độ trễ, độ bao phủ và độ ổn định qua phiên bản kernel. Phương án eBPF ở đây phục vụ quan sát. [Ghag và cộng sự, Linux Plumbers 2019](https://lpc.events/event/4/contributions/490/attachments/243/530/bpf-traffic-footprint-paper.pdf).

### 15.3 Tối ưu cache L3/L4 và bổ sung căn cứ truy vết policy

- **Hiệu năng đường chuyển tiếp.** Compiler sinh một rule cache cho mỗi cặp slot zone có thứ tự, tức `N × N` rule với `N` slot hợp lệ khi cache bật. Thử thay chuỗi này bằng một phép kiểm tra mark đã mask trong set nftables có đúng cùng tập giá trị. Guard block/thu hồi, kiểm tra `invalid`, điều kiện `established`, mask, epoch và fallback khi trượt cache phải giữ cùng hành vi. So A/B với nhiều zone và đo kernel CPU, packet/s, độ trễ và chi phí Commit. Chạy đối chứng đổi generation, NAT, hai chiều kết nối, block và thu hồi khi flow vẫn sống. [Compiler](../internal/dataplane/compiler_m2.go#L54) · [Guard](../internal/dataplane/compiler_m2.go#L139) · [nftables sets](https://www.netfilter.org/projects/nftables/manpage.html).
- **Truy vết policy.** `ct mark` hiện mã hóa epoch và cặp zone, chừa byte thấp. Hai policy đủ điều kiện trong cùng cặp zone có thể ghi cùng mark. `KernelCacheVerified` chứng minh mark tương thích với cache và policy đang được đánh giá cho phiên. UI có thể ghi rõ “Policy theo Running” và mức bằng chứng hiện có. Nếu khóa luận cần xác nhận rule từng đi qua ở kernel, thử tùy chọn chẩn đoán ghi mã policy gắn với generation vào phần bit được dành riêng trong `ct label`. Định nghĩa label chỉ rule đã ghi nhãn gần nhất và xác định điều kiện ghi lại khi đổi policy hoặc xử lý chiều trả lời. Tra qua bảng policy/generation có vòng đời rõ ràng. Phiên cũ thiếu label, label không khớp hoặc đã mất bảng ánh xạ phải thể hiện chưa xác nhận. Label phục vụ giải thích, còn chuyển tiếp và thu hồi dựa trên các kiểm tra hiện có. Đo RAM kernel và số update netlink trước khi bật rộng. [Ghi mark](../internal/dataplane/compiler_m2.go#L125) · [Xác minh cache](../internal/engine/runtime_service.go#L460).

RFC patch năm 2012 mô tả ý tưởng labels. Kích thước 128 bit dùng để cân nhắc ở đây lấy theo tài liệu nftables hiện hành. Patch OVN 2019 dùng label để ánh xạ entry về ACL. Patch 2022 đưa một số trường so khớp có mask sang mark để phù hợp offload trên một số NIC. Logical flows OVN hiện hành minh họa cách kiểm tra `ct_mark.blocked` trước khi cho phép chiều trả lời. Áp dụng cho SENTINEL là giữ quyết định chuyển tiếp gọn và tách metadata chẩn đoán. Hiệu năng trên VMware cần số đo riêng. [RFC connlabel 2012](https://lwn.net/Articles/524593/) · [nftables `ct_label`](https://wiki.nftables.org/wiki-nftables/index.php/Data_types#Connection_tracking_label_type) · [OVN 2019](https://lists.linuxfoundation.org/pipermail/ovs-dev/2019-April/358216.html) · [OVN 2022](https://mail.openvswitch.org/pipermail/ovs-dev/2022-March/392865.html) · [Logical flows OVN](https://docs.ovn.org/en/latest/ref/ovn-logical-flows.7.html).

### 15.4 Thứ tự thực hiện và nghiệm thu

1. **Đo và tách giới hạn resync trước.** Dùng kết nối TCP/UDP hợp lệ trong VMware và fixture mô phỏng mất event. Đo tỷ lệ dump hoàn chỉnh, độ sâu queue, thời gian dữ liệu thiếu, phiên đóng nhầm và thời gian phục hồi. Đối chiếu kernel và RuntimeStore trong cùng phạm vi theo dõi.
2. **Tối ưu cập nhật counter sau đó.** Đo CPU engine, p95 API, số `Get`, số lần đánh giá policy và số callback inspection khi đóng UI, mở một tab và mở nhiều tab. Đối chiếu đúng tuple NAT, SID và request evidence, thời điểm counter cập nhật và hành vi thu hồi.
3. **Benchmark set nftables riêng.** Thay đổi số zone, số policy và mật độ kết nối để biết phần chi phí thực sự đến từ cache. Thử label khi cần truy vết policy ở kernel và thử eBPF khi có số đo cho thấy giới hạn quan sát. Hai thử nghiệm này có mục tiêu riêng với benchmark forwarding.
