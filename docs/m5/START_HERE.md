# M5 — checkpoint triển khai, 28/11/2026

Source hiện đã nối Routing, WAN Failover/ECMP, HAProxy và VRRP vào giao dịch
engine và UI trạng thái. Lab Linux chạy systemd đã kiểm tra Commit, traffic
HAProxy, IPv4 ECMP qua hai interface, WAN failover và VRRP takeover.
[Kết quả hiện tại](../../artifacts/m5-core-check-20261128/RESULTS.md) ·
[Theo dõi các công việc và gate còn mở](M5_EXECUTION_MAP.md).

## Checkpoint VMware routing 21/11

**Phạm vi hiện tại: Dynamic Routing. Code routing đã triển khai lên VM và các phép thử cốt lõi với FRR thật đã qua, gồm hai peer/ECMP, route policy, prefix limit và recovery. Đã sửa BFD JSON, giới hạn received routes và cache/UI freshness. Chưa công bố toàn ma trận appliance hoặc production-ready.**
[Checkpoint VM mới nhất và giới hạn nghiệm thu](../../artifacts/m5-routing-finish-20261121/RESULTS.md). Sau thử, Running/Candidate trở về baseline; engine/UI mới vẫn giữ. Routing trong Running đang tắt, FRR inactive.

Checkpoint này thay thế các nhận xét lịch sử bên dưới về việc chưa cài FRR/chưa deploy/chưa có installed proof. [Source integration 20/11](../../artifacts/m5-routing-20261120/RESULTS.md) vẫn là bằng chứng của source tại thời điểm đó.

Các đoạn checkpoint 19/11 sau đây giữ lại làm lịch sử; phần cập nhật routing 20/11 ở cuối trang thay thế các nhận xét cũ về source chưa có assembly/worker/UI.
[Editor M5 mới nhất — kiểm tra Windows](../../artifacts/m5-editor-20261119/RESULTS.md) ·
[Negotiation commit/rollback mới nhất — kiểm tra Windows](../../artifacts/m5-config-negotiation-20261118/RESULTS.md) ·
[IPC/API đọc trạng thái M5](../../artifacts/m5-status-read-20261118/RESULTS.md) ·
[Worker/cache Keepalived mới nhất](../../artifacts/m5-ha-monitor-20261118/RESULTS.md) ·
[Lifecycle Keepalived mới nhất](../../artifacts/m5-ha-lifecycle-20261118/RESULTS.md) ·
[WAN/ECMP mới nhất](../../artifacts/m5-wan-20261118/RESULTS.md) ·
[Keepalived mới nhất](../../artifacts/m5-keepalived-20261118/RESULTS.md) · [HAProxy](../../artifacts/m5-haproxy-20261117/RESULTS.md) · [Admission/readiness](../../artifacts/m5-admission-20261117/RESULTS.md) · [Ownership](../../artifacts/m5-ownership-20261117/RESULTS.md) · [Backend FRR](../../artifacts/m5-backend-20261117/RESULTS.md) · [Checkpoint nền](../../artifacts/m5-implementation-20261117/RESULTS.md).

Code hiện có optional `network_services`, strict decode/deep clone, validation,
runner, artifact/secret refs, observer kernel, hook route ownership, WAL và adapter
FRR. Adapter có prepare/snapshot/reload/verify/reserve/quiesce/restore và đọc JSON
OSPF/BGP/BFD/RIB. Xác nhận reload bằng cấu hình daemon thực tế; không suy ra thành
công từ exit code. Prefix giữ chỗ là exact match, kể cả /0.

Coordinator đã có Prepare/Apply/Finalize/Recover, giữ snapshot dataplane cũ gồm
epoch/hash; compensation có context riêng sau khi caller bị hủy. Test giao dịch
dùng adapter admission/readiness giả; các adapter cụ thể ownership, admission và
readiness đã có implementation và lab riêng. Guard chỉ ghi table M5, ràng buộc
WAL/Running và đọc lại kernel. Helper readiness đã chạy dưới UID không phải root.
Chưa chứng minh toàn giao dịch
trên appliance hoặc hoàn thành cách nối mọi nhánh rollback sau publication.

Ánh xạ zone chỉ lấy reachable prefix do admin cấu hình; route học được không tự
cấp zone. Cấu hình không có M5 hoặc M5 tắt giữ matcher cũ. Không thêm thông báo
polling vào runtime event buffer chung.

Lab dùng FRR 8.4.4 thật trong namespace riêng để kiểm tra BGP, OSPF, BFD, policy,
static redistribution, reload, reservation/restore và transport của backend Go.
Đây chưa thay thế acceptance A00–A32 hoặc proof service/capability của bản cài.

**196 là RTPROT_ZSTATIC của FRR**, không dùng cho M1. Protocol dự kiến của M1 là
**200**, vẫn cần collision check và exact kernel key + manifest. Chưa đổi route
protocol trên appliance. [Nguồn FRR 8.4.4](https://github.com/FRRouting/frr/blob/frr-8.4.4/zebra/rt_netlink.h).

Planner xác minh snapshot/applied hash, accepted manifest và kernel key. WAL giữ
protocol cũ để compensation trả đúng boot/static; normal disable trả route về
boot. Observer đọc link details, địa chỉ và route cả hai family; static ownership
của M5 vẫn chỉ IPv4. Dạng đọc chi tiết giữ protocol boot trong output iproute2.

Phần còn lại: ownership cho RPDB/socket, topology rebind và handoff VIP của HA;
tích hợp admission/readiness, worker thu thập trạng thái, package/unit/permission
proof, rồi lắp T08 và trang trạng thái T24. T23 đã có editor cho Routing/policy/
OSPF/BGP/BFD, WAN, HAProxy/TLS và HA/VRRP, dùng cùng Candidate và Validate/Commit.
Editor giữ nguyên trường không sửa, giá trị 0/null/false, khóa schema/capability
không hỗ trợ và giữ bản nháp khi lỗi hoặc khi tải lại cấu hình. Chưa triển khai
lượt UI này lên VM; engine hiện tại vẫn khóa lưu/kích hoạt M5 chưa được lắp đủ.
T22 đã có cache/phân trang, optional IPC và API chỉ đọc;
đã kiểm thử HTTP qua Unix socket, chưa lắp vào engine đang phục vụ. Negotiation
cho commit/rollback và deadline 190s/200s/205s đã có code/test Windows; lượt sửa mới
chỉ cross-build Linux, chưa chạy test Linux/VM. Cache chỉ đọc không mở chốt kích hoạt.
WAN đã có lease sysctl với journal riêng,
observer theo generation và TCP probe mới bind source/device; native lab dùng
bảng định tuyến Linux thật cùng metadata FRR giả lập. Thay lease giữa các
generation, khôi phục qua reboot và worker lắp trong engine vẫn còn phải làm;
HAProxy có adapter và native lab; Keepalived đã có Prepare/Snapshot/Apply/Verify/
Restore/Status với journal, guard và readiness false. Nguồn JSON mới kiểm tra
pidfd, cgroup của unit, generation trong health script và VIP thật trong kernel;
native lab lifecycle đã qua 20 kiểm tra, gồm observer chỉ có NET_ADMIN. Worker
FIFO/cache cũng đã có và qua 20 kiểm tra native riêng: JSON/kernel quyết định
role, mất FIFO được phục hồi bằng polling, cache hết hạn trả UNKNOWN. Mỗi lần đọc
cache từ UI không khởi chạy process; không giữ lịch sử event vào RuntimeStore.
Lắp worker vào engine, unit/mount dump bản cài và nghiệm thu hai appliance còn việc.
[Trạng thái từng task](M5_EXECUTION_MAP.md).
Engine/compiler/IPC tiếp tục từ chối kích hoạt M5 chưa được lắp đủ.

Baseline HEAD `94710823bf6825012a81e1a8a9c51d7b23420115` cộng dirty work
[đã lưu SHA256](../../artifacts/m5-coding-readiness-20261117T052151Z/baseline.json).
Không đổi NIC đang dùng. Lab namespace không cần thêm card VMware; WAN2/HA thật
cần topology riêng theo MAC, không ghi đè MGMT hoặc ens40.
# Current routing slice — 2026-11-20

The user narrowed the next delivery to Dynamic Routing. The source now includes
the routing-only opt-in engine composition (`NGFW_M5_ROUTING=1`), startup WAL
recovery, monotonic post-publication restoration, static ownership proof,
bounded status and config-reconcile workers, and the on-demand Running routing
views in the existing M5 editor. Default deployment stays on the legacy path.
Non-nil WAN/LB/HA config remains rejected by this routing-only assembly.

FRR 8.4.4 native namespace checks passed again, including the current Go adapter,
OSPF/BGP/BFD, authorized/denied prefixes, M1 static protection and reservation
restore. These extracted-package checks do not seal an installed profile or
accept the complete appliance. Routing packaging inputs are in
`deploy/m5/routing`; no unattended installer is claimed. The serving VM has not
been upgraded. Next required gate: installed unit/capability and ownership
coverage, complete routing transaction/daemon fault matrix, then appliance
M1–M4 compatibility and real UI acceptance. Production readiness remains false.

See [current implementation/results](../../artifacts/m5-routing-20261120/RESULTS.md).
The older checkpoint above is historical where it says assembly, restoration,
workers or the routing UI have not started.

