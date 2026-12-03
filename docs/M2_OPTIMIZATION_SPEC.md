# Tối ưu kiến trúc M2 của SENTINEL NGFW

Bản triển khai ngày 29/11/2026 trên nhánh `m2-refactor` tại `D:\KLTN_M2`. Baseline và bản sao lưu `backup/pre-m2-20261129` cùng ở commit `bf8bc50618774b530172a3173a3d3d0c78f0788b`.

## Quyền sở hữu trạng thái

| Thành phần | Vai trò |
|---|---|
| Linux conntrack | Nguồn xác thực tuple, NAT, trạng thái, timeout và counter theo chiều |
| nftables | Thực thi policy, source block, revoke và chuyển tiếp |
| RuntimeStore | Bản chiếu của kernel kèm zone, policy theo Running, generation, metadata inspection và identity để thao tác lên phiên |
| M3 và M4 | Ghép quan sát qua identity/alias. Request Gate cung cấp evidence khi đọc chi tiết |
| API và Web UI | Hiển thị snapshot, độ mới mẫu và trạng thái đồng bộ. Thao tác kết thúc phiên theo đúng identity |

Các mức timeout của TCP kernel, proxy HTTP/TLS và evidence là ba tham số riêng. Phạm vi đối soát gồm phiên đã theo dõi và dấu nhận dạng gọn còn chờ dọn sau TCP INPUT closing.

## Đồng bộ conntrack

- Đăng ký event trước dump đầu tiên. Consumer xử lý NEW, UPDATE và DESTROY cả khi socket dump chưa trả thêm dữ liệu. Producer chuyển tối đa 32 entry mỗi lô. Mỗi lệnh xử lý chụp mốc event đã nhận để consumer áp event đến mốc trước lệnh. Mốc này thuộc engine, hai socket kernel có thứ tự riêng.
- Mỗi engine thực hiện một dump tại một thời điểm, với 200.000 entry, 256 MiB wire và 30 giây làm giới hạn độc lập với MaxSessions. Lịch thường là 30 giây. Lượt thiếu được thử lại với backoff tối đa 30 giây. Khóa xung đột gồm boot, namespace, zone, family và tuple hoặc conntrack ID. Trần mỗi lượt là 65.536 khóa.
- Một lượt multipart đầy đủ xác định ứng viên, sau đó `Get` xác minh từng phiên. `ENOENT` cho đúng identity kèm phiên bản quan sát còn hiệu lực mới cho phép cập nhật active store. Mẫu được nhận trong khi đang chờ làm phiên bản cũ mất hiệu lực. Lỗi truy vấn hoặc identity xung đột giữ dòng và công bố trạng thái thiếu xác minh. Bốn worker dùng chung tối đa 32 lượt bắt đầu mỗi nhịp một giây cho expiry và ứng viên vắng mặt.
- `DESTROY` đối chiếu identity và trộn counter cuối có bằng chứng trước khi đóng. Dấu nhận dạng cho TCP IN còn giữ sau khi sửa trạng thái hiển thị. Sau khi kernel xác nhận vắng mặt, TTL dọn dấu nhận dạng mới bắt đầu.
- Số liệu từ kernel, event bị queue engine từ chối, lịch sử UI bị ghi đè và RuntimeStore đầy có ý nghĩa vận hành khác nhau. `stats/system` trả nhóm `m2` để hiển thị chúng. Mẫu counter theo CPU bị thiếu hoặc reset bỏ qua delta của khoảng đó.

## RuntimeStore và Sessions

- Active entry giữ tuple gốc trong identity và reply tuple tùy chọn. Dựng translated/NAT khi trả chi tiết, với nguồn trước SNAT và đích sau DNAT để đánh giá policy. Các trường metadata phục vụ correlation, generation và thao tác guard tiếp tục đi cùng session.
- Cập nhật counter/timeout của phiên ổn định dùng đường lưu số liệu. Bổ sung identity, đổi TCP state/mark hoặc đổi đích policy kích hoạt các bước liên quan. Ghi timestamp từng chiều khi kernel có mẫu. Giá trị 0 hợp lệ có mốc lấy mẫu.
- Query chọn trang bằng khóa `(CreatedAt, SessionID)`, dựng DTO cho trang trả về và tra cache provenance theo một chương trình policy của cả trang. Phân trang giữ thứ tự, total và bộ lọc original/translated/any. Mark cho biết tính tương thích với cache của thế hệ hiện tại. UI ghi **Policy theo Running**.
- Một trang có thể đề nghị refresh tối đa 8 phiên. API danh sách trả snapshot hiện có. Gom theo identity, 2 worker, 64 việc chờ, 16 probe/giây và tối thiểu 2 giây giữa hai lần thử cho mỗi identity. Chi tiết có thể chờ tối đa 750 ms. M3 có 2 slot riêng cho identity refresh, với deadline hiện có 250 ms. Theo dõi phiên tiếp tục dùng bộ delta riêng.

## Nghiệm thu và phép đo

Chạy `go test ./...`, `go test -race ./internal/...` trên Linux, build các binary Linux và chạy `npm test`, `npm run build` trong `web`. Các ca hồi quy bao gồm event trong khi dump bị tạm dừng, chống hồi sinh sau DESTROY, `Get` thành công/ENOENT/mơ hồ, NAT/alias, correlation M3, bằng chứng M4, phân trang và retire TCP IN.

Benchmark cục bộ dùng `go test ./internal/session -run '^$' -bench '^BenchmarkM2Session' -benchmem`. Dùng cùng fixture và công cụ cho baseline và candidate. Benchmark query ở 1.000, 10.000 và 50.000 phiên là phép đo trong tiến trình. Đo heap mỗi phiên sau GC với cùng phân bố tuple. Mục tiêu đề xuất cho trang 100 dòng ở 10.000 và 50.000 phiên là ít nhất 50% giảm B/op và 20% giảm p95 API trên VMware. Mục tiêu heap là 10% giảm trên mỗi phiên và p95 event apply tăng tối đa 10%. Đo CPU, độ trễ và throughput trên cùng vCPU/RAM, phiên bản kernel/ruleset, 0/1/5 tab, 5 cặp A/B xen kẽ, 30 giây làm nóng và 120 giây lấy mẫu.

### A/B cache nftables trong lab

Đặt `NGFW_M2_AB_OUTPUT` tới thư mục evidence rồi chạy `go test ./internal/dataplane -run '^TestM2MarkSetLabFixtures$' -count 1`. Mỗi cặp A/B có cùng tập mark với 4, 16, 32 hoặc 63 slot. B dùng một set `m2_cache_marks` kiểu `mark` và phép kiểm established với mask `0xffffff00`. Chạy `nft -c -f <fixture>` trong namespace cô lập. Harness `tests/integration/m2/cache_ab.py` tạo hai peer bằng veth, gửi yêu cầu hợp lệ, rồi kiểm tra temporary block trên cùng socket. Mỗi fixture chạy trong container dùng `--network none`, `NET_ADMIN`, `SYS_ADMIN`, `seccomp=unconfined`, sysctl `net.ipv4.ip_forward=1` và biến `NGFW_M2_ISOLATED_AB=1`. Tiếp đến đo CPU kernel, pps và p95 với luồng hai chiều, NAT, Commit, rollback, temporary block, revoke và inspection. Compiler sản phẩm dùng renderer A và checksum snapshot hiện có. Việc đưa renderer B vào Running cần một đặc tả kích hoạt có phiên bản renderer và evidence reboot/rollback riêng.

Bộ [nghiệm thu M2 Linux](../tests/integration/m2/README.md) định nghĩa các ca A–J trên topology WAN/LAN/DMZ/MGMT. Ghi riêng kết quả fixture, Linux cô lập và VMware. Mỗi ca trên VMware cần cùng run ID trong API, conntrack, nftables và log đích. Rollback lab dùng binary `bf8bc50` và snapshot kích hoạt tương thích.

## Căn cứ tham khảo

- Phân biệt áp lực bảng kernel với mất quan sát ở user space và dùng accounting theo flow. [Westphal, Netdev 2017](https://www.netdevconf.org/2.1/papers/conntrack.pdf) · [Welte, OLS 2005](https://www.kernel.org/doc/ols/2005/ols2005v2-pages-273-278.pdf)
- Tổ chức công việc theo loại event và dùng lại trạng thái flow. Chỉ mở hướng eBPF nếu đo được chi phí hoặc giới hạn độ phân giải của ctnetlink. [Jamshed và cộng sự, NSDI 2017](https://www.usenix.org/conference/nsdi17/technical-sessions/presentation/jamshed) · [Ghag và cộng sự, LPC 2019](https://lpc.events/event/4/contributions/490/attachments/243/530/bpf-traffic-footprint-paper.pdf)
- `ct label` là hướng truy vết ACL theo generation khi cần bằng chứng rule đã ghi nhãn. `ct mark` tiếp tục phục vụ cache và guard chạy trước khi chấp nhận flow. [RFC connlabel 2012](https://lwn.net/Articles/524593/) · [OVN ACL identifier 2019](https://lists.linuxfoundation.org/pipermail/ovs-dev/2019-April/358216.html) · [OVN masked access 2022](https://mail.openvswitch.org/pipermail/ovs-dev/2022-March/392865.html) · [OVN logical flows](https://docs.ovn.org/en/latest/ref/ovn-logical-flows.7.html)
