# Triển khai tối ưu M3 trên M2

Ngày 30/11/2026, worktree `D:\KLTN_M2`, nhánh `m2-refactor`.

Tài liệu này ánh xạ phần triển khai với [đặc tả M3](M3_OPTIMIZATION_SPEC.md). [Báo cáo kiểm chứng và phép đo](../artifacts/m3-optimization-20261130/RESULTS.md) ghi kết quả thực tế, hash binary, phạm vi kiểm và các phép đo chưa đủ cơ sở kết luận.

## 1. Phạm vi và nguồn khôi phục

Baseline A là cây M2 đang làm việc, gồm cả thay đổi M2 chưa commit. Fingerprint của cây đã đóng băng là `723d2083883491c9484a978e7800f3e5f80f6d5c`. Source và binary A được lưu tại `artifacts/m3-optimization-baseline-20261129/`. Việc tạo fingerprint dùng Git index riêng, không stage thay đổi vào index làm việc của người dùng.

P1, P2, P3 và P4 đã có code. P4 được kích hoạt sau khi tái hiện starvation ở lịch cũ với 600 guard. P5 là nhánh thí nghiệm có điều kiện của đặc tả. Phép đo hiện tại chưa chứng minh NFLOG, một worker IPS hoặc MPM là nút thắt cần thay layout. Cấu hình phát hành dùng group 100, queue 100 và threshold 1. Không coi hỗ trợ Hyperscan trong build-info là bằng chứng Suricata đang chọn Hyperscan.

## 2. P1 — Compiler và snapshot có phiên bản

`internal/dataplane/inspection_plan.go` tách admission khỏi số rule thực xuất.

- `CompileInspectionPlan` giữ giới hạn logical expansion 10.000 trước khi gom.
- `groupInspectionServices` parse từng selector, giữ thứ tự giao thức, gom range trùng/kề nhau bằng phép tính không tràn ở cổng 65535 và chia tối đa 64 khoảng rời trên một nhóm.
- `renderInspectionDirection` giữ policy order, original/reply, zone, địa chỉ, điều kiện established/related và loại trừ interface quản trị.
- IDS xuất một rule có counter, NFLOG và accept. IPS giữ hai nhánh queue/fallback. OFF vẫn kết thúc lựa chọn profile ở đúng policy thắng.
- Đường legacy tái tạo chuỗi v1–v3, gồm cả counter accept riêng của IDS. Counter legacy này không được cộng lần thứ hai khi tính số gói được chọn.

`activation_snapshot.go` ghi activation mới bằng schema 4. Schema của bảng kernel M3 vẫn là 2. Khi đọc v1–v4, controller xác thực artifact hash và static hash bằng renderer của chính snapshot. V3 giữ nguyên identity/hash trong journal M5. V1/v2 đi qua bước sửa guard lịch sử rồi chuyển thành v3. Lần prepare mới tiếp theo sinh v4.

`compileRollbackBundle` và `compileM3BundleForSchema` nhận schema tường minh. Compensation có thể phục hồi previous v3 sau desired v4. Fixture legacy được sinh từ A trước khi sửa renderer, gồm IDS, IPS, OFF, M4, M5 và journal; fixture v2 có sẵn tiếp tục được kiểm.

Downgrade về binary A phải dùng state/config/artifact A tương ứng. A không được đưa snapshot v4 để phục hồi.

## 3. P2 — EVE reader và normalization

`ParseLineWithLimit` marshal một lần để kiểm kích thước và trả ngay nếu đạt. Chỉ đo lại sau một bước rút gọn thực sự, theo đúng thứ tự rút gọn cũ. Reader dùng `Observation.ID` đã tính trong parser.

Profile sau P2 còn thể hiện chi phí ở `readCompleteLine`, nên reader được đổi sang seek một lần và dùng chung buffer cho một đợt drain. Logical offset tính theo byte thực đọc, gồm LF/CRLF. Dòng chưa có newline giữ offset ở đầu dòng để đọc lại khi append. Dòng quá lớn được bỏ có giới hạn bộ nhớ cho tới newline. Nội dung mượn từ buffer chỉ được dùng trước lần đọc tiếp theo.

Checkpoint vẫn lưu từng dòng hoàn chỉnh tại cùng ranh giới xử lý. Không gộp fsync, không thay hợp đồng restart/rotation/epoch, không đổi ID hay tăng giới hạn queue. Phép đo file checkpoint thật được báo riêng với memory checkpoint.

## 4. P3 — Chọn inspection profile

`Runtime.inspectionSelection(view)` giữ read lock trong thời gian gọi `connectivity.SelectInspection`, trả selection độc lập rồi nhả lock. Hai call site của observation/session change dùng helper này. `CurrentProgram()` vẫn trả clone cho những caller cần sở hữu dữ liệu.

Lock program không bao store mutation, IPC, publish hay kernel I/O. `AllowedApps` không bị chia sẻ cho caller. Các test so toàn bộ selection, sửa slice kết quả rồi đọc lại, kiểm race và đo vị trí đầu/cuối ở 1/32/256 policy.

## 5. P4 — Lịch App-ID và app guard

`internal/session/inspection_schedule.go` chứa min-heap có index theo session. Mỗi session có tối đa một công việc hiện hành vì các trạng thái app pending, guard install/renew và guard removal loại trừ nhau. Lịch nằm ngoài DTO và lịch sử session, được cấp phát khi cần.

Các loại việc là `InspectionAppDeadline`, `InspectionGuardRenewal`, `InspectionGuardRetry`, `InspectionGuardRemoval`. Token mang identity, generation, due, expiry và claim riêng cho lần giao việc.

- Store đồng bộ lịch dưới cùng mutex với inspection/session mutation. Close, delete, retire, revoke và identity/generation mới loại token cũ.
- Metadata/revision mới của cùng operation không đẩy lùi mốc gia hạn đang chờ.
- Coordinator rebuild một lần khi start và clear lịch khi stop. Không gọi `RuntimeStore.List()` ở mỗi nhịp timer.
- Mỗi đợt lấy tối đa 64 việc rồi nhường observation loop. Nếu còn việc tới hạn thì đánh thức tiếp ngay. Hai worker thực hiện kernel I/O qua queue có giới hạn.
- Queue đầy trả claim về lịch. Install/remove thất bại có retry; renew thất bại giữ thời hạn đã xác nhận trước đó.
- Guard TTL 60 giây, renew mục tiêu 20 giây. Scheduler trừ ngân sách I/O 2 giây khi tính mốc hết hiệu lực có thể khẳng định. Khi chưa xác nhận kịp, trạng thái chuyển unavailable và đọc lại policy/identity trước khi cài lại.
- Expiry watchdog vẫn tồn tại khi renew đã giao cho worker. Token bị thay thế không được hoàn tất hoặc xóa lịch mới.
- Trước kernel mutation, `executeIntent` kiểm identity trả về từ `Source.Get`, generation và semantic operation. Các thao tác cùng conntrack ID được serialize. Kết quả stale được bù trừ chỉ khi còn đúng kernel incarnation.
- Khi đổi policy/generation mà cùng application vẫn không được phép, guard được gắn operation mới và xác nhận lease lại. Install intent trên key đã sở hữu dùng renew nguyên tử delete/add để `ObservedAt` tương ứng với timeout mới. Readback của một element cũ không chứng minh renew thất bại đã thành công.
- Khi policy bỏ restriction, pending removal được giữ để retry nếu kernel lỗi. Alert packet đến trong lúc removal pending/failed/unavailable vẫn có ThreatEvent riêng và không xóa operation đang sở hữu guard. Session đóng vẫn phát cleanup intent cho guard do coordinator sở hữu.

Stats thêm `inspection_scheduled`, `inspection_schedule_retries`, `inspection_schedule_max_lag_ms`, `inspection_guard_missed_deadlines`.

Native Suricata IPS drop vẫn có phạm vi packet và bằng chứng `REPORTED` khi EVE chỉ báo action blocked. Tính năng này không tự DELETE toàn bộ session. App guard là cơ chế riêng có readback và identity fence.

## 6. Kiểm chứng

Các test mới nằm trong:

- `internal/dataplane/compiler_m3_test.go`, `m3_snapshot_compatibility_test.go`, `inspection_guards_test.go` và các fixture JSON.
- `internal/inspection/eve/reader_test.go`, `performance_test.go`.
- `internal/engine/inspection_selection_test.go`, `inspection_schedule_test.go`.
- `internal/networkservices/state/journal_test.go`.
- `tests/integration/m3/performance_ab.py`, `performance_peer.py`, `test_performance_ab.py`.

Harness Linux dùng engine/API/Suricata thật trong namespace WAN/LAN/DMZ/MGMT riêng. Manifest ghi binary/rules/config/hash của harness, kernel, runmode, capture configuration, PID/epoch, seed, số worker, reuse socket và tải. Nguồn tạo tải chỉ gửi giao dịch echo và marker vô hại tới peer của chính topology đó.

Ranh giới đo chờ EVE stats có timestamp mới sau warmup và sau workload, thay vì lấy một counter cũ rồi mặc định nó cùng cửa sổ với nft. Artifact `barrier-before.json` và `barrier-after.json` giữ cutoff, thời gian chờ và stats thực dùng. Các lượt hiệu chỉnh trước khi có barrier được giữ riêng; không nới ngưỡng coverage để nhận một cặp lệch counter.

Mỗi ca đối chiếu counter selector, sensor stats, EVE/API và origin. Native IPS drop còn có capture WAN/DMZ. Queue attempt, fallback và sensor decoded là những số riêng. Fail-open count không có nguồn xác nhận được ghi unavailable. Không coi API replay là bằng chứng listener IPS đang hoạt động.

Các ca chức năng có đổi policy trên socket đang mở, SNAT/DNAT, OFF ưu tiên cao hơn, MGMT exclusion, manual termination, lease withdrawal/recovery, guard renewal/cutover và restart A→B. Snapshot/journal M4/M5 được kiểm bằng fixture và regression suite; không coi đây là một đợt nghiệm thu live toàn bộ M4/M5.

Ví dụ chạy trên Linux lab với quyền root và binary đã build:

```sh
python3 tests/integration/m3/performance_ab.py \
  --engine-a /lab/ngfw-engine-A --engine-b /lab/ngfw-engine-B \
  --api /lab/ngfw-api --assets /lab/assets \
  --tree-a BASELINE_TREE --tree-b RELEASE_TREE \
  --output /lab/results/functions --checks --guard-check --policies 4

python3 tests/integration/m3/performance_ab.py \
  --engine-a /lab/ngfw-engine-A --engine-b /lab/ngfw-engine-B \
  --api /lab/ngfw-api --assets /lab/assets \
  --tree-a BASELINE_TREE --tree-b RELEASE_TREE \
  --output /lab/results/mixed --mode mixed --policies 256 \
  --rate 20 --tabs 5 --flows 10000 --address-pairs 4
```

Mặc định benchmark warmup 20 giây, sample 60 giây, năm cặp AB/BA và hai lượt A/A. `--resume` chỉ dùng lại trial có manifest phù hợp; một cặp thiếu coverage được chạy lại cả hai phía, giữ nguyên thư mục cũ để điều tra. Số liệu thô lớn được nén để hạn chế dung lượng artifact.

Tham số hỗ trợ thêm OFF/IDS/IPS riêng, một/nhiều service, match đầu/cuối, 1–256 policy, 0/nhiều tab, nhiều cặp IP và reuse socket. Việc có tham số không có nghĩa mọi tổ hợp đã được đo. Báo cáo công bố đúng ma trận thực chạy và các cặp đủ điều kiện so sánh.

Kiểm cục bộ:

```sh
go test ./... -count=1 -timeout=180s
go test -race ./internal/engine ./internal/session ./internal/domain ./internal/inspection/eve ./internal/dataplane -count=1
go vet ./...
python -m unittest discover -s tests/integration/m3 -p 'test_*.py' -v
npm --prefix web test
npm --prefix web run build
```

Race detector cần C compiler phù hợp. Kernel integration cần Linux, nftables, conntrack, iproute2 và các biến opt-in ghi trong test. Browser test hiện có và API live là hai loại kiểm riêng; chỉ tuyên bố thao tác browser live khi có bằng chứng của lượt đó.
