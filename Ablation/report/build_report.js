// Build BaoCao_Suricata_vs_CNN.docx. Usage: node build_report.js ../BaoCao_Suricata_vs_CNN.docx
// Inputs: data.json (metrics, from runs.csv / comparison_summary.csv), snip.json (code excerpts from notebooks).
const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, ShadingType,
  AlignmentType, HeadingLevel, LevelFormat, ImageRun, BorderStyle, PageNumber, Footer,
  TableOfContents, PageBreak,
} = require("docx");

const S = __dirname;
const A = "/home/duc/Huy/Ablation";
const D = JSON.parse(fs.readFileSync(S + "/data.json", "utf8"));
const SN = JSON.parse(fs.readFileSync(S + "/snip.json", "utf8"));
const FONT = "Times New Roman";
const W = 9638; // content width (A4, 2 cm margins)

// ---------- helpers ----------
const isNum = (x) => x !== null && x !== undefined && !Number.isNaN(Number(x));
const f4 = (x) => (isNum(x) ? Number(x).toFixed(4) : "–");
const pct = (x, d = 2) => (isNum(x) ? (Number(x) * 100).toFixed(d) + "%" : "–");
const sci = (x) => { if (!isNum(x)) return "–"; if (Number(x) === 0) return "0"; return Number(x).toExponential(1); };
const int = (x) => Math.round(Number(x)).toLocaleString("en-US");
const pm = (m, s, fmt = f4) => (s && s > 0 ? `${fmt(m)} ± ${fmt(s)}` : fmt(m));

const r = (text, o = {}) => new TextRun({ text, font: FONT, size: 24, ...o });
function p(text, opts = {}) {
  const runs = Array.isArray(text) ? text : [r(text)];
  return new Paragraph({ children: runs, spacing: { after: 120, line: 300 }, alignment: opts.align || AlignmentType.JUSTIFIED });
}
const h1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t })] });
const h2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: t })] });
const bullet = (runs) => new Paragraph({ numbering: { reference: "b", level: 0 }, children: Array.isArray(runs) ? runs : [r(runs)], spacing: { after: 80, line: 290 } });
const num = (runs, ref = "n") => new Paragraph({ numbering: { reference: ref, level: 0 }, children: Array.isArray(runs) ? runs : [r(runs)], spacing: { after: 100, line: 290 } });
const caption = (t) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 200 }, children: [new TextRun({ text: t, font: FONT, size: 20, italics: true })] });
const step = (t, d) => bullet([r(t, { bold: true }), r(d)]);

const border = { style: BorderStyle.SINGLE, size: 4, color: "999999" };
const borders = { top: border, bottom: border, left: border, right: border };

function table(header, rows, widths, opts = {}) {
  const tot = widths.reduce((a, b) => a + b, 0);
  const ws = widths.map((w) => Math.floor((w * W) / tot));
  ws[ws.length - 1] += W - ws.reduce((a, b) => a + b, 0);
  const cell = (text, i, isHead, ro = {}) => new TableCell({
    width: { size: ws[i], type: WidthType.DXA },
    borders,
    shading: (isHead || ro.fill) ? { fill: isHead ? "1F3864" : ro.fill, type: ShadingType.CLEAR, color: "auto" } : undefined,
    margins: { top: 50, bottom: 50, left: 80, right: 80 },
    children: [new Paragraph({
      alignment: i === 0 || (opts.leftCols || []).includes(i) ? AlignmentType.LEFT : AlignmentType.CENTER,
      children: [new TextRun({ text: String(text), font: FONT, size: opts.size || 18, bold: isHead || ro.bold, color: isHead ? "FFFFFF" : "000000" })],
    })],
  });
  return new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: ws,
    rows: [
      new TableRow({ tableHeader: true, children: header.map((t, i) => cell(t, i, true)) }),
      ...rows.map((row, k) => {
        const ro = { ...(row.__opts || {}) };
        const cells = row.__opts ? row.cells : row;
        if (!ro.fill && k % 2 === 1) ro.fill = "F2F2F2";
        return new TableRow({ children: cells.map((t, i) => cell(t, i, false, ro)) });
      }),
    ],
  });
}
const hl = (cells) => ({ __opts: { fill: "E2EFDA", bold: true }, cells });
const bad = (cells) => ({ __opts: { fill: "FCE4D6", bold: true }, cells });

const codeBorder = { style: BorderStyle.SINGLE, size: 4, color: "BFBFBF", space: 4 };
function code(src, title) {
  const out = [];
  if (title) out.push(new Paragraph({ spacing: { before: 120, after: 40 }, keepNext: true, children: [new TextRun({ text: title, font: FONT, size: 20, bold: true, italics: true })] }));
  const lines = src.split("\n");
  lines.forEach((l, i) => out.push(new Paragraph({
    spacing: { before: 0, after: 0, line: 228 },
    shading: { fill: "F4F6F8", type: ShadingType.CLEAR, color: "auto" },
    border: { left: codeBorder, right: codeBorder, ...(i === 0 ? { top: codeBorder } : {}), ...(i === lines.length - 1 ? { bottom: codeBorder } : {}) },
    children: [new TextRun({ text: l.length ? l : " ", font: "Consolas", size: 15 })],
  })));
  out.push(new Paragraph({ spacing: { after: 120 }, children: [] }));
  return out;
}

const fget = (task, model) => D.full.find((x) => x.task === task && x.model === model);
const sget = (task, protocol, model) => D.summary.find((x) => x.task === task && x.protocol === protocol && x.model === model);
const RS = ["etopen_all", "etopen_no_engine", "etopen_scan_enabled", "local_only", "etopen+local"];
const taskName = { "2017_dos_hulk": "2017 DoS Hulk", "2017_portscan": "2017 PortScan", "2018_dos_hulk": "2018 DoS Hulk" };
const protoName = { random: "Random 80/20", group5t: "Group theo 5-tuple", cross: "Cross-dataset" };

const children = [];
const add = (...xs) => xs.flat().forEach((x) => children.push(x));

// ---------- title page ----------
add(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 1200, after: 200 }, children: [new TextRun({ text: "BÁO CÁO TỔNG HỢP KẾT QUẢ THỰC NGHIỆM", font: FONT, size: 36, bold: true })] }));
add(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 200 }, children: [new TextRun({ text: "Suricata (rule-based IDS) và CNN (Image-CNN, 1D-CNN)", font: FONT, size: 30, bold: true, color: "1F3864" })] }));
add(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: "trên hai tập dữ liệu CIC-IDS2017 và CSE-CIC-IDS2018", font: FONT, size: 28, italics: true })] }));
add(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 400 }, children: [new TextRun({ text: "Nguồn số liệu: Kaggle kernels (Suricata 2017 v4, Suricata 2018 v1, CNN vs Suricata v1)", font: FONT, size: 22, italics: true })] }));
add(new Paragraph({ children: [new PageBreak()] }));
add(new Paragraph({ children: [new TextRun({ text: "MỤC LỤC", font: FONT, size: 28, bold: true })], spacing: { after: 200 } }));
add(new TableOfContents("Mục lục", { hyperlink: true, headingStyleRange: "1-2" }));
add(new Paragraph({ children: [new PageBreak()] }));

// ---------- 1 ----------
add(h1("1. Tóm tắt kết quả chính"));
add(p("Báo cáo tổng hợp kết quả đánh giá hai hướng phát hiện xâm nhập trên cùng một tập flow kiểm thử và cùng một cách tính metric ở mức flow: (i) Suricata 8.0.8 với bộ luật ET Open (53.684 luật) và 6 luật cục bộ dựa trên tốc độ (rate-based); (ii) hai mô hình CNN theo bài báo Moczkodan & Ragab (2026): Image-CNN (ảnh 9×9 từ 81 đặc trưng) và 1D-CNN (cửa sổ thời gian T = 20). Hai tập dữ liệu là CIC-IDS2017 và CSE-CIC-IDS2018."));
add(table(
  ["Kịch bản", "Image-CNN (F1)", "1D-CNN (F1)", "Suricata local_only (F1)", "Suricata ET Open (F1)"],
  [
    ["Trong cùng dataset – 2017 DoS Hulk", "0.9999–1.0000", "1.0000", "0.9951–0.9952", "0.026"],
    ["Trong cùng dataset – 2017 PortScan", "0.9997–0.9998", "0.9998", "0.9865–0.9873", "0.002"],
    ["Trong cùng dataset – 2018 DoS Hulk", "1.0000", "1.0000", "0.9998–0.9999", "0.000"],
    bad(["Chéo dataset: train 2017 → test 2018", "0.0000", "0.0000", "0.9998", "0.000"]),
    bad(["Chéo dataset: train 2018 → test 2017", "0.0454 ± 0.079", "0.0002", "0.9951", "0.026"]),
  ],
  [34, 16, 14, 18, 18],
));
add(caption("Bảng 1. Tóm tắt F1 (positive = nhãn tấn công, negative = BENIGN). CNN là trung bình 3 seed {2, 42, 123}."));
add(bullet([r("Trong cùng một dataset, "), r("CNN gần như hoàn hảo", { bold: true }), r(" (F1 ≥ 0.9997) và nhỉnh hơn Suricata local_only cả về F1 lẫn FPR.")]));
add(bullet([r("Khi chuyển sang dataset khác, "), r("CNN sụp đổ hoàn toàn", { bold: true }), r(" (F1 ≈ 0 ở cả hai chiều, cả 3 seed), trong khi 6 luật Suricata cục bộ (viết không dùng nhãn) vẫn giữ F1 0.995–0.9998.")]));
add(bullet([r("Bộ luật "), r("ET Open không phát hiện được", { bold: true }), r(" DoS Hulk hay PortScan ở bất kỳ kịch bản nào (F1 ≤ 0.026).")]));

// ---------- 2 ----------
add(h1("2. Thiết lập thực nghiệm"));
add(h2("2.1. Tập dữ liệu"));
add(table(
  ["Thuộc tính", "CIC-IDS2017", "CSE-CIC-IDS2018"],
  [
    ["Ngày dùng để đánh giá", "Wed 05/07 (DoS Hulk), Fri 07/07 (PortScan)", "Fri 16/02 (DoS Hulk)"],
    ["Cách bắt gói", "Một capture toàn mạng (mirror port)", "Capture theo từng host (trên máy nạn nhân)"],
    ["Attacker → Victim", "172.16.0.1 → 192.168.10.50", "18.219.193.20 → 172.31.69.25"],
    ["Thời lượng tấn công Hulk", "18,3 phút", "12,9 phút"],
    ["Số flow DoS Hulk (ground truth)", "158.468", "1.803.160"],
    ["Mật độ Hulk (flow/phút)", "8.642", "139.725 (gấp 16 lần)"],
    ["Số flow PortScan", "159.066", "–"],
    ["Số flow BENIGN (negative)", "319.120 (toàn mạng) / 9.266 (chỉ victim)", "1.607 (chỉ victim)"],
    ["Độ phủ (flow GT được Suricata thấy)", "100%", "100%"],
  ],
  [30, 35, 35], { leftCols: [1, 2] },
));
add(caption("Bảng 2. Đặc điểm hai tập dữ liệu."));

add(h2("2.2. Hệ thống được đánh giá"));
add(p([r("Suricata 8.0.8", { bold: true }), r(" – cùng phiên bản, cùng bộ ET Open (sid + rev giống hệt nhau) cho cả hai dataset, kiểm tra checksum được tắt. Năm cấu hình luật:")]));
add(bullet([r("etopen_all: ", { bold: true }), r("toàn bộ ET Open, kể cả các engine event (stream/decoder).")]));
add(bullet([r("etopen_no_engine: ", { bold: true }), r("ET Open nhưng bỏ engine event.")]));
add(bullet([r("etopen_scan_enabled: ", { bold: true }), r("ET Open + bật thêm các luật scan mặc định bị tắt.")]));
add(bullet([r("local_only: ", { bold: true }), r("chỉ 6 luật cục bộ dựa trên tốc độ/cờ TCP (SYN scan theo nguồn, HTTP GET flood theo nguồn, NULL/XMAS/FIN scan, UDP scan), không tinh chỉnh theo nhãn (xem Code A.1).")]));
add(bullet([r("etopen+local: ", { bold: true }), r("ET Open + 6 luật cục bộ.")]));
add(p([r("CNN (Moczkodan & Ragab, arXiv:2606.11098, 2026)", { bold: true }), r(" – 81 đặc trưng số của CICFlowMeter (bản CSV cải tiến), tối đa 30 epoch, 3 seed {2, 42, 123}, huấn luyện trên GPU:")]));
add(bullet([r("Image-CNN: ", { bold: true }), r("81 đặc trưng được xếp thành ảnh 9×9; Conv2D(32)–BN–MaxPool–Conv2D(64)–BN–MaxPool–Dense(128)–Dropout(0.5).")]));
add(bullet([r("1D-CNN: ", { bold: true }), r("cửa sổ T = 20 flow gần nhất cùng 5-tuple; Conv1D(64)–BN–MaxPool–Conv1D(128)–BN–GAP–Dense(64)–Dropout(0.3).")]));

add(h2("2.3. Giao thức chia dữ liệu"));
add(bullet([r("Random 80/20: ", { bold: true }), r("chia ngẫu nhiên phân tầng theo flow (giao thức chính của bài báo).")]));
add(bullet([r("Group theo 5-tuple: ", { bold: true }), r("các flow cùng 5-tuple chỉ nằm ở train hoặc test, tránh rò rỉ (leakage).")]));
add(bullet([r("Cross-dataset: ", { bold: true }), r("huấn luyện trên toàn bộ DoS Hulk của một dataset, kiểm thử trên dataset còn lại.")]));
add(p("Suricata không huấn luyện nên được chấm trên đúng các flow test của từng giao thức để so sánh công bằng với CNN."));

add(h2("2.4. Định nghĩa metric"));
add(p("Positive = nhãn tấn công mục tiêu, Negative = BENIGN, các nhãn khác bị loại. Với Suricata, một flow được coi là dự đoán tấn công nếu có ít nhất một alert được gán vào flow đó (any_alert). Phiên bản typed_alert chỉ tính alert thuộc đúng họ tấn công (DoS)."));
add(bullet("Recall (Detection Rate) = TP / (TP + FN)"));
add(bullet("Precision = TP / (TP + FP)"));
add(bullet("F1 = 2 · Precision · Recall / (Precision + Recall)"));
add(bullet("FPR (False Positive Rate) = FP / (FP + TN)"));
add(bullet("Accuracy = (TP + TN) / (TP + TN + FP + FN) – chỉ mang tính tham khảo vì dữ liệu mất cân bằng mạnh."));
add(bullet("Episode-level: tấn công có bị phát hiện trong cửa sổ thời gian tấn công hay không, và thời gian đến alert đầu tiên."));

add(h2("2.5. Notebook thực nghiệm"));
add(p("Toàn bộ kết quả được sinh ra từ ba notebook chạy trên Kaggle. Hai notebook Suricata chạy Suricata offline trên PCAP gốc và gán alert vào flow ground truth. Notebook CNN dùng lại kết quả gán alert đó (không chạy lại Suricata), huấn luyện CNN và chấm cả hai hệ thống trên cùng các flow test. Chi tiết từng bước và các đoạn code chính nằm ở Phụ lục A–C."));
add(table(
  ["Notebook", "Đầu vào", "Đầu ra chính", "Phần cứng"],
  [
    ["suricata_cicids2017/ notebook.ipynb (v4)", "PCAP Wednesday + Friday CIC-IDS2017; CSV nhãn cải tiến (Engelen et al.)", "alerts_labeled_*.parquet, metrics_flow_level.csv, metrics_episode_level.csv", "CPU"],
    ["suricata_csecicids2018/ notebook.ipynb (v1)", "PCAP của máy nạn nhân 172.31.69.25 (stream từ zip 38,5 GB trên S3); CSV nhãn cải tiến 2018", "alerts_labeled_friday-16-02-2018.parquet, comparison_2017_vs_2018.csv", "CPU"],
    ["cnn_vs_suricata/ notebook.ipynb (v1)", "CSV 2017/2018 + output của hai kernel Suricata", "runs.csv, comparison_summary.csv, comparison_table.md", "GPU, 53 phút"],
  ],
  [26, 32, 30, 12], { leftCols: [1, 2, 3], size: 17 },
));
add(caption("Bảng 2a. Ba notebook thực nghiệm và quan hệ giữa chúng."));

// ---------- 3 Suricata ----------
add(h1("3. Kết quả Suricata trên hai dataset"));
add(h2("3.1. Mức flow, any_alert (toàn bộ flow)"));
["2017_dos_hulk", "2017_portscan", "2018_dos_hulk"].forEach((task, ti) => {
  const rows = RS.map((m) => {
    const x = fget(task, m);
    const cells = [m, int(x.TP), int(x.FN), int(x.FP), int(x.TN), f4(x.recall), f4(x.precision), f4(x.f1), pct(x.fpr, 3), f4(x.acc)];
    return m === "local_only" ? hl(cells) : cells;
  });
  const scope = task.startsWith("2018") ? "chỉ victim" : "toàn mạng";
  add(new Paragraph({ spacing: { before: 120, after: 80 }, keepNext: true, children: [r(`${taskName[task]} (phạm vi negative: ${scope})`, { bold: true })] }));
  add(table(["Rule set", "TP", "FN", "FP", "TN", "Recall", "Precision", "F1", "FPR", "Accuracy"], rows, [20, 10, 10, 8, 10, 9, 10, 9, 8, 9], { size: 17 }));
  add(caption(`Bảng 3.${ti + 1}. Suricata – ${taskName[task]}, any_alert.`));
});
add(p([r("Lưu ý về Accuracy: ", { bold: true }), r("ở 2018, 99,9% flow là tấn công nên Accuracy của local_only đạt 0,9997 nhưng ET Open chỉ đạt 0,0009; ở 2017, một bộ phát hiện không báo gì cả vẫn có Accuracy ≈ 0,67. Vì vậy báo cáo dùng F1 và FPR làm metric chính.")]));

add(h2("3.2. So sánh FPR theo phạm vi"));
add(table(
  ["Rule set", "2017 FPR (toàn mạng)", "2017 FPR (chỉ victim)", "2018 FPR (chỉ victim)"],
  [
    ["etopen_all", "2,07%", "5,84%", "2,18%"],
    ["etopen_no_engine", "0,27%", "0,00%", "2,05%"],
    ["etopen_scan_enabled", "0,27%", "0,00%", "8,59%"],
    hl(["local_only", "0,024%", "0,81%", "5,72% (92/1.607)"]),
    ["etopen+local", "0,30%", "0,81%", "7,78%"],
  ],
  [28, 24, 24, 24],
));
add(caption("Bảng 4. FPR của Suricata theo phạm vi negative (DoS Hulk)."));

add(h2("3.3. Typed alert và mức episode"));
add(table(
  ["Rule set", "2017 Recall", "2017 Precision", "2017 F1", "2018 Recall", "2018 Precision", "2018 F1", "FPR"],
  [
    hl(["local_only / etopen+local", "0.9472", "1.0000", "0.9729", "0.9955", "1.0000", "0.9978", "0"]),
    ["ET Open (mọi biến thể)", "0", "–", "0", "0", "–", "0", "0"],
  ],
  [24, 11, 11, 10, 11, 11, 10, 8],
));
add(caption("Bảng 5. typed_alert – chỉ tính alert thuộc họ DoS (luật HTTP GET flood)."));
add(table(
  ["Rule set", "2017 Hulk", "2017 PortScan", "2018 Hulk"],
  [
    ["etopen_all", "Có (chỉ engine event), 0,018 s", "Có, 74,6 s", "Không"],
    ["etopen_no_engine", "Không", "Có, 74,6 s", "Không"],
    ["etopen_scan_enabled", "Không", "–", "Không"],
    hl(["local_only", "Có, ≈ 0 s", "Có, 236,8 s", "Có, ≈ 0 s"]),
    ["etopen+local", "Có, ≈ 0 s", "Có, 74,6 s", "Có, ≈ 0 s"],
  ],
  [25, 25, 25, 25],
));
add(caption("Bảng 6. Mức episode: có phát hiện không, thời gian đến alert đầu tiên."));
add(new Paragraph({ alignment: AlignmentType.CENTER, children: [new ImageRun({ type: "png", data: fs.readFileSync(A + "/suricata_csecicids2018/kaggle_output_v1/results/comparison.png"), transformation: { width: 620, height: 199 } })] }));
add(caption("Hình 1. Recall và Precision của Suricata (DoS Hulk) trên 2017 toàn mạng, 2017 victim-only và 2018 victim-only."));

// ---------- 4 CNN ----------
add(h1("4. Kết quả CNN"));
add(h2("4.1. Trong cùng một dataset"));
const cnnRows = [];
for (const task of ["2017_dos_hulk", "2017_portscan", "2018_dos_hulk"])
  for (const proto of ["random", "group5t"])
    for (const m of ["Image-CNN", "1D-CNN"]) {
      const x = sget(task, proto, m);
      cnnRows.push([taskName[task], protoName[proto], m, pm(x.recall, x.recall_sd), pm(x.precision, x.precision_sd), pm(x.f1, x.f1_sd), pm(x.fpr, x.fpr_sd, sci), f4(x.acc)]);
    }
add(table(["Tác vụ", "Giao thức", "Mô hình", "Recall", "Precision", "F1", "FPR", "Accuracy"], cnnRows, [13, 13, 11, 14, 14, 14, 13, 8], { size: 16, leftCols: [1, 2] }));
add(caption("Bảng 7. CNN trong cùng dataset (trung bình ± độ lệch chuẩn qua 3 seed)."));

add(h2("4.2. Chéo dataset"));
const crossRows = [];
for (const [task, train] of [["2018_dos_hulk", "2017 DoS Hulk"], ["2017_dos_hulk", "2018 DoS Hulk"]])
  for (const m of ["Image-CNN", "1D-CNN"]) {
    const x = sget(task, "cross", m);
    crossRows.push(bad([train, taskName[task], m, pm(x.recall, x.recall_sd), isNum(x.precision) ? pm(x.precision, x.precision_sd) : "không xác định", pm(x.f1, x.f1_sd), pm(x.fpr, x.fpr_sd, sci)]));
  }
add(table(["Train", "Test", "Mô hình", "Recall", "Precision", "F1", "FPR"], crossRows, [14, 14, 12, 16, 16, 16, 12], { size: 17 }));
add(caption("Bảng 8. CNN chéo dataset. Train 2017 → test 2018: mô hình gán nhãn BENIGN cho toàn bộ 1,8 triệu flow Hulk."));

// ---------- 5 compare ----------
add(h1("5. So sánh CNN và Suricata trên cùng flow kiểm thử"));
const order = [["2017_dos_hulk", "random"], ["2017_dos_hulk", "group5t"], ["2017_portscan", "random"], ["2017_portscan", "group5t"], ["2018_dos_hulk", "random"], ["2018_dos_hulk", "group5t"], ["2018_dos_hulk", "cross"], ["2017_dos_hulk", "cross"]];
const cmpTable = (key, fmt) => order.map(([task, proto]) => {
  const g = (m) => sget(task, proto, m)[key];
  const label = proto === "cross" ? `${taskName[task]} (train ${task.startsWith("2018") ? "2017" : "2018"})` : taskName[task];
  const cells = [label, protoName[proto], fmt(g("Image-CNN")), fmt(g("1D-CNN")), fmt(g("local_only")), fmt(g("etopen+local")), fmt(g("etopen_all"))];
  return proto === "cross" ? bad(cells) : cells;
});
const cmpHead = ["Tác vụ", "Giao thức", "Image-CNN", "1D-CNN", "Suri. local_only", "Suri. etopen+local", "Suri. etopen_all"];
add(table(cmpHead, cmpTable("f1", f4), [20, 15, 13, 13, 13, 13, 13], { size: 17, leftCols: [1] }));
add(caption("Bảng 9. F1 trên cùng tập flow test."));
add(table(cmpHead, cmpTable("fpr", sci), [20, 15, 13, 13, 13, 13, 13], { size: 17, leftCols: [1] }));
add(caption("Bảng 10. FPR trên cùng tập flow test (2018: chỉ khoảng 320 flow BENIGN mỗi tập test)."));
add(new Paragraph({ alignment: AlignmentType.CENTER, children: [new ImageRun({ type: "png", data: fs.readFileSync(A + "/cnn_vs_suricata/kaggle_output_v1/results/comparison.png"), transformation: { width: 640, height: 341 } })] }));
add(caption("Hình 2. F1 (trên) và FPR thang log (dưới) của CNN và Suricata theo từng tác vụ, giao thức."));

// ---------- 6 nhận xét ----------
add(h1("6. Nhận xét"));
add(h2("6.1. Về Suricata"));
add(num([r("ET Open không phát hiện được DoS Hulk ở cả hai dataset và gần như không phát hiện PortScan. ", { bold: true }), r("Khi đã tắt kiểm tra checksum đúng cách, không có chữ ký ET nào khớp với lưu lượng Hulk. Recall 0,014 của etopen_all ở 2017 đến từ các engine event (STREAM invalid timestamp/ack), không phải phát hiện thật. Ở bản chạy v3 trước đó, recall 0,9998 là do alert checksum sai, đã được loại bỏ ở v4.")]));
add(num([r("6 luật cục bộ dựa trên tốc độ phát hiện gần như hoàn hảo trên cả hai dataset ", { bold: true }), r("(F1 0,9951 ở 2017, 0,9998 ở 2018) dù không được tinh chỉnh theo nhãn. Kết quả 2018 tốt hơn vì mật độ tấn công cao gấp 16 lần, ngưỡng detection_filter bị vượt gần như ngay lập tức. Với PortScan 2017, F1 đạt 0,9867.")]));
add(num([r("FPR giữa hai dataset không so sánh trực tiếp được. ", { bold: true }), r("2018 chỉ có 1.607 flow BENIGN trên máy nạn nhân nên 92 FP đã cho FPR 5,7%. Cùng bộ luật ở 2017 cho FPR 0,81% (chỉ victim) và 0,024% (toàn mạng). Phần lớn FP đến từ các luật theo tốc độ nguồn, tức là gắn cờ cả các flow khác của chính máy tấn công.")]));
add(num([r("Typed alert đạt Precision 1,0 và FP = 0 ", { bold: true }), r("ở cả hai dataset, đổi lại Recall giảm 5,3 điểm (2017) và 0,4 điểm (2018).")]));
add(num([r("Thêm ET Open vào local_only không tăng Recall mà chỉ tăng FPR ", { bold: true }), r("(2017 Hulk: 0,024% → 0,30%; 2018: 5,7% → 7,8%), nhưng giúp phát hiện PortScan sớm hơn (74,6 s so với 236,8 s).")]));

add(h2("6.2. Về CNN"));
add(num([r("Trong cùng dataset, CNN gần như hoàn hảo: ", { bold: true }), r("F1 ≥ 0,9997, FPR ≤ 1,1×10⁻⁴ trên 2017, vượt Suricata local_only cả về F1 (0,9999 so với 0,9952) và FPR (thấp hơn khoảng 4–75 lần). Giữa Image-CNN và 1D-CNN không có khác biệt đáng kể.")], "n2"));
add(num([r("Chia theo 5-tuple (chống rò rỉ) hầu như không thay đổi kết quả, ", { bold: true }), r("vì flow Hulk và PortScan tách biệt rất rõ với BENIGN trong không gian đặc trưng CICFlowMeter. Bài toán trong cùng dataset vì vậy khá dễ.")], "n2"));
add(num([r("Chéo dataset, CNN sụp đổ: ", { bold: true }), r("mô hình học trên 2017 không gán nhãn tấn công cho flow nào trong 1,8 triệu flow Hulk của 2018 (Recall = 0), và ngược lại F1 chỉ 0,0002–0,045 với FPR tăng lên 2,9–3,5%. Kết quả nhất quán trên cả 3 seed và cả hai kiến trúc.")], "n2"));
add(num([r("Độ chính xác cao trong cùng dataset không chứng minh khả năng triển khai thực tế. ", { bold: true }), r("Điều CNN học được là “hình dạng” lưu lượng đặc thù của từng dataset (cấu hình công cụ tấn công, mạng, cách bắt gói), không phải bản chất của tấn công HULK.")], "n2"));

add(h2("6.3. So sánh tổng thể"));
add(table(
  ["Tiêu chí", "CNN", "Suricata local_only", "Suricata ET Open"],
  [
    ["F1 trong cùng dataset", "Rất cao (≈ 1,0)", "Cao (0,987–0,9999)", "Rất thấp (≤ 0,026)"],
    ["FPR trong cùng dataset (2017)", "Rất thấp (10⁻⁵–10⁻⁴)", "Thấp (2,3×10⁻⁴–4×10⁻³)", "Cao (≈ 2%)"],
    ["Tổng quát hóa sang dataset khác", "Thất bại (F1 ≈ 0)", "Tốt (F1 0,995–0,9998)", "Không phát hiện"],
    ["Cần dữ liệu có nhãn", "Có", "Không", "Không"],
    ["Khả năng giải thích", "Thấp", "Cao (rule rõ ràng)", "Cao"],
    ["Phát hiện ở mức episode", "–", "Có, ≈ 0 s (Hulk)", "Không (Hulk)"],
  ],
  [28, 24, 24, 24], { leftCols: [1, 2, 3] },
));
add(caption("Bảng 11. So sánh định tính."));
add(p("Hướng kết hợp hợp lý cho hệ thống NGFW: dùng luật Suricata dựa trên tốc độ làm lớp phát hiện nền, ổn định giữa các môi trường; CNN chỉ nên dùng như lớp bổ sung để giảm FP sau khi được huấn luyện lại hoặc hiệu chỉnh trên chính lưu lượng của mạng triển khai."));

// ---------- 7, 8 ----------
add(h1("7. Hạn chế của thực nghiệm"));
add(bullet("Bộ CSV cải tiến có 81 đặc trưng số (bài báo gốc dùng 76 đặc trưng của CICFlowMeter gốc); 81 = 9×9 nên ảnh không cần padding."));
add(bullet("Negative ở 2018 chỉ có 1.607 flow BENIGN trên máy nạn nhân (≈ 320 flow mỗi tập test), nên FPR của 2018 có độ phân giải thô."));
add(bullet("1D-CNN: ở 2017 DoS Hulk chỉ 0,3% flow có lịch sử 5-tuple từ 2 flow trở lên, nên cửa sổ thời gian chủ yếu là một flow lặp lại."));
add(bullet("Nguyên nhân CNN sụp đổ khi chéo dataset chưa được phân tích sâu; bước tiếp theo là so sánh phân phối đặc trưng của flow Hulk giữa 2017 và 2018."));
add(bullet("Bài báo không nêu kích thước kernel, hàm kích hoạt và pool size (đã chọn: 3 / 3×3, ReLU, pool 2); đầu ra nhị phân thay vì 13 lớp. Số tham số chênh lệch khoảng 3% so với bài báo."));
add(bullet("CNN dùng đặc trưng của flow đã kết thúc và nhãn cùng dataset; Suricata xem gói tin thô với luật viết không dùng nhãn. Metric và tập flow giống nhau nhưng thông tin đầu vào thì khác."));
add(bullet("Chỉ đánh giá hai loại tấn công (DoS Hulk, PortScan); PortScan chỉ có ở 2017."));

add(h1("8. Kết luận"));
add(p("Trên cùng tập flow kiểm thử và cùng cách tính metric, CNN cho kết quả gần như hoàn hảo khi huấn luyện và kiểm thử trong cùng một dataset, vượt Suricata về cả F1 lẫn FPR. Tuy nhiên, khi chuyển sang dataset khác, CNN mất hoàn toàn khả năng phát hiện (F1 ≈ 0), trong khi 6 luật Suricata dựa trên tốc độ vẫn duy trì F1 ≥ 0,995 trên cả hai dataset mà không cần nhãn. Bộ luật ET Open mặc định không phát hiện được DoS Hulk và PortScan. Kết quả cho thấy độ chính xác trong cùng dataset không đủ để đánh giá khả năng triển khai thực tế của mô hình học sâu, và đánh giá chéo dataset là bắt buộc."));

// ---------- Appendices: notebooks ----------
add(new Paragraph({ children: [new PageBreak()] }));
add(h1("Phụ lục A. Notebook Suricata trên CIC-IDS2017"));
add(p("File: Ablation/suricata_cicids2017/notebook.ipynb (32 cell, kernel v4). Mục tiêu: chạy Suricata offline trên PCAP gốc của CIC-IDS2017 và đo khả năng phát hiện DoS Hulk (thứ Tư 05/07/2017) và PortScan (thứ Sáu 07/07/2017). Nhãn ground truth lấy từ bộ nhãn cải tiến của Engelen et al."));
add(h2("A.1. Các bước trong notebook"));
[
  ["Bước 1 – Dữ liệu: ", "tìm PCAP trong input Kaggle và kiểm tra MD5 với file .md5 đi kèm."],
  ["Bước 2 – Cài đặt: ", "cài Suricata từ OISF stable PPA (dự phòng gói Ubuntu) và capinfos."],
  ["Bước 3 – Luật: ", "tải ET Open bằng suricata-update và viết 6 luật cục bộ (sid 9000001–9000006) trước khi xem nhãn."],
  ["Bước 4 – Cấu hình: ", "HOME_NET = 192.168.10.0/24 (để attacker 172.16.0.1 nằm ngoài HOME_NET), tăng memcap, tắt kiểm tra checksum, xuất EVE (alert, flow, stats)."],
  ["Bước 5 – Kiểm tra PCAP: ", "link type, số gói, khoảng thời gian so với ground truth (UTC)."],
  ["Bước 6 – Chạy Suricata: ", "suricata -r <pcap> -k none --runmode autofp cho từng ngày."],
  ["Bước 7 – Feed checks: ", "số gói Suricata đọc bằng số gói capinfos báo, không drop do memcap, không vào emergency mode, 0 alert invalid checksum."],
  ["Bước 8 – Coverage: ", "≥ 99% flow tấn công ground truth phải có trong bảng flow của Suricata (đạt 100%)."],
  ["Bước 9 – Gán alert vào flow và tính metric: ", "khớp theo 5-tuple + khoảng thời gian (sai số TOL_S), tính confusion matrix theo any_alert và typed_alert; kèm phân tích tie-break và cross-attack."],
  ["Bước 10 – Timeline: ", "số flow tấn công và số alert theo từng phút."],
  ["Bước 11 – Lưu kết quả: ", "parquet, CSV, rules, suricata.yaml để kiểm chứng độc lập."],
].forEach(([a, b]) => add(step(a, b)));
add(h2("A.2. Đoạn code chính"));
add(code(SN.rules, "Code A.1 – 6 luật cục bộ (local.rules), viết trước, không tinh chỉnh theo nhãn"));
add(code(SN.yaml, "Code A.2 – Cấu hình suricata.yaml (HOME_NET, memcap, checksum)"));
add(code(SN.run, "Code A.3 – Chạy Suricata offline trên từng PCAP"));
add(code(SN.label, "Code A.4 – Gán alert vào flow ground truth (eval_lib.label_alerts, phần đầu)"));
add(code(SN.evaluate, "Code A.5 – Tính metric mức flow (eval_lib.evaluate, phần đầu)"));

add(h1("Phụ lục B. Notebook Suricata trên CSE-CIC-IDS2018"));
add(p("File: Ablation/suricata_csecicids2018/notebook.ipynb (kernel v1). Phương pháp, bộ luật, cấu hình Suricata và feed checks giống notebook 2017 (dùng lại eval_lib.py không sửa). Chỉ khác pipeline đầu vào, nằm trong feed_lib.py, vì dữ liệu 2018 được tổ chức khác."));
add(h2("B.1. Các bước khác với notebook 2017"));
[
  ["Ground truth: ", "đọc header rồi stream file CSV 4,2 GB, chỉ giữ các flow có liên quan tới máy nạn nhân 172.31.69.25."],
  ["Lấy PCAP: ", "CSE-CIC-IDS2018 chạy trên AWS, không có mirror port; mỗi host tự bắt gói (445 file, 50,2 GB). Notebook dùng HTTP Range để lấy riêng 2 file của máy nạn nhân từ zip 38,5 GB trên S3 (chỉ tải ~640 MB), kiểm tra CRC-32 và sha256, rồi ghép theo thời gian bằng mergecap."],
  ["Cấu hình: ", "HOME_NET = 172.31.0.0/16 (VPC AWS), assert attacker nằm ngoài HOME_NET; checksum tắt hoàn toàn vì capture trên chính host (checksum offload)."],
  ["Căn chỉnh đồng hồ: ", "tìm độ lệch giờ nguyên trong [−12, +12] h giữa nhãn và PCAP, yêu cầu coverage ≥ 99% và hơn phương án thứ hai ≥ 0,5; kiểm chứng lại trên flow BENIGN (≥ 95%)."],
  ["Giới hạn phạm vi: ", "bỏ các flow nằm ngoài khoảng thời gian của PCAP (tối đa 0,1% flow DoS Hulk, có assert)."],
  ["So sánh 2017 và 2018: ", "phần cuối gộp metric hai dataset thành comparison_2017_vs_2018.csv và comparison.png (Hình 1)."],
].forEach(([a, b]) => add(step(a, b)));

add(h1("Phụ lục C. Notebook CNN và Suricata"));
add(p("File: Ablation/cnn_vs_suricata/notebook.ipynb (kernel v1, GPU, 53 phút). Tái hiện hai baseline CNN trong Bảng II của Moczkodan & Ragab (2026) bằng PyTorch và chấm trên đúng các flow mà Suricata đã được chấm."));
add(h2("C.1. Các bước trong notebook"));
[
  ["Bước 1 – Nạp dữ liệu: ", "nạp CSV 2017 (Wednesday, Friday) và 2018 (chỉ flow của nạn nhân, join theo id với ground truth của kernel 2018); đọc alerts_labeled_*.parquet để có kết quả Suricata cho từng flow theo 5 bộ luật."],
  ["Bước 1b – Kiểm tra nhất quán: ", "tính lại confusion matrix của Suricata và so với output của kernel Suricata: 15/15 khớp tuyệt đối."],
  ["Bước 2 – Đặc trưng: ", "81 cột số chung giữa các tác vụ (bỏ IP, port, protocol, timestamp, label); giá trị ±∞/NaN được thay bằng 0."],
  ["Bước 3 – Cửa sổ 5-tuple: ", "với 1D-CNN, mỗi flow lấy 20 flow gần nhất cùng 5-tuple (thiếu thì lặp lại flow cũ nhất)."],
  ["Bước 4 – Mô hình và huấn luyện: ", "Adam lr 1e-3, batch 1024, cross-entropy có trọng số lớp, grad-clip 1.0, early stopping (patience 6), ReduceLROnPlateau, tối đa 30 epoch, validation 15%; scaler fit trên tập train."],
  ["Bước 5 – Chạy các giao thức: ", "random 80/20, group theo 5-tuple, cross-dataset (2017→2018, 2018→2017), mỗi giao thức 3 seed × 2 mô hình; Suricata được chấm trên cùng tập test."],
  ["Bước 6 – Tổng hợp: ", "bảng trung bình ± độ lệch chuẩn qua seed (comparison_table.md) và Hình 2."],
].forEach(([a, b]) => add(step(a, b)));
add(h2("C.2. Đoạn code chính"));
add(code(SN.cfg, "Code C.1 – Siêu tham số"));
add(code(SN.win, "Code C.2 – Tạo cửa sổ 5-tuple cho 1D-CNN"));
add(code(SN.models, "Code C.3 – Kiến trúc Image-CNN và 1D-CNN (PyTorch)"));
add(code(SN.train, "Code C.4 – Vòng lặp huấn luyện (bỏ phần dự đoán)"));
add(code(SN.split, "Code C.5 – Chia dữ liệu random, group theo 5-tuple và tập validation"));

add(h1("Phụ lục D. Nguồn số liệu"));
add(bullet("Ablation/suricata_cicids2017/kaggle_output_v4/results/ (metrics_flow_level.csv, metrics_episode_level.csv)"));
add(bullet("Ablation/suricata_csecicids2018/kaggle_output_v1/results/ (comparison_2017_vs_2018.csv, comparison.png)"));
add(bullet("Ablation/cnn_vs_suricata/kaggle_output_v1/results/ (runs.csv, comparison_summary.csv, comparison.png)"));
add(bullet("Số liệu confusion matrix của Suricata tính lại trong kernel CNN khớp 15/15 với kernel Suricata gốc."));

const numCfg = (ref) => ({ reference: ref, levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] });
const doc = new Document({
  styles: {
    default: { document: { run: { font: FONT, size: 24 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 30, bold: true, color: "1F3864" }, paragraph: { spacing: { before: 360, after: 160 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 26, bold: true, color: "2E5597" }, paragraph: { spacing: { before: 240, after: 120 }, keepNext: true, outlineLevel: 1 } },
    ],
  },
  numbering: {
    config: [
      { reference: "b", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
      numCfg("n"), numCfg("n2"),
    ],
  },
  features: { updateFields: true },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 20 })] })] }) },
    children,
  }],
});

Packer.toBuffer(doc).then((b) => { fs.writeFileSync(process.argv[2] || S + "/../BaoCao_Suricata_vs_CNN.docx", b); console.log("ok"); });
