"""Offline verification of the recorded VM HTTP sessions, restricted to this lab run."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import zipfile
from datetime import datetime, timedelta, timezone

import xlsxwriter

BASE = Path(__file__).resolve().parent
APP = BASE.parent/'LiveTraffic'
sys.path.insert(0, str(BASE.parent/'GroundTruth'))
import evaluate

SOURCES = [
    ('Đồng bộ giờ', BASE/'run-20261229T071310Z', BASE/'evidence/control-path.csv'),
    ('HTTP Python', BASE/'run-20261229T071715Z', BASE/'evidence/monday-path.csv'),
    ('HTTP curl', APP/'runs/run-20261229T072114Z', APP/'runs/run-20261229T072114Z/path-check.csv'),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def csv_rows(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def verify_run(folder):
    require(not (folder/'incomplete.json').exists(), 'incomplete run')
    for root in (folder, folder/'report'):
        for line in (root/'SHA256SUMS.txt').read_text('utf8').splitlines():
            h, name = line.split('  ', 1)
            require(Path(name).name == name and evaluate.digest(root/name)==h, 'hash mismatch '+name)
    with zipfile.ZipFile(folder/'report/GroundTruth.xlsx') as book:
        require(book.testzip() is None and 'xl/workbook.xml' in book.namelist(), 'damaged workbook')
    evidence = json.loads((folder/'report/provenance.json').read_bytes())
    require(evidence['ledger_sha256']==evaluate.digest(folder/'http.jsonl'), 'wrong ledger')
    require(evidence['raw_manifest']==evaluate.digest(folder/'SHA256SUMS.txt'), 'wrong manifest')


def consolidate():
    minutes, details, clients = [], [], []
    for name, run, paths in SOURCES:
        verify_run(run)
        coverage = csv_rows(BASE/'evidence'/(run.name+'-coverage.csv'))
        windows = csv_rows(run/'report/minutes.csv')
        raw = [json.loads(row) for row in (run/'http.jsonl').read_text('utf8').splitlines()]
        matches = csv_rows(paths)
        require(len(windows)==len(coverage)==3 and len(raw)==len(matches)==15, 'counts')
        for a, row in zip(raw, matches):
            require(int(row['src_port'])==a['src_port'] and int(row['request'])==a['sequence'], 'socket mismatch')
            require(int(row['http_status'])==a['status'], 'HTTP status mismatch')
            require(a['src_ip']=='192.0.2.1' and a['dst_ip']=='192.168.10.10' and a['dst_port']==80, 'tuple mismatch')
            clients.append([name,a['sequence'],a['minute']+1,a['src_port'],a['method'],a['path'],a['status'],
                            int(row['wan_syn']), int(row['lan_syn']), int(row['syn_same_port_sequence_ttl_decremented'])])
        for idx, (w,c) in enumerate(zip(windows,coverage)):
            require(evaluate.instant(w['minute_utc'])==evaluate.instant(c['minute_utc']), 'time mismatch')
            if w['ground_truth']=='BENIGN':
                require(w['lan_status']=='ok' and w['matched_sockets']==w['http_2xx']==w['flows']=='5', 'coverage')
                require(c['ml_score_confirmed']=='True' and c['matching_reply_flows']==c['ips_port_time_matches']=='5',
                        'missing flow or scoring event')
                items = [x for x in matches if int(x['minute_index'])==idx]
                require(len(items)==5 and all(x['syn_same_port_sequence_ttl_decremented']=='1' for x in items),
                        'route not proven')
            else:
                require(w['ground_truth']=='UNKNOWN', 'unexpected label')
            minutes.append(w)
            local = datetime.fromtimestamp(evaluate.instant(w['minute_utc']),timezone(timedelta(hours=7)))
            details.append([name,local.strftime('%H:%M'),w['ground_truth'],int(c['http_200']),
                            int(c['matching_reply_flows']),int(w['ml_alerts']),int(w['ips_alerts']),
                            int(w['ids_alerts']),w['ml_status'],w['suricata_status'],w['reason']])
    scores = [evaluate.score(minutes,engine) for engine in ('ML','Suricata')]
    return details, clients, scores


def output(rows, requests, scores):
    target = BASE/'Ket-qua-3-VM.xlsx'
    with xlsxwriter.Workbook(target, {'strings_to_formulas':False,'strings_to_urls':False}) as book:
        title = book.add_format(dict(font_size=15,bold=True,bg_color='#112E4B',font_color='white',valign='vcenter',indent=1))
        note = book.add_format(dict(font_size=11,bg_color='#F0F5FA',font_color='#233A51',valign='vcenter',text_wrap=True,indent=1))
        hdr = book.add_format(dict(bold=True,bg_color='#07756B',font_color='white',valign='vcenter',indent=1))
        def style(bg, fmt='General'):
            return book.add_format(dict(bg_color=bg, font_color='#16324B',indent=1,
                                    align='left',valign='vcenter',num_format=fmt))
        fmt = [style('#F2F6FA'), style('#FFFFFF')]
        warn = style('#FFE5AB')
        pct = style('#DCF5E8','0.00%')
        def tab(name,heading,info,cols,widths,data):
            sheet=book.add_worksheet(name)
            sheet.hide_gridlines(2)
            sheet.freeze_panes(4,1)
            sheet.set_landscape()
            sheet.fit_to_pages(1,1)
            sheet.set_row(0,38)
            sheet.set_row(1,46)
            sheet.merge_range(0,0,0,len(cols)-1,heading,title)
            sheet.merge_range(1,0,1,len(cols)-1,info,note)
            sheet.set_row(3,26)
            for j, (head,width) in enumerate(zip(cols,widths)):
                sheet.set_column(j,j,width)
                sheet.write(3,j,head,hdr)
            for i, row in enumerate(data,4):
                sheet.set_row(i,22)
                for j,val in enumerate(row):
                    form = warn if val in (None,'UNKNOWN') else pct if cols[j]=='FPR' else fmt[i%2]
                    sheet.write(i,j,'NA' if val is None else val,form)
            if len(data)>2:
                sheet.autofilter(3,0,3+len(data),len(cols)-1)
        keys=['engine','negative','excluded','TN','FP','FPR','TP','FN','Accuracy','Precision','Recall','F1']
        tab('Tổng hợp','ENEL   /   HTTP trên ba VM   ·   29/12/2026',
            '192.0.2.1 → NGFW-system → 192.168.10.10 TCP/80. Đơn vị là IP nguồn × phút UTC. Chỉ có mẫu BENIGN. NA là chưa đủ dữ liệu. FPR chỉ phản ánh mẫu đã đo. Các phút UNKNOWN do lệch giờ bị loại.',
            ['Cảm biến','BENIGN','Loại','TN','FP','FPR','TP','FN','Accuracy','Precision','Recall','F1-score'],
            [17,13,10,8,8,12,8,8,14,14,12,13],[[s[k] for k in keys] for s in scores])
        tab('Theo phút','Đối chiếu từng cửa sổ   /   60 giây',
            'Giờ hiển thị UTC+7. Lượt đồng bộ có phản hồi HTTP nhưng đồng hồ nhảy trong lúc đo, nên chỉ tham khảo. Luồng trả về dựa trên bản ghi Suricata IPS. Các cột ML, IPS, IDS đếm cảnh báo.',
            ['Lượt','Giờ','Nhãn','HTTP 200','Có trả về','ML','IPS','IDS','ML health','Suri health','Lý do loại'],
            [20,11,15,14,15,9,9,9,16,17,52],rows)
        tab('Kết nối','Giao dịch HTTP   /   WAN → LAN',
            'Mỗi dòng ứng với một kết nối thật. Cột Khớp là số SYN có cùng cổng, số thứ tự TCP và TTL giảm một bước. Số phút được tính từ đầu mỗi lượt. Xem nhãn trong trang Theo phút.',
            ['Lượt','STT','Phút','Cổng WAN','Method','Đường dẫn','HTTP','SYN WAN','SYN LAN','Khớp'],
            [20,10,10,16,14,21,11,15,15,12],requests)
    with zipfile.ZipFile(target) as book:
        require(book.testzip() is None,'workbook verification')
    print(json.dumps(scores,ensure_ascii=False))


if __name__ == '__main__':
    output(*consolidate())
