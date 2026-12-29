"""Offline, paired comparison on two fixed runs. Only a saved, scoped aggregate is required from EVE."""
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

out = Path(__file__).resolve().parent
src = '192.0.2.1'
dst = '192.168.10.10'
runs = [('v1','0752-0802UTC','ground_truth.csv','ml_snapshot_check.json'),
        ('v2','0901-0911UTC_v2','ground_truth_v2.csv','ml_snapshot.json')]
evidence = [out/'eve_aggregates.json']
sensors = json.loads(evidence[0].read_bytes())['sensors']
def utc(t):
    return datetime.fromisoformat(t.replace('Z', '+00:00')).astimezone(timezone.utc).isoformat().replace('+00:00','Z')

def save(name, items):
    with (out/name).open('w',encoding='utf-8-sig',newline='') as f:
        w = csv.DictWriter(f,fieldnames=list(items[0]))
        w.writeheader()
        w.writerows(items)

def threat(event):
    # Matches ml/flow/score_eve.py is_threat and ml/flow/features.py DISCOVERY_SIDS.
    return event['sid'] not in (9900001,9900002,9900003,9900004) and not event['signature'].startswith('SURICATA ')

rows = []
for sensor in sensors.values():
    assert sensor['bad_lines']==0
    for e in sensor['alerts']:
        assert e['linked_source'] and e['linked_destination']
        assert e['linked_window']==e['start']==e['event_minute']
for version,dirname,gtname,mlfile in runs:
    folder = out.parent/dirname
    evidence.extend([folder/gtname,folder/mlfile,folder/'ngfw_alerts.txt'])
    snap = json.loads((folder/mlfile).read_bytes())
    observed = {utc(t['window']) for t in snap['stats'] if t.get('window')}
    ml = {utc(e['window']) for e in snap['events'] if e['source']==src and e['label']=='MALICIOUS'}
    with (folder/gtname).open(encoding='utf-8-sig',newline='') as f:
        truth = list(csv.DictReader(f))
    times = {utc(r['window_start_utc']) for r in truth}
    assert len(times)==len(truth)==10 and times<=observed
    assert (ml & times)=={utc(t) for t in (folder/'ngfw_alerts.txt').read_text(encoding='utf-8-sig').splitlines() if t}
    for r in truth:
        t = utc(r['window_start_utc'])
        key = version+'_'+format(int(r['window_id']),'02')
        flows = sum(q['src_flows'].get(key,0) for q in sensors.values())
        assert flows>0 and flows==sum(q['unit_flows'].get(key,0) for q in sensors.values())
        assert all(q['stats'][key]['samples']>0 for q in sensors.values())
        sigs = Counter()
        for q in sensors.values():
            for e in q['alerts']:
                if e['linked_window']==key and threat(e):
                    sigs[e['sid']] += e['alerts']
        s, m, gt = int(bool(sigs)), int(t in ml), int(r['ground_truth'])
        assert gt in (0,1)
        rows.append(dict(run=version,key=key,window_start_utc=t,src_ip=src,scenario=r['scenario'],
                         script_label=gt,recorded_flows=flows,signature_counts=' | '.join(f'{k} x{v}' for k,v in sorted(sigs.items())),
                         Suricata=s,ML=m,Suricata_OR_ML=int(s or m),
                         added_TP=int(m and not s and gt),added_FP=int(m and not s and not gt)))
assert len({row['key'] for row in rows})==len({row['window_start_utc'] for row in rows})==20
def pct(n,d):
    return round(100*n/d,4) if d else 'NA'
summary = []
for group in ('v1','v2','pooled'):
    subset = [r for r in rows if group=='pooled' or r['run']==group]
    for method in ('Suricata','ML','Suricata_OR_ML'):
        counts = Counter((r['script_label'],r[method]) for r in subset)
        tp,fp,tn,fn = [counts[c] for c in [(1,1),(0,1),(0,0),(1,0)]]
        summary.append(dict(run=group,method=method,N=len(subset),TP=tp,FP=fp,TN=tn,FN=fn,
            Accuracy_pct=pct(tp+tn,len(subset)),Precision_pct=pct(tp,tp+fp),Recall_pct=pct(tp,tp+fn),
            F1_pct=pct(2*tp,2*tp+fp+fn),FPR_pct=pct(fp,fp+tn)))
save('windows.csv',rows)
save('metrics.csv',summary)
with (out/'inputs.sha256').open('w',encoding='utf-8') as f:
    for path in evidence:
        name = path.name if path.parent==out else '../'+path.relative_to(out.parent).as_posix()
        print(hashlib.sha256(path.read_bytes()).hexdigest(),name,sep='  ',file=f)
for s in summary:
    print(*s.values())
