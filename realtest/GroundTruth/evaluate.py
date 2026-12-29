"""Offline helpers copied from the HTTP lab analysis for verify.py."""
from collections import Counter
from datetime import datetime, timezone
import hashlib


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(p):
    with p.open('rb') as f:
        h=hashlib.sha256()
        for b in iter(lambda:f.read(1048576),b''):
            h.update(b)
    return h.hexdigest()


def instant(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    check(d.tzinfo is not None,'timezone required')
    return d.timestamp()


def score(rows,engine):
    key='ml' if engine=='ML' else 'suricata'
    seen=set()
    counts=Counter()
    for r in rows:
        unit=(r['src_ip'],instant(r['minute_utc']))
        check(unit not in seen and unit[1]%60==0,'duplicate or invalid unit')
        seen.add(unit)
        gt=r['ground_truth']
        if gt not in ('BENIGN','ATTACK') or r[key+'_status']!='ok':
            counts['excluded']+=1
            continue
        pred=int(r[key+'_alerts'])>0
        counts[('TP' if pred else 'FN') if gt=='ATTACK' else ('FP' if pred else 'TN')]+=1
    tp,tn,fp,fn=[counts[k]for k in ('TP','TN','FP','FN')]
    pos=tp+fn
    neg=fp+tn
    both=bool(pos and neg)
    return dict(engine=engine,positive=pos,negative=neg,excluded=counts['excluded'],
                TP=tp if pos else None,TN=tn if neg else None,FP=fp if neg else None,FN=fn if pos else None,
                Accuracy=(tp+tn)/(pos+neg) if both else None,
                Precision=tp/(tp+fp) if both and tp+fp else None,Recall=tp/pos if pos else None,
                F1=2*tp/(2*tp+fp+fn) if both else None,FPR=fp/neg if neg else None)
