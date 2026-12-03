#!/usr/bin/env python3
"""Verified M4 OFF / TLS tunnel controls; never count them as full inspection."""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import threading
import time

from performance_ab import Cell, percentile, write_json


def load(cell, label, seconds):
    destination = cell.output / label
    destination.mkdir()
    argv = [cell.args.bin_dir / 'm4-bench', '-output', destination, '-cert-root', cell.root,
            '-workload', 'W1', '-protocol', 'h2', '-rate', '31.5', '-seconds', str(seconds),
            '-minimum', '0', '-connections', '1', '-streams', '32', '-marker-every', '0',
            '-run-id', 'm4control' + cell.name.replace('-', '') + label]
    with (destination / 'summary.json').open('wb') as out, (destination / 'stderr.log').open('wb') as err:
        process = cell.spawn(cell.wan, 'client', argv, os.environ, out, err)
        assert process.wait(timeout=seconds+30) == 0
    result = json.loads((destination / 'summary.json').read_text())
    assert result['errors'] == 0, result
    rows = [json.loads(s) for s in (destination / 'client.jsonl').read_text().splitlines()]
    assert all(r['status'] == 200 and r['body_ok'] and r['verified_tls'] and r['protocol'] == 'HTTP/2.0'
               and r['transport_attempts'] == 1 for r in rows)
    return rows


def run(args, mode):
    args.checks, args.fail_mode, args.gate_overrides = False, 'CLOSE', {}
    cell = Cell(args, 'control-' + mode, 'B', 'W1', 31.5)
    sampler = None
    try:
        cell.setup()
        # On a true pass-through path the origin presents the published site's
        # certificate. The client continues normal CA/SAN verification.
        origin_pids = [int(p) for p in (cell.groups['origin'] / 'cgroup.procs').read_text().split()]
        for process in cell.processes:
            if process.pid in origin_pids:
                process.terminate(); process.wait(timeout=10)
        shutil.copyfile(cell.root/'frontend.crt',cell.root/'backend.crt')
        shutil.copyfile(cell.root/'frontend.key',cell.root/'backend.key')
        cell.start(cell.dmz,'origin',[args.bin_dir/'m4-bench','-mode','origin','-output',cell.root,'-cert-root',cell.root],os.environ)
        original = json.loads((cell.output/'manifest.json').read_text())
        candidate = copy.deepcopy(original['config'])
        if mode == 'M4-OFF':
            candidate['request_gate']['enabled'] = False
            candidate['security_profiles'] = []
            for policy in candidate['policies']:
                policy.pop('security_profile_id',None)
        else:
            profile = candidate['security_profiles'][0]
            profile['tls_mode'] = mode
            profile['request_gate'] = {'enabled':True,'fail_mode':'CLOSE','oversize_action':'BLOCK','unsupported_encoding_action':'BLOCK'}
        previous = cell.api('config')['version']['version']
        cell.api('config/candidate','PUT',candidate)
        version = cell.api('policies/commit','POST',{'expected_version':previous})['version']
        deadline = time.monotonic()+30
        while time.monotonic()<deadline:
            health=cell.api('request-gate/health')
            if health['generation']==version and (not health.get('enabled') if mode=='M4-OFF' else health.get('workers_ready')==2):
                break
            time.sleep(.1)
        else:
            raise AssertionError('control generation not ready')
        write_json(cell.output/'control-config.json',{'mode':mode,'generation':version,'config':candidate,
                   'source_identity':original['source_identities'],'client_verification':'published frontend CA/SAN at direct origin'})
        load(cell,'warmup',30)
        before=cell.collect(); started=time.monotonic()
        sampler=threading.Thread(target=cell.sampler)
        sampler.start()
        rows=load(cell,'measured',120)
        cell.stop.set(); sampler.join(timeout=20)
        after=cell.collect(); elapsed=time.monotonic()-started
        cell.scrape()
        ledger=[json.loads(s) for s in (cell.root/'origin.jsonl').read_text().splitlines()]
        for row in rows:
            matching=[r for r in ledger if r['path']==row['nonce']]
            assert sum(r['event']=='start' for r in matching)==sum(r['event']=='complete' for r in matching)==1
        events=[e for e in cell.evidence.values() if any(e['context']['path']==r['nonce'] for r in rows)]
        assert not events, 'pass-through control unexpectedly inspected requests'
        assert not list((cell.root/'jobs').glob('job-*'))
        final=cell.health[-1]
        assert final.get('counters',{}).get('pcap_builds',0)==0
        cpu=sum(after['groups'][label]['cpu']['usage_usec']-before['groups'][label]['cpu']['usage_usec'] for label in ('engine','proxy'))
        summary={'passed':True,'mode':mode,'requests':len(rows),'all_forwarded_once':True,
                 'N_selected':0,'N_full':0,'cpu_ms_per_full':None,'inspection_goodput':None,
                 'elapsed_seconds':elapsed,'forwarded_rps':len(rows)/elapsed,'pipeline_cpu_usec':cpu,
                 'ttfb_ms':{str(q):percentile([r['ttfb_ns']/1e6 for r in rows],q) for q in (.5,.95,.99)},
                 'peak_pipeline_pss':max(s['pipeline_pss'] for s in cell.samples),'final_health':final,
                 'purpose':'TLS/network control only; not a gate-on optimization comparison or inspection acceptance'}
        write_json(cell.output/'summary.json',summary)
        write_json(cell.output/'resources.json',cell.samples)
        write_json(cell.output/'health.json',cell.health)
        shutil.copyfile(cell.root/'origin.jsonl',cell.output/'origin.jsonl')
    except Exception as exc:
        write_json(cell.output/'failure.json',{'error':str(exc).replace(cell.token,'<redacted>')})
        raise
    finally:
        cell.stop.set()
        if sampler:
            sampler.join(timeout=20)
        cell.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--bin-dir',type=Path,required=True)
    parser.add_argument('--worker-config',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.bin_dir,args.output=args.bin_dir.resolve(),args.output.resolve()
    args.seconds,args.minimum,args.warmup,args.protocol=120,2000,30,'h2'
    for mode in ('M4-OFF','BYPASS','METADATA_ONLY'):
        run(args,mode)
