"""UI-DATA-003 real Chromium data/race fixtures against an immutable build."""
from __future__ import annotations
import argparse, copy, hashlib, importlib.util, json, os, re, secrets, shutil, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote

def stamp(): return datetime.now(timezone.utc).isoformat()
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def write(path,value): Path(path).write_bytes((json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode('utf-8'))

def load_helper(path):
    spec=importlib.util.spec_from_file_location('pinned_d01_helper',path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module

def session(label='CONTROL',kind='FORWARD'):
    return {'id':label,'client_ip':'203.0.113.10','client_port':45000,'server_ip':'198.51.100.20','server_port':443,
      'connection_type':kind,'protocol':'TCP','source_zone':'lan','destination_zone':'dmz','tcp_state':'ESTABLISHED',
      'application':label,'application_available':True,'decision':'DROP','risk_score':5,'risk_available':True,
      'packets_up':2,'packets_down':3,'bytes_up':100,'bytes_down':200,'counters_available':True,
      'start_time':'2026-12-02T23:30:00Z','last_seen':'2026-12-03T02:00:00Z','decision_reason':'Known source reason'}

def inspect_high():
    return {'mode':'IDS','state':'COMPLETE','coverage':'OBSERVED','application':{'name':'HTTP','source':'SURICATA_APP_PROTO','confidence':'HIGH'},'enforcement':{'mechanism':'NONE','status':'NOT_REQUESTED'}}

def event_for_id(identifier):
    return {'event_id':'event-large','sequence':'1','suricata_flow_id':identifier,'session_id':identifier,
      'signature':'Flow ID string fixture','source':'SURICATA','observed_at':'2026-12-03T00:00:00Z',
      'capture_mode':'IDS','verdict':'ALERT','observed_tuple':{'src_ip':'2001:db8::1','src_port':45000,'dst_ip':'2001:db8::2','dst_port':443}}

def make_fixture_class(base):
    class DataFixture(base.Fixture):
        def __init__(self,seed,build,directory,variant,inputs):
            super().__init__(seed,build,directory)
            self.variant=variant; self.inputs=inputs; self.phase='control'; self.tokens={'A':secrets.token_urlsafe(24),'B':secrets.token_urlsafe(24)}
            self.token=self.tokens['A']; self.pending={}; self.hold=None; self.observed=[]; self.control=session(); self.changed=session('VARIANT'); self.security=[]
            self.details={}; self.session_reads=0; self.config_invalid=False
        def label(self,request):
            value=request.headers.get('authorization','')
            return next((key for key,token in self.tokens.items() if value=='Bearer '+token),'NONE')
        def reply(self,route,path,method,status,data=None,code=None):
            self.observed.append({'at':stamp(),'path':path,'method':method,'credential':self.label(route.request),'phase':self.phase,'status':status})
            if path=='/api/v1/stats/system': self.observed[-1]['wire_body']={'success':True,'data':copy.deepcopy(data)}
            return self.response(route,path,method,status,data,code)
        def rows(self,label,kind):
            if self.phase=='control':
                if self.variant.startswith('D08'):
                    if self.variant in ['D08-LATE-DETAIL-A-AFTER-B','D08-CLOSED-DETAIL-LATE-RESPONSE']: return [session('DETAIL_A'),session('DETAIL_B')]
                    return [session('INITIAL_'+label,kind)]
                return [copy.deepcopy(self.control)]
            if self.variant.startswith('D08'):
                return [session('DATA_'+label,kind)]
            if self.variant=='D03-EMPTY-ITEMS': return []
            if self.variant=='D03-GOOD-AND-BAD-RECORD': return [None,'invalid',{},copy.deepcopy(self.changed)]
            return [copy.deepcopy(self.changed)]
        def route(self,route):
            request=route.request; url=urlsplit(request.url); path=url.path; method=request.method
            if url.netloc!=urlsplit(base.ORIGIN).netloc or url.scheme!='http': return super().route(route)
            label=self.label(request)
            if method=='GET' and path in ['/api/v1/auth/me','/api/v1/users']:
                if path.endswith('/users') and label in ['A','B']: return self.reply(route,path,method,200,[])
                return self.reply(route,path,method,401,code='UNAUTHORIZED')
            if path=='/api/v1/auth/logout' and method=='POST': return self.reply(route,path,method,200,{'logged_out':True})
            if path=='/api/v1/users' and method=='GET': return self.reply(route,path,method,200,[])
            if path=='/api/v1/config' and method=='GET' and self.config_invalid:
                return self.reply(route,path,method,200,{'running':{},'candidate':{},'version':{'version':220}})
            if path=='/api/v1/stats/system' and method=='GET' and self.variant=='D03-STATS-SYSTEM-UNAVAILABLE':
                data=copy.deepcopy(self.inputs['stats_unavailable'] if self.phase=='variant' else self.inputs['stats_control'])
                return self.reply(route,path,method,200,data)
            if path=='/api/v1/health' and method=='GET':
                status='unavailable' if self.phase=='variant' and self.variant=='D03-HTTP200-UNAVAILABLE' else 'healthy'
                return self.reply(route,path,method,200,{'status':status,'components':{}})
            if path in ['/api/v1/inspection/health','/api/v1/request-gate/health'] and method=='GET':
                return self.reply(route,path,method,200,{'enabled':False,'status':'disabled','sources':{},'ips_queue':{}})
            if path=='/api/v1/security/events' and method=='GET':
                return self.reply(route,path,method,200,{'items':self.security,'stream_id':'data-fixture-security','next_cursor':'','has_more':False})
            if path=='/api/v1/sessions' and method=='GET':
                self.session_reads+=1
                kind=parse_qs(url.query).get('connection_type',['FORWARD'])[0]
                if self.variant.startswith('D08') and label=='NONE': return self.reply(route,path,method,401,code='UNAUTHORIZED')
                if self.hold=='credential' and label=='A' or self.hold=='filter' and kind=='FORWARD':
                    self.pending['list']=(route,path,method,{'items':[session('LATE_A' if self.hold=='credential' else 'OLD_FORWARD',kind)]})
                    self.observed.append({'at':stamp(),'path':path,'method':method,'credential':label,'kind':kind,'phase':'HELD'})
                    return
                if self.phase=='variant' and self.variant=='D03-INVALID-JSON':
                    self.observed.append({'at':stamp(),'path':path,'phase':'INVALID_JSON','credential':label})
                    return route.fulfill(status=200,content_type='application/json',body='{ malformed')
                if self.phase=='variant' and self.variant=='D03-HTTP200-UNAVAILABLE':
                    return self.reply(route,path,method,200,{'status':'unavailable','reason':'DATA_FIXTURE_UNAVAILABLE','items':[]})
                return self.reply(route,path,method,200,{'items':self.rows(label,kind)})
            if path.startswith('/api/v1/sessions/') and method=='GET':
                identifier=unquote(path.rsplit('/',1)[1]); row=self.details.get(identifier, self.changed if self.phase=='variant' else self.control)
                if identifier in ['DETAIL_A','DETAIL_B']: row=session(identifier)
                data={'session':row,'security_context':{'policy':{'reason':row.get('decision_reason','source reason')}}}
                if self.hold=='detail' and identifier=='DETAIL_A':
                    self.pending['detail']=(route,path,method,data)
                    self.observed.append({'at':stamp(),'path':path,'phase':'HELD','credential':label}); return
                return self.reply(route,path,method,200,data)
            return super().route(route)
        def release(self,key):
            route,path,method,data=self.pending.pop(key)
            try:
                self.reply(route,path,method,200,data)
                self.observed.append({'at':stamp(),'path':path,'phase':'RELEASED'})
            except Exception as error:
                self.observed.append({'at':stamp(),'path':path,'phase':'ABORTED_BEFORE_RELEASE','error_type':type(error).__name__})
        def clean(self,text):
            for token in self.tokens.values(): text=text.replace(token,'[REDACTED]')
            return text
        def save(self):
            super().save(); write(self.case_dir/'source-responses.json',self.observed)
    return DataFixture

def run_variant(base, browser, handles, build, seed, inputs, variant, output, expect, Fixture):
    directory=output/variant; directory.mkdir(exist_ok=True)
    fixture=Fixture(seed,build,directory,variant,inputs)
    result={'id':variant,'mode':'FIXTURE','started_at':stamp(),'status':'NOT_RUN','steps':[],'assertions':[]}
    errors=[]; console=[]
    context=browser.new_context(viewport={'width':1440,'height':1000},locale='vi-VN',timezone_id='Asia/Bangkok',service_workers='block')
    context.route('**/*',fixture.route); context.route_web_socket('**/*',fixture.websocket)
    page=context.new_page(); page.set_default_timeout(5000)
    page.on('pageerror',lambda error: errors.append(fixture.clean(str(error))))
    page.on('console',lambda message: console.append({'type':message.type,'text':fixture.clean(message.text)}))
    def step(action): result['steps'].append({'at':stamp(),'action':action})
    def check(name,condition,detail=None): result['assertions'].append({'name':name,'passed':bool(condition),'detail':detail})
    def pump(milliseconds=180): page.wait_for_timeout(milliseconds)
    def wait_for(predicate,timeout=5):
        until=time.monotonic()+timeout
        while not predicate() and time.monotonic()<until: pump(30)
        return bool(predicate())
    def token(label):
        page.locator('.access-card').click(); modal=page.locator('.access-modal')
        modal.get_by_label('Bearer token',exact=True).fill(fixture.tokens[label])
        modal.get_by_role('button',name='Lưu token',exact=True).click(); expect(modal).to_have_count(0)
        step('Nhập credential giả '+label+' qua UI; không lưu giá trị credential')
    def refresh():
        button=page.get_by_role('button',name='Làm mới',exact=True); expect(button).to_be_enabled(); button.click(); expect(button).to_be_enabled(); pump()
    def table(): return page.locator('.table-panel tbody')
    def open_detail(label=None):
        rows=page.locator('tr.clickable-row')
        row=rows.filter(has_text=label) if label else rows.first
        row.get_by_title('Xem chi tiết session',exact=True).click()
        drawer=page.locator('aside[aria-label="Chi tiết session"]'); expect(drawer).to_be_visible()
        expect(drawer.locator('.drawer-loading')).to_have_count(0)
        return drawer
    try:
        step('Mở frozen frontend tại origin fixture; xác nhận dữ liệu tốt trước biến thể')
        page.goto(base.ORIGIN+'/#sessions',wait_until='domcontentloaded'); handles.capture(browser,variant+'-navigation')
        token('A'); refresh()
        control_label='INITIAL_A' if variant.startswith('D08') else 'CONTROL'
        if variant in ['D08-LATE-DETAIL-A-AFTER-B','D08-CLOSED-DETAIL-LATE-RESPONSE']: control_label='DETAIL_A'
        expect(table()).to_contain_text(control_label)
        check('Positive control: exact known data visible',control_label in table().inner_text())
        page.screenshot(path=directory/'01-control.png',full_page=True)
        if variant=='D03-STATS-SYSTEM-UNAVAILABLE':
            step('Bấm Tổng quan; đối chứng stats thật có active_sessions=23 trước unavailable')
            page.locator('nav').get_by_role('button',name='Tổng quan',exact=True).click()
            metric=page.locator('.metric-card').filter(has_text='Sessions hoạt động')
            expect(metric.locator('strong')).to_have_text('23')
            check('Positive stats control displays actual count 23',metric.locator('strong').inner_text()=='23')
            page.screenshot(path=directory/'01b-stats-control.png',full_page=True)
        fixture.phase='variant'; fixture.changed=session('VARIANT')
        if variant.startswith('D03'):
            step('Đổi fixture sang '+variant+' và bấm Làm mới')
            if variant=='D03-MISSING-FIELD':
                for key in ['decision','risk_score','risk_available','application','application_available','counters_available','packets_up','packets_down','bytes_up','bytes_down']: fixture.changed.pop(key,None)
            elif variant=='D03-NULL':
                for key in ['decision','risk_score','application','packets_up','packets_down','bytes_up','bytes_down']: fixture.changed[key]=None
                fixture.changed.pop('risk_available',None); fixture.changed.pop('counters_available',None)
            elif variant=='D03-REAL-ZERO':
                fixture.changed.update(risk_score=0,packets_up=0,packets_down=0,bytes_up=0,bytes_down=0)
            elif variant=='D03-INVALID-CONFIG-NOT-WRITABLE': fixture.config_invalid=True
            refresh()
            if variant in ['D03-MISSING-FIELD','D03-NULL']:
                row=page.locator('tr.clickable-row').first; expect(row).to_be_visible()
                cells=row.locator('td'); check('Missing/null risk stays unknown, not numeric zero',cells.nth(4).inner_text().strip() not in ['0','0.0'],cells.nth(4).inner_text())
                check('Missing/null decision is not ALLOW','ALLOW' not in cells.nth(5).inner_text(),cells.nth(5).inner_text())
                drawer=open_detail(); text=drawer.locator('.traffic-pair').inner_text()
                check('Missing/null counters do not become measured zero','0 packets' not in text and '0 B' not in text,text)
            elif variant=='D03-REAL-ZERO':
                check('Real zero risk renders zero',page.locator('tr.clickable-row td').nth(4).inner_text().strip()=='0')
                drawer=open_detail(); check('Real zero counters remain visible','0 packets' in drawer.locator('.traffic-pair').inner_text(),drawer.locator('.traffic-pair').inner_text())
            elif variant=='D03-EMPTY-ITEMS':
                check('Successful empty list shows scoped empty state','Chưa có kết nối FORWARD' in table().inner_text(),table().inner_text())
                check('Successful empty list is not a connection error',page.locator('.connection-banner').count()==0)
            elif variant=='D03-HTTP200-UNAVAILABLE':
                body=page.locator('body').inner_text()
                check('Unavailable response is identified as source error, not empty data',page.locator('.connection-banner').count()>0 and 'sessions' in page.locator('.connection-banner').inner_text(),body)
                check('Unavailable health is not green healthy','Runtime healthy' not in page.locator('.health-pill').inner_text(),page.locator('.health-pill').inner_text())
            elif variant=='D03-STATS-SYSTEM-UNAVAILABLE':
                metric=page.locator('.metric-card').filter(has_text='Sessions hoạt động')
                banner=page.locator('.connection-banner')
                check('HTTP200 unavailable stats identified as source error',banner.count()>0 and 'stats' in banner.inner_text(),page.locator('body').inner_text())
                check('Unavailable stats never become measured zero',metric.locator('strong').inner_text().strip()!='0',metric.inner_text())
                check('Exact backend unavailable wire shape delivered',any(r.get('wire_body')=={'success':True,'data':inputs['stats_unavailable']} for r in fixture.observed))
            elif variant=='D03-INVALID-JSON':
                check('Malformed JSON identifies sessions error and retry',page.locator('.connection-banner').count()>0 and 'sessions' in page.locator('.connection-banner').inner_text())
                step('Sau lỗi JSON, bấm Tổng quan thật và xác nhận nội dung metric; bấm Sessions để quay lại')
                page.locator('nav').get_by_role('button',name='Tổng quan',exact=True).click()
                metric=page.locator('.metric-card').filter(has_text='Sessions hoạt động')
                expect(metric).to_be_visible()
                check('Navigation after JSON error opens Overview content',metric.is_visible() and page.locator('tr.clickable-row').count()==0)
                page.screenshot(path=directory/'02-overview-after-error.png',full_page=True)
                page.locator('nav').get_by_role('button',name='Sessions',exact=True).click()
                expect(table()).to_be_visible()
                check('Navigation returns to Sessions while source error persists',table().is_visible() and page.locator('.connection-banner').count()>0)
            elif variant=='D03-GOOD-AND-BAD-RECORD':
                check('Valid adjacent record remains visible','VARIANT' in table().inner_text(),table().inner_text())
                check('Invalid records do not create permissive decisions','ALLOW' not in table().inner_text(),table().inner_text())
            else:
                page.locator('nav').get_by_role('button',name='Cấu hình',exact=True).click()
                editor=page.get_by_label('Candidate configuration JSON',exact=True); expect(editor).to_be_visible()
                draft=json.loads(editor.input_value()); draft['policies'][0]['name']='Attempt after invalid config'
                editor.fill(json.dumps(draft,ensure_ascii=False,indent=2))
                save=page.get_by_role('button',name='Lưu vào Candidate',exact=True)
                if save.is_enabled(): save.click(); pump()
                check('Malformed config cannot send a write',len(fixture.writes)==0,fixture.writes)
                check('Malformed config has explicit unavailable/error feedback',bool(re.search('không hợp lệ|Chưa có cấu hình|Không cập nhật',page.locator('body').inner_text())))
        elif variant.startswith('D07'):
            step('Nạp dữ liệu kiểm định danh/biểu diễn '+variant+' qua API fixture và mở UI chi tiết')
            if variant=='D07-UINT64-STRING-ID':
                identifier=inputs['uint64']; fixture.changed['id']=identifier; fixture.security=[event_for_id(identifier)]
                refresh(); page.locator('nav').get_by_role('button',name='Sự kiện & kiểm soát',exact=True).click()
                page.get_by_label('Khoảng thời gian đã tải',exact=True).select_option('ALL')
                row=page.get_by_role('row',name='Chi tiết Flow ID string fixture',exact=True); expect(row).to_be_visible(); row.click()
                drawer=page.get_by_role('dialog',name='Chi tiết sự kiện',exact=True)
                drawer.get_by_text('Metadata chẩn đoán',exact=True).click()
                check('uint64 flow ID is exact visible string',identifier in drawer.inner_text(),drawer.inner_text())
                check('No rounded adjacent ID',str(int(identifier)-1) not in drawer.inner_text())
            else:
                if variant=='D07-IPV6': fixture.changed.update(client_ip='2001:db8::1',server_ip='2001:db8::2')
                if variant=='D07-UNICODE': fixture.changed['application']=inputs['unicode']
                if variant=='D07-HTML-SCRIPT-AS-TEXT': fixture.changed['decision_reason']=inputs['html']
                if variant=='D07-QUALITATIVE-CONFIDENCE': fixture.changed['inspection']=inspect_high()
                if variant=='D07-NUMERIC-CONFIDENCE-NO-INVENTED-RISK':
                    fixture.changed['application_confidence']=0.42; fixture.changed.pop('risk_score'); fixture.changed.pop('risk_available')
                refresh(); drawer=open_detail(); text=drawer.inner_text()
                if variant=='D07-IPV6': check('IPv6 and port are bracketed unambiguously','[2001:db8::1]:45000' in text and '[2001:db8::2]:443' in text,text)
                elif variant=='D07-UNICODE': check('Unicode name preserved exactly',inputs['unicode'] in text,text)
                elif variant=='D07-HTML-SCRIPT-AS-TEXT':
                    check('HTML/script source is displayed as text',inputs['html'] in text,text)
                    check('HTML/script not executed and no injected elements',page.evaluate('window.__ui_fixture_probe === undefined') and drawer.locator('script,img').count()==0)
                elif variant=='D07-UTC-TO-UTC7-TIMESTAMP':
                    check('UTC timestamp crosses into correct UTC+7 day/time',bool(re.search(r'0?6:30:00',text)) and bool(re.search(r'0?3/12/26',text)),text)
                elif variant=='D07-QUALITATIVE-CONFIDENCE':
                    badge=drawer.locator('[title*="HIGH"]').first; expect(badge).to_be_visible(); badge.hover()
                    check('HIGH stays qualitative in UI tooltip','HIGH' in badge.get_attribute('title') and '90%' not in text,badge.get_attribute('title'))
                else:
                    check('Real numeric application confidence remains discoverable',bool(re.search(r'42\s*%|0[.,]42',text)),text)
                    check('Confidence does not invent risk',drawer.locator('.risk-orb strong').inner_text()=='—',drawer.locator('.risk-orb strong').inner_text())
        else:
            step('Thiết lập request trễ có kiểm soát; chỉ dùng nhãn dữ liệu A/B')
            if variant=='D08-CLOSED-DETAIL-LATE-RESPONSE':
                fixture.phase='control'
                control_drawer=open_detail('DETAIL_B')
                check('Positive detail B opens successfully','DETAIL_B' in control_drawer.inner_text())
                control_drawer.get_by_role('button',name='Đóng',exact=True).click()
                expect(page.locator('aside[aria-label="Chi tiết session"]')).to_have_count(0)
                fixture.hold='detail'
                page.locator('tr.clickable-row').filter(has_text='DETAIL_A').get_by_title('Xem chi tiết session',exact=True).click()
                check('Detail A held before closing',wait_for(lambda:'detail' in fixture.pending))
                drawer=page.locator('aside[aria-label="Chi tiết session"]')
                expect(drawer).to_be_visible()
                step('Bấm Đóng drawer trong khi request detail A còn giữ; sau đó thả A')
                drawer.get_by_role('button',name='Đóng',exact=True).click()
                check('Close action hides drawer before response',drawer.count()==0)
                page.screenshot(path=directory/'02-closed-before-release.png',full_page=True)
                fixture.hold=None; fixture.release('detail'); pump()
                check('Late response cannot reopen closed drawer',drawer.count()==0,drawer.inner_text() if drawer.count() else 'drawer absent')
            elif variant.endswith('DETAIL-A-AFTER-B'):
                fixture.phase='control'; fixture.hold='detail'
                page.locator('tr.clickable-row').filter(has_text='DETAIL_A').get_by_title('Xem chi tiết session',exact=True).click()
                check('Detail A request held',wait_for(lambda:'detail' in fixture.pending))
                # Keyboard navigation is a real user path; never click through the overlay.
                found=False
                for _ in range(20):
                    page.keyboard.press('Tab')
                    found=page.evaluate("() => document.activeElement?.textContent === 'Chi tiết' && document.activeElement?.closest('tr')?.textContent.includes('DETAIL_B')")
                    if found: break
                check('Keyboard can select detail B while A pending',found)
                if found:
                    page.keyboard.press('Enter'); drawer=page.locator('aside[aria-label="Chi tiết session"]')
                    expect(drawer.locator('.drawer-loading')).to_have_count(0); expect(drawer).to_contain_text('DETAIL_B')
                    check('Positive control B detail displayed before A release','DETAIL_B' in drawer.inner_text())
                    fixture.hold=None; fixture.release('detail'); pump()
                    check('Late A does not overwrite selected B','DETAIL_B' in drawer.inner_text() and 'DETAIL_A' not in drawer.inner_text(),drawer.inner_text())
                else:
                    result['unrun_assertion']='A-after-B ordering could not be established via ordinary controls'
            elif variant.endswith('OLD-FILTER'):
                select=page.get_by_label('Lọc loại kết nối',exact=True); select.select_option('IN'); pump(); refresh()
                expect(table()).to_contain_text('DATA_A'); check('Positive IN control visible','DATA_A' in table().inner_text())
                fixture.hold='filter'; select.select_option('FORWARD'); check('Old FORWARD response held',wait_for(lambda:'list' in fixture.pending))
                select.select_option('IN'); pump(); fixture.hold=None; fixture.release('list'); pump()
                check('Latest filter remains IN',select.input_value()=='IN')
                check('Late old filter response cannot replace IN data','DATA_A' in table().inner_text() and 'OLD_FORWARD' not in table().inner_text(),table().inner_text())
            else:
                fixture.hold='credential'; page.get_by_role('button',name='Làm mới',exact=True).click()
                check('A request held before credential change',wait_for(lambda:'list' in fixture.pending))
                if variant.endswith('LOGOUT'):
                    page.locator('.access-card').click(); page.locator('.access-modal').get_by_role('button',name='Xóa token và đăng xuất',exact=True).click()
                    page.locator('.access-modal .modal-header button').click(); step('Đăng xuất qua UI trong khi request A còn giữ')
                else: token('B'); step('Đổi sang credential B trước khi trả response A')
                fixture.hold=None; fixture.release('list'); pump()
                after=table().inner_text(); check('Late A is not shown after credential boundary','LATE_A' not in after and 'INITIAL_A' not in after,after)
                page.screenshot(path=directory/'02-after-late-response.png',full_page=True)
                refresh()
                if variant.endswith('LOGOUT'):
                    check('After logout protected data remains absent','LATE_A' not in table().inner_text() and 'INITIAL_A' not in table().inner_text(),table().inner_text())
                else:
                    expect(table()).to_contain_text('DATA_B'); check('Positive B control works after refresh','DATA_B' in table().inner_text())
            check('Loading bounded after controlled release',wait_for(lambda:page.locator('.drawer-loading').count()==0 and page.get_by_role('button',name='Làm mới',exact=True).is_enabled(),3))
        check('No browser runtime exception',not errors,errors)
        check('No unknown/external network request',not fixture.violations,fixture.violations)
        result['status']='PASS' if all(item['passed'] for item in result['assertions']) and 'unrun_assertion' not in result else 'FAIL'
    except Exception as error:
        result['status']='ERROR'; result['error']=fixture.clean(str(error))
    finally:
        try:
            page.screenshot(path=directory/'03-result.png',full_page=True)
            (directory/'visible-body.txt').write_bytes(fixture.clean(page.locator('body').inner_text()).encode('utf-8'))
            handles.capture(browser,variant+'-before-close')
        except Exception as error: result['capture_error']=type(error).__name__
        for key in list(fixture.pending):
            try: fixture.pending.pop(key)[0].abort('aborted')
            except Exception: pass
        fixture.save(); context.close(); result.update(finished_at=stamp(),page_errors=errors,console=console,context_closed=True)
        write(directory/'result.json',result)
        observed='# Bước đã quan sát\n\nNguồn: result.json; biên soạn sau run.\n\n'+''.join(f"{i+1}. `{step['at']}` — {step['action']}\n" for i,step in enumerate(result['steps']))
        observed+='\nKết quả: '+result['status']+'\n\n'+''.join(f"- {'PASS' if a['passed'] else 'FAIL'}: {a['name']}\n" for a in result['assertions'])
        (directory/'steps-observed.md').write_bytes(observed.encode('utf-8'))
        print(json.dumps({'variant':variant,'status':result['status'],'failed':[a['name'] for a in result['assertions'] if not a['passed']]},ensure_ascii=True),flush=True)
    return result

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--output',type=Path,required=True); parser.add_argument('--frozen-run',type=Path,required=True)
    parser.add_argument('--playwright-library',type=Path,required=True); parser.add_argument('--inputs',type=Path,default=Path(__file__).with_name('data_fixture_inputs.json'))
    parser.add_argument('--variants',nargs='*'); parser.add_argument('--task-id',default='UI-DATA-003'); args=parser.parse_args()
    assert not args.output.exists(),'Use a new attempt directory'
    args.output.mkdir(parents=True); started=stamp(); inputs=json.loads(args.inputs.read_text(encoding='utf-8-sig'))
    variants=args.variants or inputs['variants']; manifest=args.frozen_run/'frontend-manifest.json'
    assert sha(manifest)==inputs['frontend_manifest_sha256']
    for name,expected in json.loads(manifest.read_text(encoding='utf-8')).items(): assert sha(args.frozen_run/'frontend'/name)==expected
    shutil.copyfile(__file__,args.output/'harness-executed.py'); shutil.copyfile(args.inputs,args.output/'inputs-executed.json')
    write(args.output/'preflight.json',{'task_id':args.task_id,'at':started,'frontend_manifest_sha256':sha(manifest),'harness_sha256':sha(__file__),
      'inputs_sha256':sha(args.inputs),'helper_sha256':sha(args.frozen_run/'harness-executed.py'),'frozen_run':str(args.frozen_run),'free_disk_bytes':shutil.disk_usage(args.output).free,
      'planned_variants':variants,'build_performed':False,'network':'all page HTTP and WS fulfilled/mock or denied','timezone':'Asia/Bangkok'})
    for variant in variants:
        directory=args.output/variant; directory.mkdir()
        planned=directory/'steps-planned.md'
        description=inputs['plans'][variant]
        planned.write_bytes((f'# {variant}: kế hoạch trước run\n\nLập lúc {stamp()}, trước khi launch browser. Nguồn spec D03/D07/D08 và ledger đã pin.\n\n'+description+'\n\nPositive control: dữ liệu tốt phải nhìn thấy trước khi nạp biến thể. Chỉ FIXTURE; giữ ảnh/assertions thất bại. Cleanup exact browser/renderer/driver handles.\n').encode('utf-8'))
    base=load_helper(args.frozen_run/'harness-executed.py'); Fixture=make_fixture_class(base)
    seed=json.loads((args.frozen_run/'seed.json').read_text(encoding='utf-8'))
    sys.path.insert(0,str(args.playwright_library)); from playwright.sync_api import sync_playwright,expect
    handles=base.WindowsProcessHandles(); results=[]; cleanup={}; error=None
    try:
        with sync_playwright() as playwright:
            driver_pid=playwright._impl_obj._connection._transport._proc.pid
            handle=handles.kernel.OpenProcess(0x00100000|0x1000,False,driver_pid)
            handles.processes.append({'pid':driver_pid,'type':'playwright-driver','observed_at':stamp(),'handle':handle})
            browser=playwright.chromium.launch(executable_path='C:/Program Files/Google/Chrome/Application/chrome.exe',headless=True,
              args=['--disable-background-networking','--disable-component-update','--disable-sync'])
            try:
                write(args.output/'browser.json',{'version':browser.version,'chrome_sha256':sha('C:/Program Files/Google/Chrome/Application/chrome.exe')})
                handles.capture(browser,'browser-start')
                for variant in variants:
                    results.append(run_variant(base,browser,handles,args.frozen_run/'frontend',seed,inputs,variant,args.output,expect,Fixture))
            finally:
                browser.close(); cleanup['browser_disconnected']=not browser.is_connected()
        cleanup['playwright_exited']=True
    except Exception as exc: error=str(exc)
    finally:
        cleanup['processes']=handles.finish(); cleanup['finished_at']=stamp(); write(args.output/'cleanup.json',cleanup)
        summary={'task_id':args.task_id,'started_at':started,'finished_at':stamp(),'mode':'FIXTURE','live_result':'NOT_RUN','error':error,
          'variants':[{'id':r['id'],'status':r['status']} for r in results],'not_run':[v for v in variants if v not in [r['id'] for r in results]]}
        write(args.output/'summary.json',summary); print(json.dumps(summary,ensure_ascii=True),flush=True)
    return 1 if error or any(r['status']!='PASS' for r in results) else 0

if __name__=='__main__': raise SystemExit(main())
