"""Panel shell guards run in node: session end, 401/403 handling, writes that
survive a refresh, forms that survive the timed refresh, late answers for a
record that is no longer open, and buttons a role can never use."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from browser import install_browser

STATIC = Path(__file__).resolve().parents[1] / 'static'
NODE = shutil.which('node')

# Real functions are cut out of app.js by name (a top-level function ends at the
# first line where the text parses) and run against stubs.
HARNESS = r"""
const fs=require('fs'),vm=require('vm');
const lines=fs.readFileSync(process.argv[2],'utf8').split('\n');
function grab(start){
 const i=lines.findIndex(l=>l.startsWith(start));if(i<0)throw Error('missing '+start);
 for(let j=i+1;j<=lines.length;j++){const text=lines.slice(i,j).join('\n');try{new vm.Script(text);return text}catch(e){}}
 throw Error('unparsable '+start);
}
const names=n=>['async function '+n+'(','function '+n+'('].find(p=>lines.some(l=>l.startsWith(p)))||n;
const log=[];const calls=[];let reply=()=>({status:200,body:{}});
const res=r=>({ok:r.status<400,status:r.status,json:async()=>r.body,clone(){return res(r)}});
const el={};
const c={console,log,Error,Promise,encodeURIComponent,decodeURIComponent,setTimeout:(f,ms)=>{log.push('timer');return 1},clearTimeout(){},
 navigator:{onLine:true},AbortController,Set,Math,Array,Object,Number,String,Boolean,
 t:(x,p)=>x,errors:{401:'EXPIRED',403:'FORBIDDEN',409:'CONFLICT'},
 document:{cookie:'control_csrf=old',activeElement:null,querySelector:()=>null,addEventListener(){}},
 history:{state:null,replaceState(s){c.history.state=s}},location:{reload(){log.push('reload')},hash:''},
 tell:(m,e)=>log.push('tell:'+m),fetch:(path,o={})=>{calls.push({path,method:o.method||'GET',signal:o.signal,csrf:(o.headers||{})['X-CSRF-Token']});
  return new Promise((ok,bad)=>{if(o.signal){const stop=()=>bad(Object.assign(Error('aborted'),{name:'AbortError'}));if(o.signal.aborted)return stop();o.signal.addEventListener('abort',stop)}
   Promise.resolve(reply(path,o)).then(r=>ok(res(r)),bad)})},
 mfaExpired(){log.push('mfaExpired')},uiDestroyPage(){},sessionChannel:{postMessage(){log.push('broadcast')}}};
vm.createContext(c);
vm.runInContext(`var me={id:'u1',role:'superadmin'},mfaStage='',mfaUser='',mfaRecovery=false,recoveryCodes=null,csrf='old',controller=new AbortController(),epoch=0,poll=null,
 tab='dashboard',sites=[],jobs=[],users=[],backups=null,health=null,brandFetchedAt=0,uiAdminDataAt=0,backupError='',healthError='',waf=null,wafError='',soak=null,soakError='',admin2fa=null,twofa=null,newSiteOpen=false,
 uiLive={timer:1},uiPageInstance=null,UI_ADMIN_DATA_TABS=[],sessionProbe=null,root={contains:()=>true},KatmanSiteType={has:()=>true};`,c);
const use=(...n)=>n.forEach(x=>vm.runInContext(grab(names(x)),c));
const tick=async(n=8)=>{for(let i=0;i<n;i++)await new Promise(r=>setImmediate(r))};
const run=x=>vm.runInContext(x,c);
use('csrfRenew','sessionAlive','patient','apiRequest','leaveSession','takeNotice','sessionChanged','sessionRecheck','clearSession');
vm.runInContext(grab('const csrfCookie').replace('const csrfCookie','var csrfCookie'),c);
c.api=(...a)=>c.apiRequest(...a);
const fail=p=>p.then(()=>'ok',e=>e.message);
(async()=>{const out={};
 SCENARIO
 console.log(JSON.stringify(out));
})().catch(e=>{console.error(e);process.exit(1)});
"""


def run_js(tmp_path, scenario):
    if not NODE:
        pytest.skip('node is not installed')
    path = tmp_path / 'harness.js'
    path.write_text(HARNESS.replace('SCENARIO', scenario), encoding='utf-8')
    done = subprocess.run([NODE, str(path), str(STATIC / 'app.js')], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_wrong_code_keeps_the_session_and_expiry_ends_it(tmp_path):
    out = run_js(tmp_path, r"""
 reply=p=>({status:p==='/auth/me'?200:401,body:{detail:'Invalid authentication'}});
 out.wrong=await fail(c.api('/auth/password','POST',{}));out.wrongLog=log.splice(0);out.stillIn=Boolean(run('me'));
 reply=p=>{if(p==='/auth/me')throw Error('offline');return {status:401,body:{}}};
 out.offline=await fail(c.api('/auth/password','POST',{}));out.offlineLog=log.splice(0);
 reply=()=>({status:401,body:{}});
 out.expired=await Promise.all([fail(c.api('/sites')),fail(c.api('/jobs'))]);out.expiredLog=log.splice(0);out.notice=c.history.state;out.me=run('me');
 c.takeNotice();out.shown=log.splice(0);c.takeNotice();out.once=log.splice(0);
 calls.length=0;out.login=await fail(c.api('/browser/login','POST',{}));out.loginCalls=calls.map(x=>x.path);out.loginLog=log.splice(0);
""")
    assert out['wrong'].startswith('Parola veya doğrulama kodu hatalı')
    assert out['wrongLog'] == [] and out['stillIn']
    assert out['offlineLog'] == []
    assert out['expired'] == ['EXPIRED', 'EXPIRED'] and out['me'] is None
    # One reload for parallel 401s, and the login page still says why.
    assert out['expiredLog'].count('reload') == 1
    assert out['notice'] == {'notice': 'EXPIRED'}
    assert out['shown'] == ['tell:EXPIRED'] and out['once'] == []
    # A failed login neither probes nor reloads: same answer for every account.
    assert out['loginCalls'] == ['/browser/login'] and out['loginLog'] == []


def test_second_step_typo_keeps_the_code_form(tmp_path):
    out = run_js(tmp_path, r"""
 run("me=null;mfaStage='pending'");
 reply=p=>({status:p==='/auth/2fa/status'?200:401,body:{detail:'Verification failed'}});
 out.typo=await fail(c.api('/browser/2fa/verify','POST',{}));out.typoLog=log.splice(0);
 reply=()=>({status:401,body:{}});
 out.gone=await fail(c.api('/browser/2fa/verify','POST',{}));out.goneLog=log.splice(0);
""")
    assert out['typo'].startswith('Parola veya doğrulama kodu hatalı') and out['typoLog'] == []
    assert out['gone'] == 'EXPIRED' and out['goneLog'] == ['mfaExpired']


def test_other_tab_changing_the_account_reloads_this_one(tmp_path):
    out = run_js(tmp_path, r"""
 reply=()=>({status:200,body:{id:'u1'}});await c.sessionRecheck();out.same=log.splice(0);
 reply=()=>({status:200,body:{id:'u2'}});await c.sessionRecheck();out.other=log.splice(0);
""")
    assert out['same'] == []
    assert 'reload' in out['other']


def test_sign_out_reloads_the_page_everywhere():
    app = (STATIC / 'app.js').read_text(encoding='utf-8')
    assert "'/browser/logout','POST');uiClearHash();clearSession();location.reload()" in app
    profile = (STATIC / 'views' / 'profile.js').read_text(encoding='utf-8')
    assert 'uiClearHash(); clearSession(); location.reload();' in profile
    assert 'clearSession();await start()' not in app


def test_refresh_aborts_reads_but_never_writes(tmp_path):
    out = run_js(tmp_path, r"""
 let release;const gate=new Promise(r=>release=r);
 reply=async()=>{await gate;return {status:200,body:{password:'once'}}};
 const write=c.api('/sites/1/databases','POST',{}),read=fail(c.api('/sites'));
 run('controller').abort();release();
 out.write=await write;out.read=await read;
""")
    assert out['write'] == {'password': 'once'}
    assert out['read'] == 'aborted'


def test_expired_csrf_cookie_is_renewed_once(tmp_path):
    out = run_js(tmp_path, r"""
 run('me=null');const bad={status:403,body:{detail:'Browser request verification failed'}};
 reply=(p,o)=>{if(p==='/browser/session'){c.document.cookie='control_csrf=new';return {status:200,body:{}}}return o.headers['X-CSRF-Token']==='new'?{status:200,body:{user:1}}:bad};
 out.login=await c.api('/browser/login','POST',{});out.calls=calls.splice(0).map(x=>x.path);
 reply=p=>p==='/browser/session'?{status:200,body:{}}:bad;
 out.refused=await fail(c.api('/browser/login','POST',{}));out.refusedCalls=calls.splice(0).length;
 reply=()=>({status:403,body:{detail:'Superadmin required'}});
 out.role=await fail(c.api('/jobs','POST',{}));out.roleCalls=calls.splice(0).length;
""")
    assert out['login'] == {'user': 1}
    assert out['calls'] == ['/browser/login', '/browser/session', '/browser/login']
    assert out['refusedCalls'] == 2 and out['refused'].startswith('FORBIDDEN')
    assert out['roleCalls'] == 1


def test_login_extends_the_csrf_cookie_without_changing_it():
    class Login(BaseModel):
        username: str

    app = FastAPI()
    install_browser(app, None, lambda body, request: {'user': {}, 'access_token': 'x' * 40},
                    None, None, Login)
    with TestClient(app, base_url='http://127.0.0.1:18880') as client:
        token = 'a' * 43
        client.cookies.set('control_csrf', token)
        headers = {'Origin': 'http://127.0.0.1:18880', 'X-CSRF-Token': token}
        done = client.post('/browser/login', json={'username': 'a'}, headers=headers)
        cookies = done.headers.get_list('set-cookie')
        csrf = [c for c in cookies if c.startswith('control_csrf=')]
        assert len(csrf) == 1 and token in csrf[0] and 'Max-Age=28800' in csrf[0]
        assert client.post('/browser/login', json={'username': 'a'},
                           headers={**headers, 'X-CSRF-Token': 'b' * 43}).status_code == 403


LOAD = r"""
 let editing=false;const paints=[];
 Object.assign(c,{shell(){paints.push('shell')},render(){paints.push('render')},uiHoldRender:()=>false,uiInUse:()=>editing,uiRefreshChrome(){},brandLoad(){},uiLiveApply(){},uiLiveSchedule(){}});
 use('load');
 reply=p=>({status:200,body:{sites:[p],jobs:[],users:[]}});
"""


def test_timed_refresh_leaves_a_form_being_edited_alone(tmp_path):
    out = run_js(tmp_path, LOAD + r"""
 editing=true;await c.load({poll:true});out.held=paints.splice(0);out.sites=run('sites').length;out.rearmed=log.splice(0);
 reply=()=>({status:500,body:{}});await c.load({poll:true});out.failed=paints.splice(0);out.failedTimer=log.splice(0);
 reply=p=>({status:200,body:{sites:[p],jobs:[],users:[]}});
 await c.load();out.asked=paints.splice(0);
 editing=false;await c.load({poll:true});out.idle=paints.splice(0);
""")
    assert out['held'] == [] and out['sites'] == 1 and 'timer' in out['rearmed']
    assert out['failed'] == [] and 'timer' in out['failedTimer']
    assert out['asked'] == ['shell', 'render'] and out['idle'] == ['shell', 'render']


def test_editing_means_focus_or_an_unsaved_change(tmp_path):
    out = run_js(tmp_path, r"""
 run('var uiTouched=new Set()');use('uiFieldDirty','uiEditing');
 const f=(o)=>Object.assign({tagName:'INPUT',type:'text',value:'',defaultValue:'',isConnected:true},o);
 const only=o=>{run('uiTouched.clear()');run('uiTouched').add(f(o));return c.uiEditing()};
 out.idle=c.uiEditing();out.typed=only({value:'x'});out.same=only({value:'x',defaultValue:'x'});out.gone=only({value:'x',isConnected:false});
 out.search=only({type:'search',value:'x'});out.box=only({type:'checkbox',checked:true,defaultChecked:false});
 const opts=[{defaultSelected:false},{defaultSelected:true}];
 out.sel=only({tagName:'SELECT',type:'select-one',options:opts,selectedIndex:0});out.selSame=only({tagName:'SELECT',type:'select-one',options:opts,selectedIndex:1});
 run('uiTouched.clear()');c.document.activeElement=f({});out.focus=c.uiEditing();
""")
    assert out == {'idle': False, 'typed': True, 'same': False, 'gone': False, 'search': False,
                   'box': True, 'sel': True, 'selSame': False, 'focus': True}


def test_an_open_tool_of_a_domain_is_in_use(tmp_path):
    out = run_js(tmp_path, r"""
 run("var domDetail='X',domTabInstance={}");let host={};Object.assign(c,{uiEditing:()=>false});c.document.querySelector=()=>host;use('uiInUse');
 run("tab='domains'");out.open=c.uiInUse();host=null;out.gone=c.uiInUse();host={};
 run("domTabInstance=null");out.dash=c.uiInUse();run("domTabInstance={};tab='jobs'");out.elsewhere=c.uiInUse();
""")
    assert out == {'open': True, 'gone': False, 'dash': False, 'elsewhere': False}


def test_pages_wait_while_the_panel_restarts(tmp_path):
    out = run_js(tmp_path, r"""
 const said=[];Object.assign(c,{Response,DOMException,t:x=>x,tell:x=>said.push(x),setTimeout:(f)=>f()});run('var panelAwayAt=0');
 run("var panelAway=r=>r.status===503&&/^text\\/html/i.test(r.headers.get('content-type')||'')");use('throughRestart');
 let n=0;const away=()=>new Response('<h1>',{status:503,headers:{'Content-Type':'text/html'}}),up=()=>new Response('{}',{status:200});
 const send=()=>++n<4?away():up();
 out.read=[(await c.throughRestart(send,'GET')).status,n,said.length];
 n=0;const w=await c.throughRestart(send,'POST');out.write=[w.status,n,(await w.json()).detail.slice(0,5)];
 n=0;out.own=[(await c.throughRestart(()=>{n++;return new Response('{"detail":"x"}',{status:503,headers:{'Content-Type':'application/json'}})},'GET')).status,n];
""")
    assert out == {'read': [200, 4, 1], 'write': [503, 1, 'Panel'], 'own': [503, 1]}


RECORDS = r"""
 run(`var subDetail=null,subDetailData=null,subDetailError='',subDetailLoading='',subDetailSeq=0,subDomains=null,subDomainsFor=null,subDomainsLoading='',
  domDetail=null,domDetailData=null,domDetailError='',domDetailLoading='',domDetailSeq=0,domSubData=null,domRow=null,domFrom=null,domTab='',domList=null,domLoaded=false,domLoading=false,domError='',domListSeq=0,subList=[],uiCounts=null`);
 Object.assign(c,{uiPaintSubDetail(){},uiPaintDomDetail(){},uiPaintDomains(){log.push('list')},uiRefreshChrome(){},uiDomPoll(){},uiArr:(d,k)=>d[k]||[]});
 use('uiGetCurrent','uiLoadSubDetail','uiLoadSubDomains','uiOpenDomain','uiLoadDomains');
 const gates={};const hold=p=>new Promise(r=>{(gates[p]=gates[p]||[]).push(()=>r({status:200,body:{id:p.split('/')[2],hostname:p,domains:[{id:p}]}}))});
 const go=p=>gates[p].splice(0).forEach(f=>f());
 reply=hold;
"""


def test_late_answer_never_replaces_the_open_record(tmp_path):
    out = run_js(tmp_path, RECORDS + r"""
 run("tab='subscriptions';subDetail='A'");c.uiLoadSubDetail('A');c.uiLoadSubDomains('A');await tick();
 run("subDetail='B';subDetailData=null");c.uiLoadSubDetail('B');c.uiLoadSubDomains('B');await tick();
 go('/subscriptions/B');go('/subscriptions/B/domains');await tick();go('/subscriptions/A');go('/subscriptions/A/domains');await tick();
 out.sub=run('subDetailData').id;out.domainsFor=run('subDomainsFor');out.loading=run('[subDetailLoading,subDomainsLoading]');
 run("tab='domains'");c.uiOpenDomain('X');await tick();c.uiOpenDomain('Y');await tick();
 go('/domains/Y');await tick();go('/domains/X');await tick();
 out.dom=run('domDetailData').id;
""")
    assert out['sub'] == 'B' and out['domainsFor'] == 'B' and out['dom'] == 'Y'
    assert out['loading'] == ['', '']


def test_read_aborted_by_refresh_is_asked_again(tmp_path):
    out = run_js(tmp_path, RECORDS + r"""
 run("tab='subscriptions';subDetail='A'");c.uiLoadSubDetail('A');await tick();
 run('controller.abort();controller=new AbortController()');await tick();go('/subscriptions/A');await tick();
 out.id=run('subDetailData').id;out.error=run('subDetailError');
""")
    assert out == {'id': 'A', 'error': ''}


def test_domain_list_is_reloaded_after_suspend(tmp_path):
    out = run_js(tmp_path, RECORDS + r"""
 const lists=[];Object.assign(c,{uiFetchDomains:()=>new Promise(r=>lists.push(r)),uiOpenModal:o=>c.modal=o,uiCloseModal(){},uiRich:x=>x,esc:x=>x});
 use('uiDomStatusDialog');reply=()=>({status:200,body:{}});
 run("tab='domains';domLoaded=true;domList=[{id:'d',status:'active'}]");
 c.uiLoadDomains(true);c.uiDomStatusDialog('d','h','active');
 await c.modal.onAction('go',null,{});await tick();
 lists[1]([{id:'d',status:'suspended'}]);await tick();lists[0]([{id:'d',status:'active'}]);await tick();
 out.status=run('domList')[0].status;out.error=run('subDetailError');out.paths=calls.map(x=>x.path);
 run("tab='subscriptions';subDetail='S'");await c.modal.onAction('go',null,{});out.stale=run('domLoaded');
""")
    assert out['status'] == 'suspended' and out['stale'] is False
    assert out['paths'] == ['/domains/d/suspend'] and out['error'] == ''


def test_buttons_follow_the_api_roles(tmp_path):
    out = run_js(tmp_path, r"""
 Object.assign(c,{uiPageHead:(a,b,d,x)=>x,esc:x=>x,uiText:(a,b)=>a||b||'',uiDomainSsl:()=>({}),uiSubNameById:()=>'',uiDomainRuntime:()=>'',UI_DOMAIN_KINDS:{},window:{},
  uiDomPanoHtml:()=>'',uiDomainStateBanner:()=>'',uiPill:()=>'',date:()=>'',icon:()=>'',uiDomToolTitle:()=>'',uiDomStatusDialog(){},uiGo(){}});
 run("var domDetail='d',domDetailError='',domDetailData={id:'d',kind:'addon',site_id:'s',hostname:'h'},domTab='dash'");
 use('uiDomainDetailHtml','uiDomMenuItems');
 for(const role of ['superadmin','reseller','customer']){run('me.role='+JSON.stringify(role));const h=c.uiDomainDetailHtml();
  out[role]=[h.includes('"promote"'),h.includes('"delete"'),c.uiDomMenuItems({dataset:{domMenu:'d'}}).some(x=>x.label==='Askıya al')]}
""")
    assert out == {'superadmin': [True, True, True], 'reseller': [False, True, True],
                   'customer': [False, False, False]}
    customers = (STATIC / 'views' / 'customers.js').read_text(encoding='utf-8')
    block = customers.split('function rowItems', 1)[1].split('function rowAction', 1)[0]
    assert "if (admin) {" in block and "me.role !== 'customer'" not in block


def test_a_read_waits_for_the_web_server_and_a_write_is_sent_once(tmp_path):
    out = run_js(tmp_path, r"""
 c.setTimeout=f=>{log.push('timer');setImmediate(f);return 1};
 let down=2;reply=()=>{if(down-->0)throw Error('down');return {status:200,body:{ok:1}}};
 out.read=await fail(c.api('/sites'));out.reads=calls.splice(0).length;
 down=99;out.dead=await fail(c.api('/sites'));out.deadCalls=calls.splice(0).length;
 out.write=await fail(c.api('/sites/x/start','POST',{}));out.writes=calls.splice(0).length;
 c.navigator.onLine=false;out.offline=await fail(c.api('/sites'));out.offlineCalls=calls.splice(0).length;
""")
    assert out['read'] == 'ok' and out['reads'] == 3
    assert out['dead'].startswith('Sunucuya') and out['deadCalls'] == 5
    assert out['write'].startswith('Sunucuya') and out['writes'] == 1
    assert out['offlineCalls'] == 1
