'use strict';
const root=document.querySelector('#root');
let me=null,tab='dashboard',sites=[],jobs=[],users=[],backups=null,backupError='',health=null,healthError='',waf=null,wafError='',setup=false,csrf='',poll=null,controller=null,epoch=0,dbOpen=null,dbData=null,dbSecret=null,dbDelete=null,dbRotate=null,recon=null,reconOffset=0,reconBusy=false,reconError='',soak=null,soakError='',hostingData=null,hostingError='',hostingPending=null,hostingSecret=null,hostingDns=null,twofa=null,twofaError='',mfaStage='',mfaUser='',mfaRecovery=false,recoveryCodes=null,auditData=null,auditError='',auditPage=1,auditBusy=false,admin2fa=null,auditFilters={};
const roles={superadmin:N_('Sistem yöneticisi'),reseller:N_('Bayi'),customer:N_('Müşteri')};
const names=uiLazyT({overview:N_('Genel bakış'),sites:N_('Siteler'),users:N_('Kullanıcılar'),jobs:N_('İş geçmişi'),reconcile:N_('Tutarlılık raporu')});names.backups=N_('Yedekler');names.databases=N_('Veritabanları');names.health=N_('Sağlık');names.waf=N_('Güvenlik duvarı');names.mail=N_('E-posta');names.security=N_('Güvenlik');names.audit=N_('Denetim kaydı');
const mfaPolicy=uiLazyT({off:N_('Kapalı'),optional:N_('İsteğe bağlı'),required:N_('Zorunlu')});
const auditSources=uiLazyT({auth:N_('Kimlik'),waf:'WAF',mail:N_('E-posta')});
const auditTypes=uiLazyT({'login_success':N_('Giriş başarılı'),'login_failed':N_('Giriş başarısız'),'login_blocked':N_('Giriş engellendi'),'login_mfa_pending':N_('İkinci adım bekleniyor'),'login_address_blocked':N_('İzinsiz adresten giriş engellendi'),'ssh_login':N_('SSH girişi'),'service_action':N_('Servis işlemi'),'ip_blocked':N_('Adres engellendi'),'ip_unblocked':N_('Adres engeli kaldırıldı'),'firewall_rule_added':N_('Güvenlik duvarı kuralı eklendi'),'firewall_rule_changed':N_('Güvenlik duvarı kuralı değişti'),'firewall_rule_removed':N_('Güvenlik duvarı kuralı silindi'),'firewall_rule_undone':N_('Güvenlik duvarı değişikliği geri alındı'),'panel_access_changed':N_('Giriş adresi kuralı değişti'),'site_command':N_('Site komutu'),'node_app':N_('Node.js uygulaması'),'python_app':N_('Python uygulaması'),'python_version':N_('Python sürümü'),'site_type':N_('Site türü değiştirildi'),'node_version':N_('Node.js sürümü'),'2fa_enabled':N_('İki adımlı doğrulama açıldı'),'2fa_setup_started':N_('Kurulum başladı'),'2fa_confirm_failed':N_('Kurulum kodu reddedildi'),'2fa_verify_success':N_('İkinci adım doğrulandı'),'2fa_verify_failed':N_('Doğrulama kodu reddedildi'),'2fa_replay_blocked':N_('Kod yeniden kullanımı engellendi'),'2fa_recovery_used':N_('Kurtarma kodu kullanıldı'),'2fa_recovery_failed':N_('Kurtarma kodu reddedildi'),'2fa_locked':N_('Hesap kilitlendi'),'2fa_throttled':N_('Hız sınırı'),'2fa_disabled':N_('İki adımlı doğrulama kapatıldı'),'2fa_disable_failed':N_('Kapatma doğrulaması başarısız'),'2fa_admin_reset':N_('Yönetici 2FA sıfırladı'),'auth_policy_changed':N_('2FA politikası değişti')});
const operations=uiLazyT({'configure-local-network':N_('Yerel DNS ve TLS'),'renew-local-network':N_('Yerel sertifika yenileme'),'deploy-release':N_('Proje dağıtımı'),'rollback-release':N_('Sürüm geri alma'),'provision-site':N_('Yeni site kurulumu'),'restart-node':N_('Node yeniden başlatma'),reconcile:N_('Demoları eşitleme'),deploy:N_('Demoları dağıtma'),'set-node-quota':N_('Node profili'),'create-database':N_('Veritabanı oluşturma'),'delete-database':N_('Veritabanı silme'),'rotate-database':N_('Veritabanı parolası yenileme'),'backup-run':N_('Yedek alma'),'verify-backup':N_('Yedek doğrulama'),'restore-site':N_('Site geri yükleme'),'restore-run':N_('Yedekten geri yükleme'),'restore-mailbox':N_('Posta kutusu geri yükleme'),'install-app':N_('Uygulama kurulumu'),'switch-site-type':N_('Site türü değişikliği'),'php-version':N_('PHP sürümü değişikliği')});
let newSiteOpen=false,newSiteRequest='';
const statuses=uiLazyT({pending_external:N_('Dış yapılandırma bekliyor'),pending:N_('Bekliyor'),provisioning:N_('Kuruluyor'),ready:N_('Hazır'),succeeded:N_('Tamamlandı'),failed:N_('Başarısız'),running:N_('Çalışıyor'),queued:N_('Sırada')});
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
/* Translated sentence with inline markup: esc() runs over the text, then each
   {key} is filled from html. Values in html are inserted as is, so they must be
   escaped by the caller; they are never scanned for placeholders again. */
const uiRich=(text,html)=>esc(text).replace(/\{([A-Za-z0-9_]+)\}/g,(m,k)=>Object.prototype.hasOwnProperty.call(html,k)?String(html[k]):m);
const date=v=>v?new Date(v).toLocaleString('tr-TR',{dateStyle:'short',timeStyle:'short'}):'—';
function tell(message,error=false){const n=document.querySelector('#notice');n.textContent=message;n.setAttribute('aria-live',error?'assertive':'polite');n.className=error?'error':'';clearTimeout(tell.timer);tell.timer=setTimeout(()=>n.textContent='',6500)}
/* Generic HTTP messages: N_() marks them for extraction, uiLazyT translates
   on every read so a later language switch is honoured. */
function uiLazyT(map){return new Proxy(map,{get:(o,k)=>typeof o[k]==='string'?t(o[k]):o[k]})}
const errors=uiLazyT({401:N_('Oturum bulunamadı veya süresi doldu. Yeniden giriş yapın.'),403:N_('Bu işlem için yetkiniz yok veya istek doğrulanamadı.'),404:N_('Kayıt bulunamadı veya erişiminiz yok.'),409:N_('İşlem mevcut durumla çakışıyor. Kullanıcı adı, kota ve çalışan işleri kontrol edin.'),422:N_('Alanları kontrol edin. Parola en az 12 karakter olmalı.'),429:N_('İstek sınırına ulaşıldı. Bir süre sonra tekrar deneyin.'),503:N_('Altyapı durumu alınamadı. Yönetici servisi kontrol etmeli.')});
const dbActive=['provisioning','ready','deleting','rotating'];
const dbStatuses=uiLazyT({provisioning:N_('Hazırlanıyor'),ready:N_('Hazır'),deleting:N_('Siliniyor'),rotating:N_('Parola yenileniyor'),failed:N_('Başarısız'),deleted:N_('Silindi')});
const DB_LIMIT=3;
const RECON_LIMIT=50;
const reconCategories=uiLazyT({missing_db:N_('Eksik veritabanı'),missing_user:N_('Eksik kullanıcı'),extra_db:N_('Kayıtsız veritabanı'),orphan_row:N_('Sahipsiz satır'),status_mismatch:N_('Durum uyuşmazlığı')});
const reconExtra=uiLazyT({inventory_error:N_('Envanter okunamadı')});
const wafFallback=uiLazyT({403:N_('WAF değişikliği için sistem yöneticisi veya siteyi yöneten bayi gerekir.'),409:N_('WAF işlemi mevcut durumla çakışıyor; modülü, site durumunu ve çalışan işleri kontrol edin.'),422:N_('Onay metni mod adıyla birebir eşleşmeli.'),503:N_('WAF yapılandırması uygulanamadı; değişiklik geri alındı.')});
const dumpPolicy=N_('30 gün / en yeni 10 dump saklanır');
const dbNameHint=N_('Veritabanı adı küçük harfle başlamalı; yalnızca a-z, 0-9 ve - içermeli ve 3-31 karakter olmalı.');
const dbErrorHints=[['Database limit reached',N_('Veritabanı sınırına ulaşıldı: site başına en fazla 3 veritabanı oluşturulabilir.')],["Wait for this site's current job",N_('Bu sitede çalışan bir iş var. Bitmesini bekleyip yeniden deneyin.')],['Database must be ready before rotating',N_('Parola yalnızca hazır durumdaki veritabanları için yenilenebilir; işlem bitmesini bekleyin.')],['Site must be ready before rotating',N_('Site hazır olduktan sonra veritabanı parolası yenilenebilir.')],['Database rotation is already in progress',N_('Bu veritabanı için parola yenileme zaten sürüyor.')],['Site must be ready',N_('Site hazır olduktan sonra veritabanı oluşturabilirsiniz.')],['^[a-z][a-z0-9-]{2,30}$',dbNameHint],['Confirmation must match',N_('Onay metni veritabanı adıyla birebir eşleşmeli.')],['provisioning to finish',N_('Veritabanı hâlâ hazırlanıyor. Bitmesini bekleyin.')],['already in use',N_('Bu ad veya hesap zaten kullanılıyor. Farklı bir ad deneyin.')]];
const dbFallback=uiLazyT({404:N_('Veritabanı bulunamadı veya erişiminiz yok.'),409:N_('İşlem mevcut durumla çakışıyor. Kota, ad ve çalışan işleri kontrol edin.'),422:N_('Veritabanı isteği doğrulanamadı. Adı ve onay alanını kontrol edin.')});
const dbMessage=(detail,status)=>{const text=typeof detail==='string'?detail:'';const hit=dbErrorHints.find(h=>text.includes(h[0]));return hit?t(hit[1]):dbFallback[status]||errors[status]||t('İşlem tamamlanamadı. Lütfen tekrar deneyin.')};
let uiLastButton=null,uiLastButtonAt=0;
document.addEventListener('click',e=>{const b=e.target&&e.target.closest?e.target.closest('button'):null;if(b){uiLastButton=b;uiLastButtonAt=Date.now()}},true);
/* Visible feedback: the button that started a write request spins until the
   request settles, so a slow helper never looks like a dead click. */
async function api(path,method='GET',body){
 const b=method!=='GET'&&uiLastButton&&uiLastButton.isConnected&&Date.now()-uiLastButtonAt<1500?uiLastButton:null;
 if(b){b.classList.add('is-busy');b.setAttribute('aria-busy','true')}
 try{const out=await apiRequest(path,method,body);if(method!=='GET'&&window.KatmanTasks)window.KatmanTasks.kick();return out}finally{if(b){b.classList.remove('is-busy');b.removeAttribute('aria-busy')}}
}
/* The CSRF cookie can run out in a tab that stays open. The server refuses such
   a request before any handler runs, so one retry with a fresh token is safe. */
const csrfCookie=()=>decodeURIComponent(document.cookie.split('; ').find(c=>c.startsWith('control_csrf='))?.split('=')[1]||'');
async function csrfRenew(r){const sent=csrf;const data=await r.clone().json().catch(()=>({}));if(data.detail!=='Browser request verification failed')return false;await fetch('/browser/session',{credentials:'same-origin'});csrf=csrfCookie();return Boolean(csrf)&&csrf!==sent}
/* 401 also answers a wrong password or 2FA code inside a valid session, so the
   session itself is asked before anyone is signed out. No answer is not an
   expired session. */
let sessionProbe=null;
function sessionAlive(){return sessionProbe||(sessionProbe=fetch(mfaStage?'/auth/2fa/status':'/auth/me',{credentials:'same-origin'}).then(r=>r.status!==401,()=>true).then(alive=>{sessionProbe=null;return alive}))}
/* While the panel itself restarts (update, server reboot) nginx answers with its
   HTML maintenance page. Every page of the panel, views/*.js too, waits here: a
   read is asked again until the panel is back, a write is refused in plain words
   because the panel may not have seen it. */
let panelAwayAt=0;
const panelAway=r=>r.status===503&&/^text\/html/i.test(r.headers.get('content-type')||'');
async function throughRestart(send,method,signal,pause=2000){const began=Date.now();for(;;){const asked=Date.now(),r=await send();if(!panelAway(r))return r;if(method!=='GET'||asked-began>90000||Date.now()-asked>20000)return new Response(JSON.stringify({detail:t('Panel şu an yenileniyor. Birkaç saniye sonra yeniden deneyin.')}),{status:503,headers:{'Content-Type':'application/json'}});if(Date.now()-panelAwayAt>90000){panelAwayAt=Date.now();tell(t('Panel yenileniyor; sayfa birazdan kendiliğinden açılacak.'))}await new Promise(done=>setTimeout(done,pause));if(signal&&signal.aborted)throw new DOMException('Aborted','AbortError')}}
if(typeof window!=='undefined'&&window.fetch){const plain=window.fetch.bind(window);window.fetch=(path,o)=>typeof path==='string'&&path.startsWith('/')?throughRestart(()=>plain(path,o),(o&&o.method||'GET').toUpperCase(),o&&o.signal):plain(path,o)}
/* Adding or removing a site restarts the web server for a few seconds: a read
   that got no answer is asked again before anyone sees an error. */
async function patient(send){for(let left=4;;left--){try{return await send()}catch(e){if(e.name==='AbortError'||!left||navigator.onLine===false)throw e;await new Promise(done=>setTimeout(done,1500))}}}
/* Refresh and navigation abort reads only: the answer to a write can carry a
   password that is shown once. */
async function apiRequest(path,method='GET',body){let r;const send=()=>fetch(path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body),signal:method==='GET'?controller?.signal:undefined});try{r=await (method==='GET'?patient(send):send());if(r.status===403&&method!=='GET'&&await csrfRenew(r))r=await send()}catch(e){if(e.name==='AbortError')throw e;throw Error(t('Sunucuya ulaşılamadı. Bağlantınızı kontrol edip yeniden deneyin.'))}if(!r.ok){if(r.status===401&&(me||mfaStage)){if(await sessionAlive())throw Error(method==='GET'?t('İşlem tamamlanamadı. Lütfen tekrar deneyin.'):t('Parola veya doğrulama kodu hatalı. Kontrol edip yeniden deneyin.'));if(mfaStage)mfaExpired();else if(me)leaveSession(errors[401]);throw Error(errors[401])}if(path==='/sites'&&method==='POST'){const data=await r.json().catch(()=>({}));throw Error(typeof data.detail==='string'?data.detail:errors[r.status])}if(/\/databases(\/|$)/.test(path)){const data=await r.json().catch(()=>({}));throw Error(dbMessage(data.detail,r.status))}if(/\/waf\/exceptions(\/|$)/.test(path)){const data=await r.json().catch(()=>({}));throw Error(typeof data.detail==='string'?data.detail:wafFallback[r.status]||errors[r.status]||t('WAF istisnası kaydedilemedi.'))}if(/\/waf(\/|$)/.test(path)){throw Error(wafFallback[r.status]||errors[r.status]||t('WAF işlemi tamamlanamadı.'))}if(/\/mail(\/|$)/.test(path)){const data=await r.json().catch(()=>({}));throw Error(typeof data.detail==='string'?data.detail:errors[r.status]||t('E-posta işlemi tamamlanamadı.'))}if(/\/php(\/|$)|\/storage(\/|$)/.test(path)){const data=await r.json().catch(()=>({}));throw Error(typeof data.detail==='string'?data.detail:errors[r.status]||t('PHP işlemi tamamlanamadı.'))}const detail=await r.json().then(d=>typeof d.detail==='string'?d.detail:'').catch(()=>'');/* A Turkish sentence is written for the reader; the general text is for English details. */if(detail&&(/[çğıöşüÇĞİÖŞÜ]/.test(detail)||/\/(node|python|dotnet|site-type)(-|\/|$|\?)/.test(path)))throw Error(detail);const base=r.status===422&&detail?t('Alanları kontrol edin.'):errors[r.status]||t('İşlem tamamlanamadı. Lütfen tekrar deneyin.');throw Error(detail&&detail!==base?base+' ('+detail+')':base)}return r.status===204?null:r.json()}
/* A session always ends with a page reload: it is the only step that also drops
   the state kept in views/*.js and answers still on their way. The message
   travels in history.state (web storage stays free of session data). */
function leaveSession(message){clearSession();try{history.replaceState({notice:message},'')}catch(e){}location.reload()}
function takeNotice(){const n=history.state&&history.state.notice;if(!n)return;try{history.replaceState(null,'')}catch(e){}tell(String(n),true)}
/* Other tabs share the cookie: when it now belongs to another account (or to
   nobody) they reload instead of mixing two users on one page. */
const sessionChannel=window.BroadcastChannel?new BroadcastChannel('clp_session'):null;
function sessionChanged(){if(sessionChannel)sessionChannel.postMessage(1)}
async function sessionRecheck(){if(!me)return;const id=me.id;let r;try{r=await fetch('/auth/me',{credentials:'same-origin'})}catch(e){return}if(!me)return;if(r.status===401){leaveSession(errors[401]);return}if(r.ok&&(await r.json()).id!==id&&me){clearSession();location.reload()}}
if(sessionChannel)sessionChannel.onmessage=sessionRecheck;
function clearSession(){sessionChanged();epoch++;uiAdminDataAt=0;backups=null;health=null;brandFetchedAt=0;clearTimeout(poll);controller?.abort();controller=null;uiDestroyPage();me=null;tab='dashboard';sites=[];jobs=[];users=[];mfaStage='';mfaUser='';mfaRecovery=false;recoveryCodes=null}
const icon=(name)=>{const paths={overview:'<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',sites:'<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01"/>',users:'<circle cx="9" cy="8" r="3"/><path d="M3 21v-3a6 6 0 0 1 12 0v3M16 5a3 3 0 0 1 0 6M21 21v-3a6 6 0 0 0-4-5.65"/>',jobs:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',backups:'<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',arrow:'<path d="M5 12h14m-5-5 5 5-5 5"/>',refresh:'<path d="M20 7v5h-5M4 17v-5h5M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',layers:'<path d="m12 3 10 5-10 5L2 8l10-5Zm-9 10 9 5 9-5M3 18l9 5 9-5"/>',mail:'<rect x="3" y="5" width="18" height="14" rx="3"/><path d="m3 7 9 6 9-6"/>',health:'<path d="M3 12h4l2-6 4 12 2-6h6"/>',waf:'<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6l-8-3Z"/><path d="m9 12 2 2 4-4"/>',search:'<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',bell:'<path d="M6 16V9a6 6 0 0 1 12 0v7l2 2H4l2-2Z"/><path d="M10 21h4"/>',chevron:'<path d="m9 6 6 6-6 6"/>',menu:'<path d="M4 7h16M4 12h16M4 17h16"/>',close:'<path d="M6 6l12 12M18 6 6 18"/>',plus:'<path d="M12 5v14M5 12h14"/>',domain:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',database:'<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',settings:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a8 8 0 0 0 0-6l-2 .4-1.4-1.4.4-2a8 8 0 0 0-6 0l.4 2L9.4 9.4l-2-.4a8 8 0 0 0 0 6l2-.4 1.4 1.4-.4 2a8 8 0 0 0 6 0l-.4-2 1.4-1.4 2 .4Z"/>',chart:'<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',puzzle:'<path d="M4 5h5a2 2 0 1 1 4 0h5v5a2 2 0 1 0 0 4v5h-5a2 2 0 1 1-4 0H4v-5a2 2 0 1 0 0-4V5Z"/>',user:'<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>',server:'<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',link:'<path d="M10 13a5 5 0 0 0 7 0l2-2a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-2 2a5 5 0 0 0 7 7l1-1"/>',cloud:'<path d="M7 18h10a4 4 0 0 0 .5-8 6 6 0 0 0-11.5 1.5A3.5 3.5 0 0 0 7 18Z"/>',plan:'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="3"/><path d="m7 9 3 3-3 3M13 15h4"/>',info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',network:'<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>',sliders:'<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',edit:'<path d="M4 20h4L19 9l-4-4L4 16v4ZM13 7l4 4"/>',folder:'<path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'};return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name]||paths.layers}</svg>`};
/* White-label brand application. The public /branding payload is cached in
 * localStorage with a version and re-read after login (a reseller user sees
 * their own brand, everyone else the global one). The server rejects markup,
 * so values are still escaped here and the logo URL is restricted to the
 * same-origin /ui/brand/<uuid> asset route. */
let shellBrand=null,brandFetchedAt=0,brandRequest=null;
const BRAND_CACHE='clp_brand',BRAND_CACHE_VERSION=1,BRAND_TTL=60000;
function uiEnvironmentLabel(){const h=String(location.hostname||'');return /(^localhost$|\.test$|\.localhost$|^127\.|^10\.|^192\.168\.)/.test(h)?t('Geliştirme ortamı'):t('Sunucu · {host}',{host:h})}
function brandDefaults(){return {name:'Codebool',primary_color:'#2472df',accent_color:'#2f8f74',logo_url:null,favicon_url:null,login_title:N_('Her şey yerli yerinde.'),login_subtitle:N_('Sitelerinize ve ekibinize açılan kişisel çalışma alanınıza giriş yapın.'),footer_text:'Codebool',support_email:null}}
function brandColor(v,fallback){return typeof v==='string'&&/^#[0-9a-fA-F]{6}$/.test(v)?v:fallback}
function brandSafeLogo(url){return typeof url==='string'&&/^\/ui\/brand\/[0-9a-fA-F-]{36}$/.test(url)?url:null}
function brandCached(){try{const raw=JSON.parse(localStorage.getItem(BRAND_CACHE)||'null');if(raw&&raw.v===BRAND_CACHE_VERSION&&raw.data)return raw.data}catch(e){}return null}
function brandSave(data){try{localStorage.setItem(BRAND_CACHE,JSON.stringify({v:BRAND_CACHE_VERSION,at:Date.now(),data}))}catch(e){}}
function brandApply(data){
 const base=brandDefaults(),b=Object.assign({},base,data||{});
 b.primary_color=brandColor(b.primary_color,base.primary_color);b.accent_color=brandColor(b.accent_color,base.accent_color);
 b.logo_url=brandSafeLogo(b.logo_url);b.favicon_url=brandSafeLogo(b.favicon_url);
 b.name=String(b.name||base.name).slice(0,60);b.login_title=String(b.login_title||base.login_title).slice(0,120);
 b.login_subtitle=String(b.login_subtitle===null||b.login_subtitle===undefined?base.login_subtitle:b.login_subtitle).slice(0,240);
 b.footer_text=String(b.footer_text||base.footer_text).slice(0,160);
 b.support_email=typeof b.support_email==='string'&&b.support_email?b.support_email.slice(0,254):null;
 shellBrand=b;
 const doc=document.documentElement;doc.style.setProperty('--brand-primary',b.primary_color);doc.style.setProperty('--brand-accent',b.accent_color);
 uiTitle();
 const href=b.favicon_url||b.logo_url||'/ui/codebool-icon.svg';let link=document.querySelector('link[rel="icon"]');
 if(!link){link=document.createElement('link');link.rel='icon';document.head.appendChild(link)}
 link.href=href;uiIconPlay(href==='/ui/codebool-icon.svg'?link:null);
 return b;
}
/* Tab icon: browsers do not play an animated icon file, so the frames are
   swapped: the ring draws itself, rests three seconds and starts again. An
   uploaded icon stays as it is; a hidden tab or reduced motion rests. */
const ICON_FRAMES=12;let iconTimer=0,iconLink=null;
function uiIconPlay(link){
 if(link&&link===iconLink)return;
 clearTimeout(iconTimer);iconLink=link;
 if(!link||(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches))return;
 let frame=0;
 const step=()=>{
  if(document.hidden)frame=ICON_FRAMES-1;
  link.href='/ui/icon/'+frame+'.svg';frame=(frame+1)%ICON_FRAMES;
  iconTimer=setTimeout(step,frame?90:3000);
 };
 iconTimer=setTimeout(step,1500);
}
/* Tab title: "<what the page is> - <brand> Panel", read from the page itself. */
function uiTitle(){
 const b=shellBrand||brandDefaults(),text=el=>el?String((el.firstChild||el).textContent||'').trim():'';
 let page='';
 if(document.querySelector('#login'))page=t('Giriş yap');
 else{
  const crumb=document.querySelector('.app-shell [role="heading"][aria-level="1"]'),site=text(document.querySelector('[data-crumb-dash]'));
  page=text(document.querySelector('#content .cu-head h1'))||text(crumb)||text(document.querySelector('#root h1'));
  if(site&&page)page+=' · '+site;
 }
 const suffix=/panel$/i.test(b.name)?b.name:b.name+' Panel',title=page?page+' - '+suffix:suffix;
 if(document.title!==title)document.title=title;
}
let titleTimer=0;
new MutationObserver(()=>{if(!titleTimer)titleTimer=setTimeout(()=>{titleTimer=0;uiTitle()},80)}).observe(root,{childList:true,subtree:true,characterData:true});
async function brandLoad(force){
 if(!force&&shellBrand&&Date.now()-brandFetchedAt<BRAND_TTL)return shellBrand;
 if(brandRequest)return brandRequest;
 brandRequest=api('/branding').then(data=>{brandFetchedAt=Date.now();const b=brandApply(data&&data.brand||brandDefaults());brandSave(b);return b}).catch(()=>{const cached=brandCached();if(cached&&!shellBrand)brandApply(cached);return shellBrand||brandDefaults()}).then(b=>{brandRequest=null;return b});
 return brandRequest;
}
const brand=()=>{const b=shellBrand||brandDefaults();const logo=brandSafeLogo(b.logo_url);if(!logo)return `<div class="brand brand-mark">${'<'+'img class="brand-wordmark" src="/ui/codebool-logo.svg" alt="'+esc(b.name)+'">'}${'<'+'img class="brand-icon" src="/ui/codebool-icon.svg" alt="">'}</div>`;return `<div class="brand"><span class="logo">${'<'+'img class="brand-logo" src="'+esc(logo)+'" alt="">'}</span><span class="brand-name">${esc(b.name)}</span></div>`};

function twofaCell(u){
 if(!admin2fa)return '<span class="muted">—</span>';
 const rec=(admin2fa.users||[]).find(x=>x.id===u.id);
 if(!rec)return '—';
 const state=rec.confirmed_at?(rec.locked_until&&new Date(rec.locked_until)>new Date()?'<span class="pill bad">'+esc(t('Kilitli'))+'</span>':'<span class="pill">'+esc(t('Etkin'))+'</span>'):'<span class="pill warn">'+esc(t('Kurulmadı'))+'</span>';
 const reset=(rec.confirmed_at||rec.locked_until)&&u.id!==me.id?` <button class="quiet" type="button" data-twofa-reset="${esc(u.id)}" data-twofa-name="${esc(u.username)}">${esc(t('2FA sıfırla'))}</button>`:'';
 return state+(rec.confirmed_at?`<br><small>${esc(t('{n} kurtarma kodu',{n:rec.remaining_codes||0}))}</small>`:'')+reset;
}
function mfaExpired(){
 mfaRecovery=false;
 root.innerHTML=loginShell(t('Oturum süresi doldu'),t('Oturum süresi doldu, yeniden giriş yapın.'),`<button class="primary login-submit" type="button" id="mfa-relogin">${esc(t('Giriş sayfasına dön'))} ${icon('arrow')}</button>`);
 document.querySelector('#mfa-relogin').onclick=()=>{mfaStage='';mfaUser='';loginView()};
}
function mfaView(){
 root.innerHTML=loginShell(mfaStage==='enroll'?t('Doğrulayıcı kurulumu'):t('Doğrulama kodu'),mfaStage==='enroll'?t('Yönetici politikanız iki adımlı doğrulamayı zorunlu kılıyor. Authenticator uygulamanızla QR kodu okutun.'):t('{user} hesabı için 6 haneli kodu veya bir kurtarma kodu girin.',{user:mfaUser||''}),'<div id="mfa-box"></div>');
 const box=document.querySelector('#mfa-box');
 if(mfaStage==='enroll'){startEnrollment(box);return}
 box.innerHTML=`<form id="mfa-form"><label>${esc(mfaRecovery?t('Kurtarma kodu'):t('Doğrulama kodu'))}<input name="code" required ${mfaRecovery?'maxlength="11" pattern="[A-Za-z0-9 -]+"':'inputmode="numeric" pattern="[0-9]{6}" maxlength="6"'} autocomplete="one-time-code" autofocus></label><p class="form-error" role="alert" hidden></p><button class="primary login-submit" type="submit">${esc(t('Doğrula'))} ${icon('arrow')}</button></form><button class="quiet" type="button" id="mfa-toggle">${esc(mfaRecovery?t('Doğrulama kodu kullan'):t('Kurtarma kodu kullan'))}</button>`;
 document.querySelector('#mfa-toggle').onclick=()=>{mfaRecovery=!mfaRecovery;mfaView()};
 bindForm('mfa-form',async d=>{await api(mfaRecovery?'/browser/2fa/recovery':'/browser/2fa/verify','POST',{code:d.code});mfaRecovery=false;mfaStage='';me=await api('/auth/me');sessionChanged();await uiAfterLogin();await load()});
}
async function startEnrollment(target){
 target.innerHTML='<p class="empty">'+esc(t('Kurulum hazırlanıyor…'))+'</p>';
 try{
  const data=await api('/auth/2fa/setup','POST',{});
  target.innerHTML=`<div class="qr-box">${data.qr_svg}</div><p class="footnote">${uiRich(t('Manuel anahtar: {anahtar}'),{anahtar:`<code>${esc(data.secret)}</code>`})}<br>${esc(t('Bu anahtar yalnızca şimdi gösterilir. Uygulama ayarı: SHA1'))} · ${esc(t('6 hane'))} · ${esc(t('30 sn.'))}</p><form id="enroll-form"><label>${esc(t('Uygulamadaki 6 haneli kod'))}<input name="code" required pattern="[0-9]{6}" maxlength="6" inputmode="numeric" autocomplete="one-time-code"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Doğrulayıcıyı etkinleştir'))}</button></form>`;
  bindForm('enroll-form',async d=>{const r=await api('/browser/2fa/confirm','POST',{code:d.code});recoveryCodes=r.recovery_codes;mfaStage='';me=await api('/auth/me');sessionChanged();tab='security';await load()});
 }catch(e){target.innerHTML=`<div class="notice"><strong>${esc(t('Kurulum başlatılamadı.'))}</strong><p>${esc(e.message)}</p></div>`}
}
function securityPanel(){
 if(!twofa)return `<section class="panel"><h2>${esc(t('İki adımlı doğrulama'))}</h2><p class="empty">${esc(t('Durum yükleniyor…'))}</p></section>`;
 const policy=mfaPolicy[twofa.policy]||twofa.policy;
 const codes=recoveryCodes?`<div class="notice"><strong>${esc(t('Kurtarma kodları yalnızca bir kez gösterilir.'))}</strong><p>${esc(t('Her kod tek kullanımlıktır. Güvenli bir yere kaydedin.'))}</p><pre class="deployment-log" id="recovery-list">${esc(recoveryCodes.join('\n'))}</pre><button class="quiet" type="button" id="recovery-download">${esc(t('Kodları indir'))}</button> <button class="quiet" type="button" id="recovery-close">${esc(t('Kaydettim, kapat'))}</button></div>`:'';
 const locked=twofa.locked_until&&new Date(twofa.locked_until)>new Date();
 const body=twofa.enrolled?`<div class="row"><span class="pill">${esc(t('Etkin'))}</span>${twofa.required?'<span class="pill">'+esc(t('Politika: Zorunlu'))+'</span>':''}</div><p class="muted">${esc(t('Etkinleştirilme: {tarih}',{tarih:date(twofa.confirmed_at)}))} · ${esc(t('Son kullanım: {tarih}',{tarih:date(twofa.last_used_at)}))} · ${uiRich(t('Kalan kurtarma kodu: {n}'),{n:`<strong>${esc(twofa.remaining_codes)}</strong>`})}</p>${locked?`<div class="notice"><strong>${esc(t('Hatalı denemeler nedeniyle geçici kilit.'))}</strong><p>${esc(t('Kilit bitişi: {tarih}',{tarih:date(twofa.locked_until)}))}</p></div>`:''}<form id="disable-2fa" class="formgrid"><p class="muted">${esc(t('Kapatmak için parolanızı, geçerli doğrulama kodunu ve onay olarak kullanıcı adınızı girin. Zorunlu polikada kapatma reddedilir.'))}</p><label>${esc(t('Parola'))}<input type="password" name="password" required autocomplete="current-password" maxlength="256"></label><label>${esc(t('Doğrulama kodu'))}<input name="code" required pattern="[0-9]{6}" maxlength="6" inputmode="numeric" autocomplete="one-time-code"></label><label>${esc(t('Onay'))} · <code>${esc(me.username)}</code><input name="confirm" required maxlength="64" autocomplete="off"></label><p class="form-error" role="alert" hidden></p><button class="quiet" type="submit">${esc(t('İki adımlı doğrulamayı kapat'))}</button></form>`:`<div class="row"><span class="pill warn">${esc(t('Kurulmadı'))}</span><span class="pill">${esc(t('Politika: {politika}',{politika:policy}))}</span></div><p class="muted">${esc(t('Authenticator uygulamasıyla QR kodu okutup 6 haneli kodu doğrulayın. Kurulum sırasında gösterilen anahtarı kimseyle paylaşmayın.'))}</p><button id="enroll-start" class="primary" type="button">${esc(t('Doğrulayıcı kur'))}</button><div id="enroll-box"></div>`;
 return `<section class="panel security-panel"><div class="row"><div><p class="eyebrow">${esc(t('HESAP GÜVENLİĞİ'))}</p><h2>${esc(t('İki adımlı doğrulama'))}</h2></div><span class="pill">${esc(me.username)}</span></div><p class="muted">${uiRich(t('Rolünüz için politika: {politika}. Zorunlu rolde kapatma kapalıdır; kayıp cihazda yönetici sıfırlaması veya sunucudaki {komut} komutu kullanılır.'),{politika:`<strong>${esc(policy)}</strong>`,komut:`<code>cloudpanel-2fa-reset</code>`})}</p>${codes}${body}</section>`;
}
function downloadRecovery(){
 const text=t('CloudPanel kurtarma kodları\nKullanıcı: {kullanici}\nTarih: {tarih}\n\n{kodlar}\n\nHer kod tek kullanımlıktır.\n',{kullanici:me.username,tarih:new Date().toISOString(),kodlar:(recoveryCodes||[]).join('\n')});
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/plain'}));a.download='cloudpanel-kurtarma-kodlari.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
function bindSecurity(){
 const start=document.querySelector('#enroll-start');if(start)start.onclick=()=>{start.disabled=true;startEnrollment(document.querySelector('#enroll-box'))};
 bindForm('disable-2fa',async d=>{await api('/browser/2fa/disable','POST',d);tell(t('İki adımlı doğrulama kapatıldı.'));recoveryCodes=null;twofa=await api('/auth/2fa/status');await load()});
 const dl=document.querySelector('#recovery-download');if(dl)dl.onclick=downloadRecovery;
 const close=document.querySelector('#recovery-close');if(close)close.onclick=()=>{recoveryCodes=null;render()};
}
const auditKeys=uiLazyT({count:N_('Adet'),rule_id:N_('Kural'),action:N_('İşlem'),job_id:N_('İş'),result:N_('Sonuç'),exit_code:N_('Çıkış kodu'),username:N_('Kullanıcı'),domain:N_('Alan adı')});
const auditEvents=uiLazyT({'mail:sent':N_('E-posta gönderildi'),'mail:enqueued':N_('E-posta sıraya alındı'),'mail:retry':N_('E-posta yeniden denenecek'),'mail:failed':N_('E-posta gönderilemedi'),'mail:test':N_('Test e-postası'),'mail:settings':N_('E-posta ayarı değişti'),'mail:domain-create':N_('Posta alan adı eklendi'),'mail:mailbox-create':N_('Posta kutusu eklendi'),'mail:mailbox-password':N_('Posta kutusu parolası değişti'),'mail:password-set':N_('SMTP parolası değişti'),'waf:active':N_('WAF kuralı eşleşti'),'waf:detection':N_('WAF izledi'),cron_create:N_('Zamanlanmış görev eklendi'),cron_delete:N_('Zamanlanmış görev silindi'),cron_run:N_('Zamanlanmış görev çalıştırıldı'),customer_delete:N_('Müşteri silindi'),customer_update:N_('Müşteri güncellendi'),reseller_delete:N_('Bayi silindi'),impersonate_start:N_('Müşteri olarak görüntüleme başladı'),impersonate_stop:N_('Müşteri olarak görüntüleme bitti'),system_updates_apply:N_('Güncelleme başlatıldı'),system_updates_apply_result:N_('Güncelleme sonucu'),system_updates_refresh:N_('Paket listesi yenilendi'),system_updates_refresh_start:N_('Paket listesi yenileniyor'),database_import:N_('Veritabanı içe aktarıldı'),database_export:N_('Veritabanı dışa aktarıldı'),database_check:N_('Veritabanı kontrol edildi'),database_web_session:N_('Veritabanı web oturumu'),database_remote_access:N_('Veritabanı uzaktan erişimi değişti'),telegram_test:N_('Telegram testi'),telegram_settings:N_('Telegram ayarı değişti'),telegram_token_set:N_('Telegram anahtarı değişti'),password_reset_requested:N_('Parola sıfırlama istendi')});
function auditTypeLabel(e){return auditTypes[e.type]||auditEvents[e.type]||e.type}
function auditDetail(e){
 const rows=Object.entries(e.meta||{}).filter(([,v])=>v!==null&&v!==undefined&&v!=='');
 return rows.length?rows.map(([k,v])=>`<small>${esc(auditKeys[k]||k)}: ${esc(typeof v==='object'?JSON.stringify(v):v)}</small>`).join('<br>'):'—';
}
function auditPanel(){
 const f=auditFilters||{};
 const rows=auditData&&auditData.events.length?auditData.events.map(e=>`<tr><td>${esc(date(e.created_at))}</td><td>${esc(auditSources[e.source]||e.source)}</td><td>${esc(e.actor||'—')}</td><td><span title="${esc(e.type)}">${esc(auditTypeLabel(e))}</span></td><td>${esc(e.ip||'—')}</td><td>${auditDetail(e)}</td></tr>`).join(''):'<tr><td colspan="6">'+esc(t('Kayıt bulunamadı.'))+'</td></tr>';
 const page=auditData?auditData.page:1,pages=auditData?auditData.pages:1,total=auditData?auditData.total:0;
 return `<section class="panel"><div class="row"><div><p class="eyebrow">${esc(t('DENETİM'))}</p><h2>${esc(t('Kimlik ve güvenlik olayları'))}</h2></div><span class="pill">${esc(t('{toplam} kayıt',{toplam:total}))}</span></div><p class="muted">${esc(t('Kimlik olayları, WAF toplamları ve e-posta olayları birleştirilir. Kayıtlar {gun} gün saklanır.',{gun:auditData?auditData.retention_days:180}))}</p><form id="audit-filter" class="row audit-filters"><label>${esc(t('Aktör'))}<input name="actor" value="${esc(f.actor||'')}" maxlength="64" placeholder="${esc(t('kullanıcı adı'))}" autocomplete="off"></label><label>${esc(t('Tür'))}<input name="type" value="${esc(f.type||'')}" maxlength="64" placeholder="${esc(t('örn. 2fa_ veya login'))}" autocomplete="off" list="audit-types"></label><datalist id="audit-types">${Object.keys(auditTypes).map(ty=>`<option value="${esc(ty)}"></option>`).join('')}</datalist><label>${esc(t('Başlangıç'))}<input type="date" name="from" value="${esc(f.from||'')}"></label><label>${esc(t('Bitiş'))}<input type="date" name="to" value="${esc(f.to||'')}"></label><button class="quiet" type="submit">${esc(t('Filtrele'))}</button></form>${auditError?`<div class="notice danger"><strong>${esc(t('Denetim kaydı alınamadı.'))}</strong><p>${esc(auditError)}</p><button class="quiet" type="button" id="audit-retry">${esc(t('Tekrar dene'))}</button></div>`:`<div class="tablewrap"><table><thead><tr><th>${esc(t('Zaman'))}</th><th>${esc(t('Kaynak'))}</th><th>${esc(t('Aktör'))}</th><th>${esc(t('Tür'))}</th><th>IP</th><th>${esc(t('Ayrıntı'))}</th></tr></thead><tbody>${rows}</tbody></table></div><div class="row"><button class="quiet" type="button" id="audit-prev" ${page>1?'':'disabled'}>${esc(t('Önceki'))}</button><span class="muted">${esc(t('Sayfa {sayfa} / {toplam}',{sayfa:page,toplam:pages}))}</span><button class="quiet" type="button" id="audit-next" ${page<pages?'':'disabled'}>${esc(t('Sonraki'))}</button></div>`}</section>`;
}
function bindAudit(){
 const form=document.querySelector('#audit-filter');
 if(form)form.onsubmit=e=>{e.preventDefault();auditFilters=Object.fromEntries(new FormData(form));loadAudit(1)};
 const prev=document.querySelector('#audit-prev');if(prev)prev.onclick=()=>loadAudit(Math.max(1,auditPage-1));
 const next=document.querySelector('#audit-next');if(next)next.onclick=()=>loadAudit(auditPage+1);
 const retry=document.querySelector('#audit-retry');if(retry)retry.onclick=()=>{auditError='';loadAudit(auditPage)};
 if(!auditData&&!auditBusy&&!auditError)loadAudit(auditPage);
}
async function loadAudit(page){
 auditBusy=true;auditPage=page;auditError='';
 const params=new URLSearchParams();Object.entries(auditFilters).forEach(([k,v])=>{if(v)params.set(k,v)});params.set('page',String(page));
 try{auditData=await api('/admin/audit?'+params.toString())}
 catch(e){if(e.name!=='AbortError')auditError=e.message}
 finally{auditBusy=false;if(tab==='audit')render()}
}

function loginView(){const b=shellBrand||brandDefaults();root.innerHTML=loginShell(t(b.login_title),t(b.login_subtitle),`${setup?`<div class="notice"><strong>${esc(t('İlk yönetici henüz oluşturulmadı.'))}</strong><br>${esc(t('Sunucu terminalinde yönetici hesabınızı oluşturun.'))}<br><a href="#setup" id="setup-link">${esc(t('Kurulum komutunu göster'))}</a><p id="setup-command" hidden><code>sudo cloudpanel-bootstrap-admin</code></p></div>`:''}<form id="login"><label>${esc(t('Kullanıcı adı'))}<input name="username" required autocomplete="username" maxlength="64" pattern="(?:[A-Za-z0-9._]|-)+" placeholder="${esc(t('Kullanıcı adınız'))}" autofocus></label><label>${esc(t('Parola'))}<div class="password-field"><input id="login-password" type="password" name="password" required autocomplete="current-password" maxlength="256" placeholder="${esc(t('Parolanız'))}"><button type="button" id="show-password" aria-label="${esc(t('Parolayı göster'))}" aria-pressed="false">${esc(t('Göster'))}</button></div></label><p id="login-error" class="form-error" role="alert" hidden></p><button class="primary login-submit" type="submit">${esc(t('Giriş yap'))} ${icon('arrow')}</button></form><button class="quiet login-forgot" type="button" id="forgot-link">${esc(t('Şifremi unuttum'))}</button>`);document.querySelector('#setup-link')?.addEventListener('click',e=>{e.preventDefault();document.querySelector('#setup-command').hidden=false});document.querySelector('#show-password').onclick=e=>{const input=document.querySelector('#login-password');const show=input.type==='password';input.type=show?'text':'password';e.currentTarget.textContent=show?t('Gizle'):t('Göster');e.currentTarget.setAttribute('aria-label',show?t('Parolayı gizle'):t('Parolayı göster'));e.currentTarget.setAttribute('aria-pressed',String(show))};document.querySelector('#forgot-link').onclick=()=>forgotView();bindForm('login',async d=>{const result=await api('/browser/login','POST',d);if(result.mfa_required){mfaStage=result.mfa_stage;mfaUser=result.user?.username||d.username;mfaRecovery=false;mfaView();return}me=result.user;sessionChanged();await uiAfterLogin();await load()})}
function jobTable(list){return list.length?`<div class="tablewrap"><table><thead><tr><th>${esc(t('İşlem'))}</th><th>${esc(t('Durum'))}</th><th>${esc(t('Başlangıç'))}</th><th>${esc(t('Kayıt'))}</th></tr></thead><tbody>${list.map(j=>`<tr><td>${esc(operations[j.operation]||j.operation)}${j.quota?` · ${esc(j.quota)}`:''}${j.status==='failed'?'<br><small>'+esc(t('Yeniden denemeden önce altyapıyı kontrol edin.'))+'</small>':''}</td><td><span class="pill ${j.status==='failed'?'bad':!['succeeded','ready'].includes(j.status)?'warn':''}">${esc(statuses[j.status]||j.status)}</span></td><td>${esc(date(j.created_at))}</td><td><code title="${esc(j.id)}">${esc(j.id.slice(0,8))}</code></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">'+esc(t('Henüz görünür bir iş kaydı yok.'))+'</div>'}
function siteFailure(site){const stage=jobs.find(j=>j.site_id===site.id&&j.operation==='provision-site')?.result?.stage;const messages={preflight:t('Ön kontrol tamamlanamadı. Alan adını ve sunucu kaynaklarını yönetici kontrol etmeli.'),cloudpanel:t('CloudPanel kurulumu tamamlanamadı. Kısmi kurulum yönetici incelemesi gerektirebilir.'),account:t('Site hesabı doğrulanamadı. Yönetici incelemesi gerekiyor.'),starter:t('Başlangıç dosyaları doğrulanamadı. Mevcut dosyalar yönetici tarafından incelenmeli.'),runtime:t('Uygulama ayarları veya kaynak sınırları doğrulanamadı.'),health:t('Uygulamanın beklenen yanıtı alınamadı. Yeniden denemeden önce sunucu durumunu kontrol edin.'),journal:t('Kurulum kaydı yönetici incelemesi gerektiriyor. Devam etmeden önce kısmi kurulum kontrol edilmeli.'),manifest:t('Kurulum bilgileri doğrulanamadı. Yönetici incelemesi gerekiyor.'),database:t('Veritabanına erişilemedi. Sunucu bağlantısını kontrol ettikten sonra yeniden deneyin.')};return (messages[stage]||t('Kurulum tamamlanamadı. Yönetici incelemesi gerekiyor.'))+' '+t('Kaynak rezervasyonu korunuyor.')}
function networkCard(s){
 if(!s.domain.endsWith('.test'))return `<p class="footnote">${esc(t('DNS ve SSL sertifikası, alan adının kendi sayfasından yönetilir.'))}</p>`;
 const pending=['pending','running'].includes(s.network_state||'pending');
 const ready=s.tls_state==='ready';
 const label=ready?t('Yerel CA sertifikası doğrulandı'):s.network_state==='failed'?t('Yerel DNS / TLS işlemi tamamlanamadı'):t('Yerel DNS / TLS hazırlanıyor');
 const controls=me.role!=='customer'&&s.state==='ready'&&!pending?`<button class="quiet" data-network-site="${esc(s.id)}" data-network-action="${s.network_state==='failed'?'retry':ready?'renew':'configure'}">${s.network_state==='failed'?esc(t('DNS / TLS yeniden dene')):ready?esc(t('Yerel sertifikayı yenile')):esc(t('Yerel DNS / TLS hazırla'))}</button>`:'';
 return `<br><strong>DNS:</strong> ${esc(s.dns_state==='ready'?t('VM üzerinde yerel yetkili DNS hazır'):t('Yerel test yapılandırması'))} · <strong>TLS:</strong> ${esc(label)}${s.tls_expires?`<br>${esc(t('Geçerlilik: {tarih}',{tarih:date(s.tls_expires)}))}`:''}${s.network_state==='failed'?'<br>'+esc(t('Son doğrulama başarısız. Yönetici durumu kontrol edip yeniden deneyebilir.')):''}<br>${controls}<details class="network-help"><summary>${esc(t('Yerel DNS ve sertifika nasıl doğrulanır?'))}</summary><span>${uiRich(t('Bu .test adı genel internete delege edilmez. VM DNS servisi 127.0.0.1:1053 üzerindedir. Tarayıcı güveni otomatik eklenmez; Mac DNS / hosts ve güven deposu değiştirilmez. {baglanti}. Yalnızca bu test bağlantısında kullanın:'),{baglanti:`<a href="/local-network/ca.crt" download="cloudpanel-local-ca.crt">${esc(t('Yerel CA sertifikasını indir'))}</a>`})}</span><code>curl --cacert cloudpanel-local-ca.crt --resolve ${esc(s.domain)}:443:10.20.55.12 https://${esc(s.domain)}/</code><span>${esc(t('Sertifikalar 14 gün kala dakikalık sunucu kontrolüyle yenileme sırasına alınır.'))}</span></details><br>`;
}
/* Closed by default: one line per site; an opened card stays open over the
   periodic re-render. */
const siteOpen=new Set();
document.addEventListener('toggle',e=>{const id=e.target&&e.target.dataset&&e.target.dataset.siteCard;if(id){if(e.target.open)siteOpen.add(id);else siteOpen.delete(id)}},true);
function siteCards(filter){const list=typeof filter==='function'?sites.filter(filter):sites;return list.length?list.map(s=>`<article class="site"><details data-site-card="${esc(s.id)}" ${list.length===1||siteOpen.has(s.id)||dbOpen===s.id?'open':''}><summary class="row"><h3><span class="site-icon">${icon("sites")}</span>${esc(s.domain)}</h3><span class="pill">${s.kind==='dotnet'?'.NET':s.kind==='python'?'Python':s.kind==='node'||s.runtime==='docker'?'Node.js':'PHP 8.3'}</span>${s.kind?`<span class="pill ${s.state==='failed'?'bad':s.state==='ready'?'':'warn'}">${esc(statuses[s.state])}</span>`:''}</summary><div class="meta">${s.kind?esc(s.profile)+'<br>':''}${esc(t('{n} MiB RAM rezervasyonu',{n:s.ram_mb}))} · ${esc(s.cpu_millis)} milliCPU<br>${esc(t('Sahip: {kullanici}',{kullanici:users.find(u=>u.id===s.owner_id)?.username||(s.owner_id?t('Atanmış müşteri'):t('Atanmamış'))}))}</div>${s.kind?`<p class="footnote">${s.kind==='php'?t('FPM: {n} süreç · süreç başına {mib} MiB; CPU/bellek cgroup ile sınırlanır.',{n:s.profile==='micro'?4:8,mib:s.profile==='micro'?256:512}):s.kind==='dotnet'?esc(t('DOTNET: RAM / CPU / PID sınırları uygulanır; derleme ve NuGet geri yükleme yapılmaz.')):esc(t('Uygulama PM2 ile çalışır; bellek ve işlemci sınırı uygulanır.'))}<br></p>${networkCard(s)}<p class="footnote">${esc(s.state==='failed'?siteFailure(s):['node','python'].includes(s.kind)?t('Uygulama, alan adının {ad} sekmesinden yönetilir.',{ad:s.kind==='node'?'Node.js':'Python'}):t('ZIP veya herkese açık GitHub dalından proje dağıtabilirsiniz.'))}</p>${s.kind?phpCard(s):''}${s.kind?wafSiteCard(s):''}${publicDnsCard(s)}${s.state==='ready'&&!['node','python'].includes(s.kind)?`<button data-releases="${esc(s.id)}" class="quiet">${esc(t('Proje dağıtımı ve sürümler'))}</button><div id="releases-${esc(s.id)}"></div>`:''}${s.kind?`<button data-databases="${esc(s.id)}" class="quiet" aria-expanded="${dbOpen===s.id?'true':'false'}" aria-controls="databases-${esc(s.id)}">${esc(t('Veritabanları'))}</button><div id="databases-${esc(s.id)}"></div>`:''}${s.state==='failed'&&me.role!=='customer'?`<button data-retry-site="${esc(s.id)}" class="quiet">${esc(t('Mevcut kurulumu yeniden dene'))}</button>`:''}`:''}${s.id==='node-demo'?'<button data-job="restart-node" class="quiet">'+esc(t('Node uygulamasını yeniden başlat'))+'</button>':''}${me.role==='superadmin'&&!s.kind?`<form data-owner="${esc(s.id)}" class="row owner-form"><label>${esc(t('Site sahibi'))}<select name="owner_id"><option value="">${esc(t('Atanmamış'))}</option>${users.filter(u=>u.role==='customer'&&(u.enabled||u.id===s.owner_id)).map(u=>`<option value="${esc(u.id)}" ${u.id===s.owner_id?'selected':''}>${esc(u.username)}${u.enabled?'':' '+esc(t('(kapalı)'))}</option>`).join('')}</select></label><button class="quiet">${esc(t('Atamayı kaydet'))}</button></form>`:''}</details></article>`).join(''):'<div class="empty">'+(typeof filter==='function'?esc(t('Bu filtreye uyan site yok.')):esc(t('Hesabınıza atanmış site yok. Bayiniz veya yöneticinizle iletişime geçin.')))+'</div>'}
const dbUsed=list=>(list||[]).filter(d=>dbActive.includes(d.status)).length;
async function databaseEditor(id){
 try{
  const data=await api('/sites/'+encodeURIComponent(id)+'/databases');
  if(dbOpen!==id)return;
  dbData=data;drawDatabases(id);
 }catch(error){if(error.name!=='AbortError')tell(error.message,true)}
}
function drawDatabases(id){
 const target=document.getElementById('databases-'+id);
 if(!target||!dbData)return;
 const site=sites.find(s=>s.id===id)||{};
 const list=dbData.databases||[],limit=dbData.limit||DB_LIMIT,used=dbData.used!==undefined?dbData.used:dbUsed(list),full=used>=limit;
 const busy=jobs.some(j=>j.site_id===id&&['queued','running','pending','provisioning'].includes(j.status));
 const secret=dbSecret&&dbSecret.site===id?dbSecret:null;
 const pending=dbDelete&&dbDelete.site===id?dbDelete:null;
 const rotating=dbRotate&&dbRotate.site===id?dbRotate:null;
 const rows=list.map(d=>`<tr><td><code>${esc(d.name)}</code></td><td><code>${esc(d.username)}</code></td><td><code>${esc(d.connection||'unix socket')}</code></td><td><span class="pill ${d.status==='failed'?'bad':d.status==='ready'?'':'warn'}">${esc(dbStatuses[d.status]||d.status)}</span>${['provisioning','deleting'].includes(d.status)?'<br><small>'+esc(t('İşlem sürüyor; liste birkaç saniyede bir yenilenir.'))+'</small>':''}${d.status==='failed'?'<br><small>'+esc(t('İşlem tamamlanamadı. Yönetici sunucu durumunu kontrol etmeli.'))+'</small>':''}</td><td>${esc(date(d.created_at))}</td><td class="km-cell">${(d.status==='ready'||d.status==='failed')&&!busy?KatmanMenu.trigger(t('{ad} işlemleri',{ad:d.name}),` data-db-menu="${esc(d.id)}" data-db-name="${esc(d.name)}" data-db-rot="${d.status==='ready'?'1':'0'}"`):''}</td></tr>`).join('');
 const blocked=busy?t('Bu sitede çalışan bir iş var. İşlemler bitene kadar veritabanı oluşturulamaz veya silinemez.'):site.state!=='ready'?t('Site hazır olduktan sonra veritabanı oluşturulabilir.'):full?t('Veritabanı sınırına ulaşıldı ({kullanilan}/{sinir}). Yeni veritabanı için önce birini silin.',{kullanilan:used,sinir:limit}):'';
 const create=blocked?`<p class="muted">${esc(blocked)}</p><button class="quiet" type="button" disabled>${esc(t('Veritabanı oluştur'))}</button>`:`<form id="db-create-${esc(id)}" class="formgrid"><label>${esc(t('Veritabanı adı (isteğe bağlı)'))}<input name="name" maxlength="31" pattern="[a-z][a-z0-9-]{2,30}" placeholder="ornek-veritabani" autocomplete="off" spellcheck="false"><small>${esc(t('Boş bırakılırsa ad sunucuda otomatik üretilir. {kural}',{kural:t(dbNameHint)}))}</small></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Veritabanı oluştur'))}</button></form>`;
 const secretBox=secret?`<div class="notice"><p class="eyebrow">${esc(t('TEK SEFERLİK PAROLA'))}</p>${secret.password?`<p>${uiRich(secret.kind==='rotate'?t('{ad} için yeni veritabanı parolası aşağıda.'):t('{ad} için veritabanı parolası aşağıda.'),{ad:`<strong>${esc(secret.name)}</strong>`})} ${esc(secret.kind==='rotate'?t('Eski parola artık geçerli değil.')+' ':'')}${esc(t('Bu şifre bir daha gösterilmeyecek; şimdi güvenli bir yere kaydedin.'))}</p><div class="row"><code id="db-secret-value">${esc(secret.password)}</code><button class="quiet" type="button" id="db-secret-copy">${esc(t('Kopyala'))}</button></div>`:`<p>${uiRich(t('{ad} için parola bu yanıtta dönmedi; şifre yalnızca ilk yanıtta gösterilir.'),{ad:`<strong>${esc(secret.name)}</strong>`})}</p>`}<p class="footnote">${uiRich(t('Kullanıcı: {kullanici}'),{kullanici:`<code>${esc(secret.username)}</code>`})} · ${esc(t('Parola yalnızca oluşturma veya yenileme yanıtında bir kez döner ve tarayıcıda saklanmaz.'))}</p><button class="quiet" type="button" id="db-secret-close">${esc(secret.password?t('Parolayı kaydettim, kapat'):t('Kapat'))}</button></div>`:'';
 const rotation=rotating?`<div class="notice"><strong>${esc(t('{ad} veritabanının parolası yenilenecek.',{ad:rotating.name}))}</strong><br>${esc(t('Yenilemeden sonra eski parola geçersiz olur; bu parolayı kullanan uygulamalar yeni parola girilene kadar bağlantı kuramaz. Yeni parola yalnızca bir kez gösterilir.'))}</div><form id="db-rotate-${esc(id)}" class="formgrid"><label>${esc(t('Onaylamak için veritabanı adını yazın'))} · <code>${esc(rotating.name)}</code><input name="confirm" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="${esc(rotating.name)}"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Parolayı yenile'))}</button><button class="quiet" type="button" id="db-rotate-cancel">${esc(t('Vazgeç'))}</button></form>`:'';
 const deletion=pending?`<div class="notice"><strong>${esc(t('{ad} veritabanı silinecek.',{ad:pending.name}))}</strong><br>${esc(t('Silmeden önce veritabanının dökümü (dump) alınır, ardından veritabanı ve hesabı kaldırılır. Bu işlem geri alınamaz.'))}<br>${esc(t('Döküm saklama: {kural}; 24 saatten yeni dump silinmez. Silinen ad sonradan yeniden kullanılabilir.',{kural:t(dumpPolicy)}))}</div><form id="db-delete-${esc(id)}" class="formgrid"><label>${esc(t('Onaylamak için veritabanı adını yazın'))} · <code>${esc(pending.name)}</code><input name="confirm" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="${esc(pending.name)}"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Veritabanını sil'))}</button><button class="quiet" type="button" id="db-delete-cancel">${esc(t('Vazgeç'))}</button></form>`:'';
 target.innerHTML=`<section class="deployment-editor databases new-site-panel"><div class="row"><p class="eyebrow">${esc(t('VERİTABANLARI'))}</p><span class="pill ${full?'warn':''}" aria-label="${esc(t('Kullanılan veritabanı sayısı'))}">${used}/${limit}</span></div><p class="muted">${uiRich(t('Site başına en fazla {sinir} MariaDB veritabanı. Parola yalnızca oluşturma veya yenileme anında bir kez gösterilir; sonradan görüntülenemez. Silinen veritabanının adı yeniden kullanılabilir. Kota, hazırlanan ve silinmekte olan kayıtları da sayar.'),{sinir:limit})}${site.kind&&site.kind!=='php'?`<br>${uiRich(t('Uygulama veritabanına {adres} adresinden bağlanır; bilgileri uygulamanın Ortam değişkenleri bölümüne ekleyin.'),{adres:'<code>127.0.0.1:3306</code>'})}`:'<br>'+esc(t('PHP siteleri veritabanına yerel soket üzerinden bağlanır.'))}</p>${secretBox}${rotation}${list.length?`<div class="tablewrap"><table><thead><tr><th>${esc(t('Veritabanı'))}</th><th>${esc(t('Kullanıcı'))}</th><th>${esc(t('Bağlantı'))}</th><th>${esc(t('Durum'))}</th><th>${esc(t('Oluşturulma'))}</th><th>${esc(t('İşlem'))}</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="empty">'+esc(t('Bu sitede henüz veritabanı yok.'))+'</p>'}${deletion}${create}</section>`;
 KatmanMenu.bind(target,'[data-db-menu]',b=>[b.dataset.dbRot==='1'?{label:t('Şifreyi yenile'),onSelect:()=>{dbRotate={site:id,id:b.dataset.dbMenu,name:b.dataset.dbName};dbDelete=null;drawDatabases(id)}}:null,{separator:true},{label:t('Sil'),danger:true,onSelect:()=>{dbDelete={site:id,id:b.dataset.dbMenu,name:b.dataset.dbName};dbRotate=null;drawDatabases(id)}}].filter((x,i,a)=>!(x&&x.separator&&!a[0])));
 const cancel=target.querySelector('#db-delete-cancel');if(cancel)cancel.onclick=()=>{dbDelete=null;drawDatabases(id)};
 
 const rotateCancel=target.querySelector('#db-rotate-cancel');if(rotateCancel)rotateCancel.onclick=()=>{dbRotate=null;drawDatabases(id)};
 if(secret){const copy=target.querySelector('#db-secret-copy');if(copy&&secret.password)copy.onclick=async()=>{try{await navigator.clipboard.writeText(secret.password);tell(t('Parola panoya kopyalandı.'))}catch(e){tell(t('Parola kopyalanamadı; metni seçip elle kopyalayın.'),true)}};const close=target.querySelector('#db-secret-close');if(close)close.onclick=()=>{dbSecret=null;drawDatabases(id)}}
 bindForm('db-create-'+id,async d=>{const payload={request_id:crypto.randomUUID()};const name=String(d.name||'').trim();if(name){if(!/^[a-z][a-z0-9-]{2,30}$/.test(name))throw Error(t(dbNameHint));payload.name=name}const result=await api('/sites/'+encodeURIComponent(id)+'/databases','POST',payload);if(!result.password)throw Error(t('Parola alınamadı; istek daha önce gönderilmiş olabilir. Listeyi yenileyin.'));dbSecret={site:id,name:result.name,username:result.username,password:result.password};dbOpen=id;tell(t('Veritabanı hazırlanıyor · {ad}',{ad:result.name}));await load()});
 bindForm('db-delete-'+id,async d=>{const current=dbDelete;if(!current||current.site!==id)throw Error(t('Silme onayı zaman aşımına uğradı; yeniden deneyin.'));if(d.confirm!==current.name)throw Error(t('Onay metni veritabanı adıyla birebir eşleşmeli.'));await api('/sites/'+encodeURIComponent(id)+'/databases/'+encodeURIComponent(current.id),'DELETE',{confirm:d.confirm,request_id:crypto.randomUUID()});dbDelete=null;tell(t('Veritabanı silme sıraya alındı; veriler önce dökümlenir.'));await load()});
 bindForm('db-rotate-'+id,async d=>{const current=dbRotate;if(!current||current.site!==id)throw Error(t('Yenileme onayı zaman aşımına uğradı; yeniden deneyin.'));if(d.confirm!==current.name)throw Error(t('Onay metni veritabanı adıyla birebir eşleşmeli.'));const result=await api('/sites/'+encodeURIComponent(id)+'/databases/'+encodeURIComponent(current.id)+'/rotate','POST',{request_id:crypto.randomUUID()});const username=(dbData?.databases||[]).find(x=>x.id===current.id)?.username||'';dbRotate=null;dbSecret={site:id,name:result.name||current.name,username,password:result.password||null,kind:'rotate'};dbOpen=id;tell(result.password?t('Parola yenilendi; yeni parola yalnızca bir kez gösteriliyor.'):t('şifre yalnızca ilk yanıtta gösterilir.'));await load()});
}
/* Hesaplar (eski "users" ekranı): KatmanTable; satır düğmeleri bindUserRows. */
function usersTable(admin){
 return KatmanTable.html({id:'users',rows:users,caption:N_('Hesaplar'),search:{placeholder:N_('Kullanıcı ara')},onPaint:el=>bindUserRows(el),
  empty:'<p class="empty">'+esc(t('Henüz müşteri hesabı yok. Önce kotanızın tanımlandığından emin olun.'))+'</p>',
  columns:[
   {key:'username',label:N_('Kullanıcı')},
   {key:'role',label:N_('Rol'),value:u=>roles[u.role]||u.role},
   {key:'enabled',label:N_('Durum'),type:'number',searchable:false,value:u=>u.enabled?1:0,render:u=>'<span class="pill '+(u.enabled?'':'warn')+'">'+(u.enabled?esc(t('Etkin')):esc(t('Kapalı')))+'</span>'},
   {key:'',label:N_('İki adım'),render:u=>admin?twofaCell(u):'—'},
   {key:'',label:N_('Erişim'),render:u=>'<button class="quiet" data-toggle="'+esc(u.id)+'" '+(u.id===me.id?'disabled':'')+'>'+(esc(u.enabled?t('Kapat'):t('Etkinleştir')))+'</button> <button class="quiet" data-password="'+esc(u.id)+'">'+esc(t('Parola sıfırla'))+'</button>'+(u.role==='reseller'?' <button class="quiet" data-quota-user="'+esc(u.id)+'">'+esc(t('Kota'))+'</button>':'')}
  ]});
}
function render(){if(uiRenderNew())return;const admin=me.role==='superadmin';let html=`<div class="pagehead"><div><p class="eyebrow">${esc(roles[me.role].toLocaleUpperCase('tr'))}</p><h1>${esc(names[tab])}</h1><p class="muted">${esc(tab==='overview'?t('Çalışma alanınızın güncel özeti.'):tab==='sites'?t('Sitelerinizi ve kaynak tahsislerinizi yönetin.'):tab==='users'?t('Hesaplar, erişim durumu ve bayi kotaları.'):tab==='reconcile'?t('Salt okunur veritabanı tutarlılık raporu.'):tab==='backups'?t('Yedeklerin durumu, boyutu ve doğrulaması.'):tab==='health'?t('Sunucu, kapsayıcı ve uyarı durumunun özeti.'):tab==='waf'?t('ModSecurity ve OWASP CRS durumu.'):tab==='mail'?t('SMTP gönderimi, kuyruk ve uyarı tercihleri.'):t('İşlemlerinizin durumunu ve geçmişini takip edin.'))}</p></div><button id="refresh" aria-label="${esc(t('Verileri yenile'))}" class="quiet refresh">${icon("refresh")} ${esc(t('Yenile'))}</button></div>`;
if(tab==='overview')html+=`<div class="cards"><div class="card"><span class="metric-icon">${icon("sites")}</span><span class="muted">${esc(t('Görünür site'))}</span><strong class="number">${sites.length}</strong><small>${esc(t('Hesabınızın erişim alanı'))}</small></div><div class="card"><span class="metric-icon">${icon("jobs")}</span><span class="muted">${esc(t('Devam eden iş'))}</span><strong class="number">${jobs.filter(j=>['queued','running','pending','provisioning'].includes(j.status)).length}</strong><small>${esc(t('Sırada veya çalışıyor'))}</small></div><div class="card"><span class="metric-icon">${icon("layers")}</span><span class="muted">${esc(t('RAM rezervasyonu'))}</span><strong class="number">${sites.reduce((n,s)=>n+s.ram_mb,0)}<small> MiB</small></strong><small>${esc(t('Görünür sitelerin toplamı'))}</small></div></div><div class="workspace-note">${icon("sites")}<div><strong>${esc(t('Uygulama çalışma alanı'))}</strong><span>${esc(t('PHP, Node.js, Python ve .NET sitelerini oluşturun, kaynak rezervasyonlarını ve kurulum işlerini takip edin.'))}</span></div></div><div class="grid2"><section class="panel"><h2>${esc(t('Siteleriniz'))}</h2>${siteCards()}</section><section class="panel"><h2>${esc(t('Son işlemler'))}</h2>${jobTable(jobs.slice(0,5))}</section></div>`;
if(tab==='sites')html+=`${me.role!=='customer'?`<div class="row site-create-toolbar"><button id="new-site" class="primary">${newSiteOpen?esc(t('Vazgeç')):esc(t('Yeni site oluştur'))}</button>${eligibleCustomers().length?'':'<p class="muted">'+esc(t('Etkin bir müşteri hesabı gerekir.'))+'</p>'}</div>${newSiteOpen?siteForm():''}`:''}<section class="panel"><h2>${esc(t('Site envanteri'))}</h2>${siteCards()}</section>${admin?`<section class="panel operations"><h2>${esc(t('Site işlemleri'))}</h2><p class="muted">${esc(t('Eşitleme ve dağıtım iki demoyu birlikte etkiler. İşlemler sıraya alınır.'))}</p><div class="row"><button data-job="reconcile">${esc(t('Demoları eşitle'))}</button><button data-job="deploy">${esc(t('Demoları dağıt'))}</button><button data-job="set-node-quota" data-quota="micro">${esc(t('Node: micro'))} · 128 MiB</button><button data-job="set-node-quota" data-quota="small">${esc(t('Node: small'))} · 256 MiB</button></div></section>`:''}`;
if(tab==='jobs')html+=`<section class="panel"><h2>${esc(t('İş kuyruğu ve geçmişi'))}</h2><p class="muted">${esc(t('Devam eden işler 5 saniyede bir yenilenir.'))}</p>${jobTable(jobs)}</section>`;
if(tab==='reconcile'&&admin)html+=reconcilePanel();
if(tab==='health'&&admin)html+=healthPanel();
if(tab==='waf'&&admin)html+=wafPanel()+soakPanel();
if(tab==='mail'&&admin)html+=mailPanel();if(tab==='security')html+=securityPanel();if(tab==='audit'&&admin)html+=auditPanel();
if(tab==='users'&&me.role==='reseller')html+=`<section class="panel"><h2>${esc(t('Bayilik kotanız'))}</h2><p class="muted">${esc(t('Müşteri ve site kabul limitlerinizi, mevcut rezervasyonlarınızı inceleyin.'))}</p><button data-quota-user="${esc(me.id)}">${esc(t('Kotamı görüntüle'))}</button></section>`;
if(tab==='users')html+=`<section class="panel"><h2>${esc(t('Hesaplar'))} <span class="pill">${users.length}</span></h2>${usersTable(admin)}</section><section class="panel"><h2>${esc(admin?t('Yeni kullanıcı'):t('Yeni müşteri'))}</h2><form id="create-user" class="formgrid"><label>${esc(t('Kullanıcı adı'))}<input name="username" required pattern="(?:[A-Za-z0-9._]|-)+" maxlength="64" autocomplete="off"></label><label>${esc(t('İlk parola (en az 12 karakter)'))}<input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>${admin?`<label>${esc(t('Rol'))}<select name="role"><option value="reseller">${esc(t('Bayi'))}</option><option value="customer">${esc(t('Müşteri'))}</option><option value="superadmin">${esc(t('Sistem yöneticisi'))}</option></select></label><label>${esc(t('Bayi (müşteri için, isteğe bağlı)'))}<select name="reseller_id"><option value="">${esc(t('Yok'))} · ${esc(t('doğrudan yönetici'))}</option>${users.filter(u=>u.role==='reseller'&&u.enabled).map(u=>`<option value="${esc(u.id)}">${esc(u.username)}</option>`).join('')}</select></label>`:''}<button class="primary">${esc(t('Hesabı oluştur'))}</button></form><p class="footnote">${esc(t('Bayisiz müşteri doğrudan size bağlanır (bayi kotası uygulanmaz). Yeni bayi kotaları sıfırdır; bayi müşterisi eklemeden önce kota tanımlayın.'))}</p></section><div id="editor"></div>`;
document.querySelector('#content').innerHTML=html;updateHealthBanner();if(tab==='health'&&admin){bindHealthActions();const resHost=document.querySelector('#resource-usage');if(resHost&&window.KatmanResources)window.KatmanResources.mount(resHost);const upHost=document.querySelector('#site-uptime');if(upHost&&window.KatmanUptime)window.KatmanUptime.mountAdmin(upHost)}if(tab==='waf'&&admin)bindWafActions();if(tab==='mail'&&admin)bindMailActions();if(tab==='security')bindSecurity();if(tab==='audit'&&admin)bindAudit();const role=document.querySelector('[name=role]');if(role){const syncRole=()=>{const owner=document.querySelector('[name=reseller_id]');owner.disabled=role.value!=='customer';owner.required=role.value==='customer';owner.closest('label').classList.toggle('inactive-field',owner.disabled)};role.addEventListener('change',syncRole);syncRole();}document.querySelector('#refresh').onclick=()=>{if(tab==='reconcile'&&admin){recon=null;reconError='';loadReconcile(reconOffset)}else load()};document.querySelector('#new-site')?.addEventListener('click',()=>{newSiteOpen=!newSiteOpen;if(newSiteOpen){newSiteRequest=crypto.randomUUID();clearTimeout(poll)}render()});bindActions();if(tab==='reconcile'&&admin)bindReconcile();if(dbOpen&&document.getElementById('databases-'+dbOpen))databaseEditor(dbOpen);}
function reconcilePanel(){
 const report=recon;
 const head=`<section class="panel"><h2>${esc(t('Tutarlılık raporu'))} <span class="pill">${esc(t('salt okunur'))}</span></h2><p class="muted">${esc(t('Veritabanı kayıtları ile MariaDB envanteri karşılaştırılır. Bu görünüm hiçbir kaydı onarmaz, silmez veya yeniden oluşturmaz; yalnızca farkları listeler. Onarım için yerel yönetici incelemesi gerekir.'))}</p>${report?`<p class="footnote">${esc(t('Oluşturulma: {tarih}',{tarih:date(report.generated_at)}))}</p>`:''}</section>`;
 if(!report)return head+`<section class="panel">${reconError?`<div class="notice danger"><strong>${esc(t('Rapor alınamadı.'))}</strong><p>${esc(reconError)}</p><button id="recon-retry" class="quiet" type="button">${esc(t('Tekrar dene'))}</button></div>`:'<p class="empty">'+esc(t('Rapor yükleniyor…'))+'</p>'}</section>`;
 const counts=report.counts||{},errors=report.errors??report.inventory_error??0,siteInfo=report.sites||{},items=report.items||[];
 const countRows=Object.keys(reconCategories).map(k=>`<tr><td>${esc(reconCategories[k])} <code>${esc(k)}</code></td><td>${esc(counts[k]||0)}</td></tr>`).join('');
 const itemRows=items.length?items.map(it=>`<tr><td>${esc(reconCategories[it.category]||reconExtra[it.category]||it.category)}</td><td><code>${esc(it.site_id)}</code></td><td>${it.name?`<code>${esc(it.name)}</code>`:'—'}</td><td>${it.status?esc(dbStatuses[it.status]||it.status):'—'}</td><td>${it.detail?esc(it.detail):'—'}</td></tr>`).join(''):`<tr><td colspan="5">${esc(t('Fark bulunamadı.'))}</td></tr>`;
 const checked=siteInfo.checked||0,offset=siteInfo.offset||0,total=siteInfo.total||0,from=checked?offset+1:0,to=offset+checked;
 return head+`<section class="panel"><div class="row"><h2>${esc(t('Kategori sayıları'))}</h2><span class="pill ${errors?'warn':''}">${esc(t('Envanter hatası: {n}',{n:errors}))}</span></div><div class="tablewrap"><table><thead><tr><th>${esc(t('Kategori'))}</th><th>${esc(t('Adet'))}</th></tr></thead><tbody>${countRows}</tbody></table></div>${errors?'<p class="footnote">'+esc(t('Envanter hataları raporu eksik bırakabilir; hiçbir onarım denenmedi.'))+'</p>':''}</section><section class="panel"><h2>${esc(t('Bulunan farklar'))} <span class="pill">${items.length}</span></h2><div class="tablewrap"><table><thead><tr><th>${esc(t('Kategori'))}</th><th>${esc(t('Site'))}</th><th>${esc(t('Veritabanı'))}</th><th>${esc(t('Kayıt durumu'))}</th><th>${esc(t('Ayrıntı'))}</th></tr></thead><tbody>${itemRows}</tbody></table></div><div class="row"><button id="recon-prev" class="quiet" type="button" ${offset>0?'':'disabled'}>${esc(t('Önceki sayfa'))}</button><span class="muted">${uiRich(t('{ilk}–{son} / {toplam} site'),{ilk:from,son:to,toplam:total})} · ${esc(t('sayfa başına {sinir}',{sinir:siteInfo.limit||RECON_LIMIT}))}</span><button id="recon-next" class="quiet" type="button" ${siteInfo.truncated===true?'':'disabled'}>${esc(t('Sonraki sayfa'))}</button></div></section>`;
}
function bindReconcile(){
 const retry=document.querySelector('#recon-retry');if(retry)retry.onclick=()=>{recon=null;reconError='';loadReconcile(reconOffset)};
 const prev=document.querySelector('#recon-prev');if(prev)prev.onclick=()=>loadReconcile(Math.max(0,reconOffset-RECON_LIMIT));
 const next=document.querySelector('#recon-next');if(next)next.onclick=()=>{const step=recon&&recon.sites?recon.sites.next_offset:null;if(typeof step==='number')loadReconcile(step)};
 if(!recon&&!reconBusy&&!reconError)loadReconcile(reconOffset);
}
async function loadReconcile(offset){
 if(me.role!=='superadmin')return;
 reconBusy=true;reconError='';reconOffset=offset;render();
 try{recon=await api('/admin/reconcile?limit='+RECON_LIMIT+'&offset='+offset)}
 catch(error){if(error.name!=='AbortError'){recon=null;reconError=error.message}}
 finally{reconBusy=false;if(tab==='reconcile'&&me)render()}
}
function bindForm(id,fn){const form=document.getElementById(id);if(!form)return;form.onsubmit=async e=>{e.preventDefault();const b=form.querySelector('button[type=submit],button:not([type=button])');b.disabled=true;const error=form.querySelector('.form-error');if(error)error.hidden=true;try{await fn(Object.fromEntries(new FormData(form)))}catch(e){if(e.name!=='AbortError'){if(error){error.textContent=e.message;error.hidden=false}else tell(e.message,true)}}finally{b.disabled=false}}}
function eligibleCustomers(){return users.filter(u=>u.role==='customer'&&u.enabled&&(me.role==='reseller'||!u.reseller_id||users.some(r=>r.id===u.reseller_id&&r.enabled)))}
function siteForm(){const customers=eligibleCustomers();return `<section class="panel new-site-panel"><p class="eyebrow">${esc(t('YENİ UYGULAMA'))}</p><h2>${esc(t('Site oluştur'))}</h2><p class="muted">${esc(t('Sunucuda başlangıç uygulaması kurulur. .test adlarında yerel DNS ve yerel CA sertifikası otomatik hazırlanır; gerçek alan adları dış yapılandırma bekler. Müşteri hesapları kendi başına site oluşturamaz.'))}</p><form id="create-site" class="formgrid"><label>${esc(t('Alan adı'))}<input name="domain" required maxlength="128" placeholder="uygulama.example.com" autocomplete="off"><small>${esc(t('URL, port, yol ve www öneki kullanmayın. IDN adları ASCII biçimine çevrilir. Yerel test için benzersiz .test adı kullanın.'))}</small></label><label>${esc(t('Uygulama türü'))}<select name="kind" id="site-kind"><option value="php">PHP · FPM</option><option value="node">Node.js · PM2</option><option value="python">Python · PM2</option><option value="dotnet">.NET · PM2</option></select></label><label>${esc(t('Müşteri'))}<select name="owner_id" required><option value="">${esc(t('Müşteri seçin'))}</option>${customers.map(u=>`<option value="${esc(u.id)}">${esc(u.username)}</option>`).join('')}</select>${customers.length?'':'<small>'+esc(t('Önce kullanıcılar bölümünden etkin bir müşteri oluşturun.'))+'</small><button type="button" id="site-customer-setup" class="quiet">'+esc(t('Kullanıcıları aç'))+'</button>'}</label><label>${esc(t('Kaynak profili'))}<select name="profile"><option value="micro">Micro · 128 MiB / 250 milliCPU</option><option value="small">Small · 256 MiB / 500 milliCPU</option></select><small id="site-profile-note">${esc(t('PHP: Micro 4, Small 8 FPM süreci; süreç başına 256/512 MiB. CPU ve bellek cgroup ile sınırlanır.'))}</small></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit" ${customers.length?'':'disabled'}>${esc(t('Kaynakları ayır ve kurulumu başlat'))}</button></form><p class="footnote">${esc(t('Kota başarısız kurulumda korunur. Tekrar göndermek aynı siteyi iki kez oluşturmaz. Geliştirme sunucusu yeni siteler için toplam 512 MiB / 1000 milliCPU rezervasyonuna izin verir.'))}</p></section>`}
function bindActions(){bindUserRows(document);document.querySelectorAll('[data-php]').forEach(b=>b.onclick=()=>phpEditor(b.dataset.php));document.querySelectorAll('[data-waf-toggle]').forEach(b=>b.onclick=async()=>{const id=b.dataset.wafToggle,disabled=b.dataset.wafDisabled==='true',enable=!disabled;if(!enable&&!await uiConfirm({title:N_('WAF kapatılsın mı?'),body:N_('Bu sitenin güvenlik duvarı koruması kapatılsın mı? Site savunmasız kalır.'),confirmLabel:N_('Korumayı kapat'),danger:true}))return;b.disabled=true;try{await api('/sites/'+encodeURIComponent(id)+'/waf','POST',{enabled:enable});tell(enable?t('Site WAF koruması açıldı.'):t('Site WAF koruması kapatıldı.'));await load()}catch(error){tell(error.message,true);b.disabled=false}});const healthOpen=document.querySelector('#health-banner [data-health-open]');if(healthOpen)healthOpen.onclick=()=>{tab='health';load()};document.querySelectorAll('[data-network-action]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{await api('/sites/'+b.dataset.networkSite+'/local-network'+(b.dataset.networkAction==='configure'?'':'/'+b.dataset.networkAction),'POST',{request_id:crypto.randomUUID()});tell(t('Yerel DNS / TLS işlemi sıraya alındı.'));await load()}catch(error){tell(error.message,true);b.disabled=false}});document.querySelectorAll('[data-releases]').forEach(b=>b.onclick=()=>releaseEditor(b.dataset.releases));document.querySelectorAll('[data-databases]').forEach(b=>b.onclick=()=>{const id=b.dataset.databases,target=document.getElementById('databases-'+id);if(dbOpen===id){dbOpen=null;dbData=null;dbDelete=null;dbRotate=null;if(dbSecret&&dbSecret.site===id)dbSecret=null;if(target)target.innerHTML=''}else{const previous=dbOpen;dbOpen=id;dbData=null;dbDelete=null;dbRotate=null;dbSecret=null;if(previous&&previous!==id){const stale=document.getElementById('databases-'+previous);if(stale)stale.innerHTML=''}if(target)target.innerHTML='<p class="empty">'+esc(t('Veritabanları yükleniyor…'))+'</p>';databaseEditor(id)}document.querySelectorAll('[data-databases]').forEach(x=>x.setAttribute('aria-expanded',String(x.dataset.databases===dbOpen)))});document.querySelector('#site-kind')?.addEventListener('change',e=>{const notes={php:t('PHP: Micro 4, Small 8 FPM süreci; süreç başına 256/512 MiB. CPU ve bellek cgroup ile sınırlanır.'),app:t('Uygulama: Micro 128 MiB / 0,25 CPU; Small 256 MiB / 0,5 CPU. Bellek sınırı uygulamanın Ayarlar bölümünden değişir.')};document.querySelector('#site-profile-note').textContent=e.target.value==='php'?notes.php:notes.app});document.querySelector('#site-customer-setup')?.addEventListener('click',()=>{newSiteOpen=false;tab='users';load()});bindForm('create-site',async d=>{const result=await api('/sites','POST',{...d,request_id:newSiteRequest});newSiteOpen=false;tell(t('Kurulum sıraya alındı · {no}',{no:result.id.slice(0,8)}));tab='jobs';await load()});document.querySelectorAll('[data-retry-site]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{await api('/sites/'+encodeURIComponent(b.dataset.retrySite)+'/retry','POST');tell(t('Mevcut rezervasyon yeniden kullanılarak kurulum sıraya alındı.'));tab='jobs';await load()}catch(e){tell(e.message,true);b.disabled=false}});bindForm('create-user',async d=>{if(me.role==='reseller'){d.role='customer';d.reseller_id=me.id}else if(d.role!=='customer'||!d.reseller_id)d.reseller_id=null;await api('/users','POST',d);tell(t('Kullanıcı oluşturuldu.'));await load()});document.querySelectorAll('[data-job]').forEach(b=>b.onclick=async()=>{if(!await uiConfirm({body:t('{islem} işlemi sıraya alınsın mı?',{islem:operations[b.dataset.job]}),confirmLabel:N_('Sıraya al')}))return;b.disabled=true;try{await api('/jobs','POST',{operation:b.dataset.job,...(b.dataset.quota?{quota:b.dataset.quota}:{})});tell(t('İş sıraya alındı.'));tab='jobs';await load()}catch(e){tell(e.message,true);b.disabled=false}});document.querySelectorAll('[data-owner]').forEach(f=>f.onsubmit=async e=>{e.preventDefault();try{await api(`/sites/${encodeURIComponent(f.dataset.owner)}/owner`,'PUT',{owner_id:new FormData(f).get('owner_id')||null});tell(t('Site sahibi güncellendi.'));await load()}catch(e){tell(e.message,true)}});sites.filter(s=>s.kind&&s.state==='ready').forEach(s=>{bindForm('public-dns-on-'+s.id,async d=>{await api('/sites/'+encodeURIComponent(s.id)+'/public-dns','POST',{enabled:true,hostname:s.domain,confirm:d.confirm});tell(t('Genel DNS açıldı · https://{alan}',{alan:s.domain}));await load()});bindForm('public-dns-off-'+s.id,async d=>{await api('/sites/'+encodeURIComponent(s.id)+'/public-dns','POST',{enabled:false,confirm:d.confirm});tell(t('Genel DNS kapatıldı; CNAME kaldırıldı.'));await load()})});}
/* Hesaplar tablosu satır düğmeleri; KatmanTable yeniden çizince tekrar bağlanır. */
function bindUserRows(root){root.querySelectorAll('[data-toggle]').forEach(b=>b.onclick=async()=>{const u=users.find(u=>u.id===b.dataset.toggle);if(!await uiConfirm({body:u.enabled?t('{kullanici} hesabının erişimi kapatılsın mı?',{kullanici:u.username}):t('{kullanici} hesabının erişimi açılsın mı?',{kullanici:u.username}),confirmLabel:u.enabled?N_('Erişimi kapat'):N_('Erişimi aç'),danger:u.enabled}))return;try{await api('/users/'+u.id,'PATCH',{enabled:!u.enabled});tell(t('Erişim güncellendi.'));await load()}catch(e){tell(e.message,true)}});root.querySelectorAll('[data-password]').forEach(b=>b.onclick=()=>{document.querySelector('#editor').innerHTML=`<section class="panel"><h2>${esc(users.find(u=>u.id===b.dataset.password).username)} · ${esc(t('Parola sıfırla'))}</h2><p class="muted">${esc(t('Bu işlem kullanıcının mevcut oturumlarını sonlandırır.'))}</p><form id="reset-password" class="formgrid"><label>${esc(t('Yeni parola'))}<input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="256" required></label><button>${esc(t('Yeni parolayı kaydet'))}</button></form></section>`;document.querySelector('#editor input').focus();bindForm('reset-password',async d=>{await api('/users/'+b.dataset.password,'PATCH',d);tell(t('Parola güncellendi.'));await load()})});root.querySelectorAll('[data-quota-user]').forEach(b=>b.onclick=()=>quotaEditor(b.dataset.quotaUser));root.querySelectorAll('[data-twofa-reset]').forEach(b=>b.onclick=async()=>{if(!await uiConfirm({body:t('{kullanici} için iki adımlı doğrulama sıfırlansın mı? Oturumları kapatılır.',{kullanici:b.dataset.twofaName}),confirmLabel:N_('Sıfırla'),danger:true}))return;b.disabled=true;try{await api('/admin/users/'+encodeURIComponent(b.dataset.twofaReset)+'/2fa/reset','POST');tell(t('İki adımlı doğrulama sıfırlandı.'));await load()}catch(e){tell(e.message,true);b.disabled=false}});}
async function quotaEditor(id){try{const q=await api('/resellers/'+id+'/quota');const labels={max_customers:t('Müşteri sayısı'),max_sites:t('Site sayısı'),ram_mb:'RAM (MiB)',cpu_millis:'CPU (milliCPU)'};document.querySelector('#editor').innerHTML=`<section class="panel"><h2>${esc(users.find(u=>u.id===id)?.username||me.username)} · ${esc(t('Bayi kotası'))}</h2><p class="muted">${esc(t('Kullanılan rezervasyonlar ve yeni hesaplar için üst sınırlar.'))}</p><form id="quota" class="quota">${Object.entries(labels).map(([k,l])=>`<label>${l} · ${esc(t('kullanılan: {n}',{n:q.usage[k]}))}<input name="${k}" type="number" min="${esc(q.usage[k])}" max="${k.startsWith('max_')?10000:1000000}" value="${esc(q.limits[k])}" required ${me.role!=='superadmin'?'disabled':''}></label>`).join('')}${me.role==='superadmin'?'<button>'+esc(t('Kotayı kaydet'))+'</button>':''}</form></section>`;document.querySelector('#editor').scrollIntoView({behavior:'smooth'});bindForm('quota',async d=>{await api('/resellers/'+id+'/quota','PUT',Object.fromEntries(Object.entries(d).map(([k,v])=>[k,Number(v)])));tell(t('Kota güncellendi.'));await load()})}catch(e){tell(e.message,true)}}
/* Server-wide admin data (backups, health, WAF, 2FA) feeds only a few pages;
 * plain navigation to any other page reuses a copy younger than 30 s. */
const UI_ADMIN_DATA_TABS=['dashboard','health','security','backups','waf','settings'];
let uiAdminDataAt=0;
/* Fields the user changed on the page. The timed refresh leaves the page alone
   while one of them still differs from what was painted, or while a text field
   has the focus; the data itself is refreshed anyway. */
const uiTouched=new Set();
['input','change'].forEach(type=>document.addEventListener(type,e=>{if(e.target.closest&&e.target.closest('#content'))uiTouched.add(e.target)},true));
function uiFieldDirty(el){
 if(el.type==='search')return false;
 if(el.type==='checkbox'||el.type==='radio')return el.checked!==el.defaultChecked;
 if(el.type==='file')return el.files.length>0;
 if(el.tagName==='SELECT')return el.selectedIndex!==Math.max(0,Array.from(el.options).findIndex(o=>o.defaultSelected));
 return Boolean(el.isContentEditable)||el.value!==el.defaultValue;
}
function uiEditing(){
 const a=document.activeElement;
 if(a&&root.contains(a)&&(a.isContentEditable||/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName))&&!['checkbox','radio'].includes(a.type))return true;
 if(document.querySelector('#content #enroll-form'))return true;
 for(const el of uiTouched){if(!el.isConnected)uiTouched.delete(el);else if(uiFieldDirty(el))return true}
 return false;
}
/* An open tool of a domain (Dosyalar, Node.js, SSL …) loads its own data. The
   timed refresh used to build it anew: back to the root folder, running
   uploads out of sight. */
function uiInUse(){
 return uiEditing()||Boolean(tab==='domains'&&domDetail&&domTabInstance&&document.querySelector('#content [data-domain-tab-host]'));
}
async function load(opts){clearTimeout(poll);const timed=Boolean(opts&&opts.poll),hold=timed&&uiInUse();const reuse=Boolean(opts&&opts.nav===true&&uiAdminDataAt&&Date.now()-uiAdminDataAt<30000&&!UI_ADMIN_DATA_TABS.includes(tab)&&backups&&health);controller?.abort();controller=new AbortController();const current=++epoch;if(!hold){if(!uiHoldRender()&&!uiPageInstance)shell();}try{const [s,j,u,b,h,w,k,t2,q2]=await Promise.all([api('/sites'),api('/jobs'),me.role!=='customer'?api('/users'):Promise.resolve({users:[]}),reuse?Promise.resolve(backups):me.role==='superadmin'?api('/admin/backups').catch(e=>{backupError=e.message;return null}):Promise.resolve(null),reuse?Promise.resolve(health):me.role==='superadmin'?api('/admin/health/overview').catch(e=>{healthError=e.message;return null}):Promise.resolve(null),reuse?Promise.resolve(waf):me.role==='superadmin'?api('/admin/waf').catch(e=>{wafError=e.message;return null}):Promise.resolve(null),reuse?Promise.resolve(soak):me.role==='superadmin'?api('/admin/waf/soak').catch(e=>{soakError=e.message;return null}):Promise.resolve(null),reuse?Promise.resolve(admin2fa):me.role==='superadmin'?api('/admin/2fa/users').catch(()=>null):Promise.resolve(null),api('/auth/2fa/status').catch(()=>null)]);if(current!==epoch||!me)return;brandLoad(false);sites=s.sites;jobs=j.jobs;users=u.users;if(!reuse)uiAdminDataAt=Date.now();backups=b;backupError='';health=h;uiLiveApply();if(!uiLive.timer)uiLiveSchedule();healthError=h?'':healthError;waf=w;wafError=w?'':wafError;soak=k;soakError=k?'':soakError;admin2fa=t2;twofa=q2;if(!(hold&&uiInUse())){if(!uiHoldRender())render();}else uiRefreshChrome();const busyJobs=jobs.some(j=>['queued','running','pending','provisioning'].includes(j.status))||(backups?.runs||[]).some(r=>['queued','running'].includes(r.status));if(!newSiteOpen&&(busyJobs||tab==='health'||me.role==='superadmin'))poll=setTimeout(()=>load({poll:true}),busyJobs?5000:60000)}catch(e){if(e.name==='AbortError'||current!==epoch)return;if(hold&&uiInUse()){poll=setTimeout(()=>load({poll:true}),60000);return}const content=document.querySelector('#content');if(content){content.innerHTML='<div class="notice"><strong>'+esc(t('Veriler yüklenemedi.'))+'</strong><p id="load-error"></p><button id="retry">'+esc(t('Tekrar dene'))+'</button></div>';document.querySelector('#load-error').textContent=e.message;document.querySelector('#retry').onclick=()=>load()}}}
/* "Şifremi unuttum": the request answer never says whether an account exists.
 * The reset link carries its single-use token in the URL fragment (never sent
 * to the server or logged); it is read once and removed from the address bar. */
let resetToken='';
/* The entry pages share one frame: the form, and next to it the panel's idea as
   a picture: every service is a layer of its own and settles into place. */
function loginArt(){
 const faces=[
  ['DNS','<circle cx="110" cy="110" r="22"/><circle cx="44" cy="52" r="11"/><circle cx="178" cy="46" r="11"/><circle cx="50" cy="172" r="11"/><circle cx="174" cy="176" r="11"/><path d="M52 60l41 36M169 54l-42 40M58 165l36-39M166 168l-39-42"/>'],
  [t('E-posta'),'<rect x="42" y="58" width="136" height="104" rx="10"/><path d="M46 68l64 50 64-50"/>'],
  [t('Veritabanı'),'<rect x="36" y="44" width="148" height="132" rx="8"/><path d="M36 78h148M36 111h148M36 144h148M86 44v132"/>'],
  [t('Site'),'<rect x="30" y="34" width="160" height="152" rx="10"/><path d="M30 66h160M52 92h62M52 112h42M52 154h62"/><rect x="132" y="88" width="38" height="70" rx="6"/><circle cx="47" cy="50" r="3"/><circle cx="60" cy="50" r="3"/><circle cx="73" cy="50" r="3"/>']];
 const iso='matrix(.866 .5 -.866 .5 0 0)';
 return `<svg viewBox="0 0 560 640" focusable="false">${faces.map(([name,face],i)=>`<g transform="translate(230 ${372-i*112})"><g class="la-plate la-${i}"><g transform="translate(0 16)"><rect class="la-side" transform="${iso}" width="220" height="220" rx="24"/></g><rect class="la-top" transform="${iso}" width="220" height="220" rx="24"/><g class="la-face" transform="${iso}">${face}</g><path class="la-lead" d="M184 110h46"/><text x="240" y="115">${esc(name)}</text></g></g>`).join('')}</svg>`;
}
function loginShell(title,desc,inner){
 const b=shellBrand||brandDefaults();
 const support=b.support_email?`<a href="mailto:${esc(b.support_email)}">${esc(b.support_email)}</a>`:'';
 return `<main class="login"><div class="login-side"><div class="login-brand">${brand()}</div><section class="login-card"><h1>${esc(title)}</h1><p class="login-description">${esc(desc)}</p>${inner}</section><p class="login-footer"><span>${esc(b.footer_text||b.name)}</span>${support}</p></div><div class="login-art" aria-hidden="true">${loginArt()}</div></main>`;
}
function forgotView(){
 root.innerHTML=loginShell(t('Şifremi unuttum'),t('Kullanıcı adınızı veya hesabınızdaki e-posta adresini girin. Hesap bulunursa sıfırlama bağlantısı e-posta adresine gönderilir (30 dakika geçerli).'),`<form id="forgot-form"><label>${esc(t('Kullanıcı adı veya e-posta'))}<input name="identifier" required maxlength="254" autocomplete="username" autofocus></label><p class="form-error" role="alert" hidden></p><button class="primary login-submit" type="submit">${esc(t('Bağlantı gönder'))} ${icon('arrow')}</button></form><button class="quiet" type="button" id="forgot-back">${esc(t('Girişe dön'))}</button>`);
 document.querySelector('#forgot-back').onclick=()=>loginView();
 bindForm('forgot-form',async d=>{await api('/browser/password-reset/request','POST',{identifier:String(d.identifier||'').trim()});root.innerHTML=loginShell(t('E-postanızı kontrol edin'),t('Bu bilgilerle eşleşen bir hesap varsa parola sıfırlama bağlantısı hesabın e-posta adresine gönderildi. Birkaç dakika içinde gelmezse istenmeyen posta klasörünü kontrol edin.'),'<button class="primary login-submit" type="button" id="forgot-done">'+esc(t('Girişe dön'))+'</button>');document.querySelector('#forgot-done').onclick=()=>loginView()});
}
function resetView(){
 root.innerHTML=loginShell(t('Yeni parola belirleyin'),t('En az 12 karakter; kullanıcı adınızı içermemeli. Parola değişince tüm açık oturumlar kapanır; iki adımlı doğrulama açıksa girişte yine istenir.'),`<form id="reset-form"><label>${esc(t('Yeni parola'))}<input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password" autofocus></label><label>${esc(t('Yeni parola (tekrar)'))}<input type="password" name="confirm" required minlength="12" maxlength="256" autocomplete="new-password"></label><p class="form-error" role="alert" hidden></p><button class="primary login-submit" type="submit">${esc(t('Parolayı kaydet'))} ${icon('arrow')}</button></form><button class="quiet" type="button" id="reset-back">${esc(t('Girişe dön'))}</button>`);
 document.querySelector('#reset-back').onclick=()=>{resetToken='';loginView()};
 bindForm('reset-form',async d=>{if(String(d.password||'')!==String(d.confirm||''))throw Error(t('Parolalar eşleşmiyor.'));await api('/browser/password-reset/confirm','POST',{token:resetToken,password:String(d.password||'')});resetToken='';root.innerHTML=loginShell(t('Parolanız değişti'),t('Yeni parolanızla giriş yapabilirsiniz.'),'<button class="primary login-submit" type="button" id="reset-done">'+esc(t('Girişe git'))+'</button>');document.querySelector('#reset-done').onclick=()=>loginView()});
}
function takeResetToken(){const h=location.hash||'';if(!h.startsWith('#reset='))return false;const value=h.slice(7);try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}if(!/^[A-Za-z0-9_-]{20,128}$/.test(value))return false;resetToken=value;return true}
async function start(){try{takeNotice();const resetting=takeResetToken();await brandLoad(true);const s=await api('/browser/session');setup=s.setup_required;csrf=csrfCookie();if(resetting){setup=s.setup_required;csrf=csrfCookie();resetView();return}try{me=await api('/auth/me')}catch{me=null}if(s.mfa_stage){mfaStage=s.mfa_stage;mfaUser=s.mfa_user||'';mfaRecovery=false;mfaView()}else if(me){await uiPrefsLoad();if(!me)return;const deep=uiParseHash();if(deep&&deep.key&&uiRouteKeyValid(deep.key))tab=deep.key;else if(deep&&(deep.invalid||deep.disabled)){uiHashToast();uiSetHash('dashboard')}else if(!deep)tab=uiLandingTab();await load()}else loginView()}catch(e){root.innerHTML=loginShell(t('Bağlantı kurulamadı'),'','<p id="start-error"></p><button class="primary login-submit" type="button" id="retry">'+esc(t('Tekrar dene'))+'</button>');document.querySelector('#start-error').textContent=e.message;document.querySelector('#retry').onclick=start}}
start();

async function releaseEditor(id){
 clearTimeout(poll);
 try{
  const history=await api('/sites/'+id+'/releases');
  const site=sites.find(s=>s.id===id),target=document.getElementById('releases-'+id);
  target.innerHTML=`<section class="deployment-editor"><h3>${esc(t('Proje dağıt'))}</h3><p class="muted">${esc(t('ZIP içine proje klasörünü değil içeriğini koyun; giriş dosyası (PHP’de index.php) kökte olmalı. ZIP en fazla 12 MiB; açılmış dosyalar en fazla 24 MiB / 1500 dosya. PHP: hazır index.php ve vendor.'))}</p><form id="release-form-${esc(id)}" class="formgrid"><label>${esc(t('Kaynak'))}<select name="source"><option value="zip">${esc(t('ZIP yükle'))}</option><option value="github">${esc(t('Herkese açık GitHub dalı'))}</option></select></label><label>${esc(t('ZIP dosyası'))}<input name="zip" type="file" accept=".zip,application/zip"></label><label>${esc(t('GitHub deposu'))}<input name="repository" type="url" placeholder="https://github.com/owner/repo" maxlength="180"></label><label>${esc(t('Dal'))}<input name="branch" value="main" maxlength="100"></label><label>${esc(t('Sağlık yolu (HTTP 200)'))}<input name="health_path" value="/" required pattern="/[A-Za-z0-9/_-]*" maxlength="101"></label><button class="primary">${esc(t('Dağıtımı başlat'))}</button></form><p class="footnote">${esc(t('Mevcut sürüm hazırlık hatasında korunur. Yerel DNS / TLS durumu site kartında gösterilir. Etkin + önceki 2 sürüm saklanır; loglara sır yazmayın.'))}</p><h3>${esc(t('Sürümler'))}</h3>${history.releases.length?history.releases.map(r=>`<div class="release-row"><p><code>${esc(r.id.slice(0,8))}</code> · ${esc(r.source)} · ${esc(statuses[r.state]||r.state)} · ${esc(r.stage)} ${history.active_release===r.id?'<span class="pill">'+esc(t('Yayında'))+'</span>':''}</p>${r.state==='ready'&&r.retained&&r.source!=='rollback'&&history.active_release!==r.id?`<button class="quiet" data-rollback="${esc(r.id)}">${esc(t('Bu sürüme dön'))}</button>`:''}${r.logs?`<details><summary>${esc(t('Derleme günlüğü'))}</summary><pre class="deployment-log">${esc(r.logs)}</pre></details>`:''}</div>`).join(''):'<p class="empty">'+esc(t('Henüz proje dağıtılmadı.'))+'</p>'}</section>`;
  const form=document.getElementById('release-form-'+id);let requestId=crypto.randomUUID();
  const sync=()=>{const github=form.elements.source.value==='github';form.elements.zip.disabled=github;form.elements.zip.required=!github;form.elements.repository.disabled=!github;form.elements.repository.required=github;form.elements.branch.disabled=!github;};form.elements.source.onchange=sync;sync();
  form.onsubmit=async e=>{e.preventDefault();const button=form.querySelector('button');button.disabled=true;
   try{const source=form.elements.source.value,file=form.elements.zip.files[0];if(source==='zip'&&(!file||file.size>12582912))throw Error(t('12 MiB altında bir ZIP seçin.'));const options={request_id:requestId,source,repository:source==='github'?form.elements.repository.value:null,branch:form.elements.branch.value||'main',install:false,build:false,start:'server',health_path:form.elements.health_path.value};
    const response=await fetch('/sites/'+id+'/releases',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/zip','X-CSRF-Token':csrf,'X-Deployment-Options':JSON.stringify(options)},body:source==='zip'?file:undefined});const result=await response.json();if(!response.ok)throw Error(result.detail||errors[response.status]);tell(t('Proje dağıtımı sıraya alındı.'));tab='jobs';await load();
   }catch(error){tell(error.message,true);button.disabled=false;}
  };
  target.querySelectorAll('[data-rollback]').forEach(b=>b.onclick=async()=>{if(!await uiConfirm({body:N_('Bu doğrulanmış sürüm yayına alınsın mı?'),confirmLabel:N_('Yayına al')}))return;try{await api('/sites/'+id+'/rollback','POST',{request_id:crypto.randomUUID(),release_id:b.dataset.rollback});tell(t('Geri alma sıraya alındı.'));tab='jobs';await load();}catch(error){tell(error.message,true);}});
 }catch(error){tell(error.message,true);}
}

function backupBytes(value){const n=Number(value||0);if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1).replace('.', ',')+' KiB';if(n<1073741824)return (n/1048576).toFixed(1).replace('.', ',')+' MiB';return (n/1073741824).toFixed(1).replace('.', ',')+' GiB'}
let healthResolved=null;
const healthRules=uiLazyT({disk_quota:N_('Abonelik disk kotası'),db_quota:N_('Abonelik veritabanı kotası'),mail_quota:N_('Abonelik posta kotası'),disk_used:N_('Disk'),disk_forecast:N_('Disk tahmini'),inode_used:'Inode',mem_available:N_('Bellek'),swap_used:N_('Takas'),load1:N_('Yük'),oom_kill:'OOM',control_api_down:N_('Kontrol API'),control_api_5xx:'API 5xx',control_api_latency:N_('API gecikmesi'),job_stuck:N_('İş kuyruğu'),job_failure_spike:N_('İş hataları'),tls_expiry:N_('TLS süresi'),ca_expiry:N_('Yerel CA'),backup_stale:N_('Yedek yaşı'),clp_backup_stale:N_('CloudPanel yedeği (isteğe bağlı)'),dns_drift:'DNS',mariadb_down:'MariaDB',pg_down:'PostgreSQL',collector_stale:N_('Toplayıcı'),container_unhealthy:N_('Kapsayıcı'),site_down:N_('Site yanıt vermiyor'),billing_long_suspension:N_('Uzun süren askı'),billing_issue_failed:N_('Ödeme bildirimi')});
const healthScopes=uiLazyT({host:N_('Sunucu'),global:N_('Genel'),site:N_('Site'),source:N_('Kaynak')});
const healthSeverity=uiLazyT({critical:N_('Kritik'),warning:N_('Uyarı')});
function healthSeries(name,labels){
 if(!health)return null;
 const match=(health.series||[]).find(item=>item.name===name&&Object.entries(labels||{}).every(([key,value])=>String(item.labels[key])===String(value)));
 return match||null;
}
function healthValue(name,labels){const series=healthSeries(name,labels);return series?Number(series.last):null}
function healthNumber(value,suffix=''){
 if(value===null||value===undefined||Number.isNaN(Number(value)))return t('Bilinmiyor');
 const text=Number(value).toLocaleString('tr-TR',{maximumFractionDigits:1});
 return suffix==='%'?'%'+text:text+(suffix||'');
}
function healthSpark(series,label){
 if(!series||!series.points||series.points.length<2)return '<p class="footnote">'+esc(t('Veri bekleniyor.'))+'</p>';
 const points=series.points.slice(-60),values=points.map(p=>Number(p[1]));
 const max=Math.max(...values,1),min=Math.min(...values,0),range=max-min||1,width=120,height=32;
 const step=points.length>1?width/(points.length-1):0;
 const path=points.map((p,i)=>`${i?'L':'M'}${(i*step).toFixed(1)},${(height-3-((Number(p[1])-min)/range)*(height-6)).toFixed(1)}`).join(' ');
 const dots=points.map((p,i)=>`<circle cx="${(i*step).toFixed(1)}" cy="${(height-3-((Number(p[1])-min)/range)*(height-6)).toFixed(1)}" r="0.7"><title>${esc(date(new Date(Number(p[0])*1000)))} · ${esc(Number(p[1]).toLocaleString('tr-TR',{maximumFractionDigits:1}))}</title></circle>`).join('');
 return `<svg class="health-spark" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(t('{etiket} en düşük {min}, en yüksek {max}, son {son}',{etiket:label,min:healthNumber(min),max:healthNumber(max),son:healthNumber(values[values.length-1])}))}"><path d="${path}" fill="none" stroke="currentColor" stroke-width="1.8"/>${dots}</svg>`;
}
/* Live dashboard builders. These live outside the UI-SHELL scanned block on
   purpose: they interpolate real health numbers and must not be re-reviewed as
   shell literals. Every emitted attribute is numeric — no inline style. */
function uiLivePath(series,width,height,bounds){
  const points=(Array.isArray(series)?series:(series&&series.points)||[]).slice(-60);
  const values=points.map(p=>Number(p[1])).filter(v=>Number.isFinite(v));
  if(values.length<2)return {line:'',area:'',has:false};
  /* An optional shared {min,max} lets several series use one y scale; the
     three-argument callers keep their per-series autoscale. */
  const min=bounds&&Number.isFinite(bounds.min)?bounds.min:Math.min(...values);
  const max=bounds&&Number.isFinite(bounds.max)?bounds.max:Math.max(...values);
  const range=max-min||1;
  const step=width/(values.length-1);
  const line=values.map((v,i)=>`${i?'L':'M'}${(i*step).toFixed(1)},${((height-3)-((v-min)/range)*(height-6)).toFixed(1)}`).join(' ');
  return {line,area:line+` L${width},${height} L0,${height} Z`,has:true};
}
function uiRequestRateSeries(){
  const classes=['2xx','3xx','4xx','5xx'];
  const all=classes.map(c=>healthSeries('control_api_http_requests_total',{class:c}));
  if(all.some(s=>!s||!Array.isArray(s.points)||!s.points.length))return [];
  const totals=new Map();
  all.forEach(s=>s.points.forEach(p=>{
    const ts=Number(p[0]),value=Number(p[1]);
    if(Number.isFinite(ts)&&Number.isFinite(value))totals.set(ts,(totals.get(ts)||0)+value);
  }));
  const times=Array.from(totals.keys()).sort((a,b)=>a-b),rates=[];
  for(let i=1;i<times.length;i++){
    const dt=times[i]-times[i-1];
    if(!(dt>0))continue;
    rates.push([times[i],Math.max(0,(totals.get(times[i])-totals.get(times[i-1]))/dt)]);
  }
  return rates;
}
function uiDashNum(value,min,max){
  const n=Number(value);
  return Number.isFinite(n)?n.toLocaleString('tr-TR',{minimumFractionDigits:min,maximumFractionDigits:max}):'—';
}
function uiDashStamp(point){
  const ts=Number(point&&point[0]);
  return Number.isFinite(ts)?new Date(ts*1000).toLocaleTimeString('tr-TR',{hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—';
}
function uiTrafficNum(value){
  const n=Number(value);
  return Number.isFinite(n)?n.toLocaleString('tr-TR',{maximumFractionDigits:1}):'—';
}
/* Pair the two exporter gauges by their sample timestamp. The matched set can
   never be larger than the shorter series, so a late-starting gauge simply
   shortens the shared plot instead of inventing interpolated points. */
function uiTrafficPairs(rxPoints,txPoints){
  const rx=new Map(),tx=new Map();
  rxPoints.forEach(p=>{const ts=Number(p[0]),value=Number(p[1]);if(Number.isFinite(ts)&&Number.isFinite(value))rx.set(ts,value)});
  txPoints.forEach(p=>{const ts=Number(p[0]),value=Number(p[1]);if(Number.isFinite(ts)&&Number.isFinite(value))tx.set(ts,value)});
  const times=Array.from(rx.keys()).filter(ts=>tx.has(ts)).sort((a,b)=>a-b);
  return times.map(ts=>[ts,rx.get(ts),tx.get(ts)]);
}
function uiDashEmptyCard(id,title,legend){
  return `<article class="sk-chart-card" aria-labelledby="${esc(id)}"><div class="sk-chart-head"><h3 id="${esc(id)}">${esc(title)}</h3><span class="sk-legend-item">${esc(legend)}</span></div><p class="sk-chart-caption">${esc(t('Veri bekleniyor.'))}</p></article>`;
}
function uiDashLineCard(id,title,legend,value,caption,series,areaClass,gradientId,width,height){
  const path=uiLivePath(series,width,height);
  if(!path.has)return uiDashEmptyCard(id,title,legend);
  const points=Array.isArray(series)?series:(series&&series.points)||[];
  return `<article class="sk-chart-card" aria-labelledby="${esc(id)}">
   <div class="sk-chart-head"><h3 id="${esc(id)}">${esc(title)}</h3><span class="sk-legend-item"><i class="sk-swatch" aria-hidden="true"></i>${esc(legend)}</span></div>
   <p class="sk-chart-value">${esc(value)} <span class="sk-chart-caption">${esc(caption)}</span></p>
   <svg class="sk-chart-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="${esc(title+' · '+legend)}">
    <defs><linearGradient id="${esc(gradientId)}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="sk-stop-top"/><stop offset="1" class="sk-stop-bottom"/></linearGradient></defs>
    <g class="sk-grid-line"><path d="M0 14H${width}"/><path d="M0 34H${width}"/><path d="M0 54H${width}"/><path d="M0 74H${width}"/></g>
    <path class="${esc(areaClass)}" d="${path.area}"/>
    <path class="sk-chart-line sk-line" d="${path.line}"/>
   </svg>
   <div class="sk-axis" aria-hidden="true"><span>${esc(uiDashStamp(points[0]))}</span><span>${esc(uiDashStamp(points[points.length-1]))}</span></div>
  </article>`;
}
function uiDashBar(value){
  const width=Number.isFinite(Number(value))?Math.max(0,Math.min(100,Number(value))).toFixed(2):'0.00';
  return `<svg class="sk-bar-svg" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect class="sk-bar-track" x="0" y="0" width="100" height="8"/><rect class="sk-bar-fill-svg" x="0" y="0" width="${width}" height="8"/></svg>`;
}
function uiDashResourceCard(mem,disk){
  if(!mem||!Array.isArray(mem.points)||mem.points.length<2)return uiDashEmptyCard('sk-chart-resources',t('Kaynak kullanımı'),t('Bellek · Kök birim'));
  const total=healthValue('host_mem_total_bytes'),available=healthValue('host_mem_available_bytes');
  const used=Number.isFinite(total)&&Number.isFinite(available)?Math.max(0,total-available):null;
  const memPct=Number.isFinite(Number(mem.last))?Number(mem.last):null;
  const diskPct=disk&&Number.isFinite(Number(disk.last))?Number(disk.last):null;
  const gb=v=>uiDashNum(Number(v)/1073741824,1,1);
  const memValue=used!==null?`${gb(used)} / ${gb(total)} GB`:t('Veri bekleniyor.');
  const memAxis=memPct!==null?`%${uiDashNum(memPct,0,1)}`:'—';
  const swapTotal=healthValue('host_swap_total_bytes'),swapUsed=healthValue('host_swap_used_bytes');
  const swapKnown=swapTotal!==null&&swapUsed!==null&&Number.isFinite(swapTotal)&&Number.isFinite(swapUsed);
  const swapPct=swapKnown&&swapTotal>0?100*swapUsed/swapTotal:null;
  const swapValue=!swapKnown?t('Veri bekleniyor.'):swapTotal>0?`${gb(swapUsed)} / ${gb(swapTotal)} GB`:t('Yok');
  const diskValue=diskPct!==null?`%${uiDashNum(diskPct,0,1)}`:t('Veri bekleniyor.');
  return `<article class="sk-chart-card sk-resource-card" aria-labelledby="sk-chart-resources">
   <div class="sk-chart-head"><h3 id="sk-chart-resources">${esc(t('Kaynak kullanımı'))}</h3><span class="sk-legend-item">${esc(t('Bellek'))} · ${esc(t('Takas'))} · ${esc(t('Kök birim'))}</span></div>
   <div class="sk-metric-block">
    <div class="sk-metric-line"><span class="sk-metric-name">${esc(t('Bellek kullanımı'))}</span><span class="sk-metric-value">${esc(memValue)}</span></div>
    ${memPct!==null?uiDashBar(memPct):''}
    <div class="sk-axis" aria-hidden="true"><span>${esc(memAxis)}</span><span>${esc(used!==null?gb(total)+' GB':'—')}</span></div>
   </div>
   <div class="sk-metric-block">
    <div class="sk-metric-line"><span class="sk-metric-name">${esc(t('Takas alanı (swap)'))}</span><span class="sk-metric-value">${esc(swapValue)}</span></div>
    ${swapPct!==null?uiDashBar(swapPct)+`<div class="sk-axis" aria-hidden="true"><span>%${esc(uiDashNum(swapPct,0,1))}</span><span>${esc(gb(swapTotal))} GB</span></div>`:''}
   </div>
   <div class="sk-metric-block">
    <div class="sk-metric-line"><span class="sk-metric-name">${esc(t('Kök birim'))}</span><span class="sk-metric-value">${esc(diskValue)}</span></div>
    ${diskPct!==null?uiDashBar(diskPct):''}
    <div class="sk-axis" aria-hidden="true"><span>${esc(diskPct!==null?'%'+uiDashNum(diskPct,0,1):'—')}</span></div>
   </div>
  </article>`;
}
function uiBuildDashboardCharts(){
  if(!health||!Array.isArray(health.series)||!health.series.length)return '';
  const cpu=healthSeries('host_cpu_percent',{core:'all'});
  const disk=healthSeries('host_disk_used_percent',{mount:'/'});
  const load=healthValue('host_load1');
  const rates=uiRequestRateSeries();
  const cpuCard=uiDashLineCard('sk-chart-cpu',t('Anlık yük'),'CPU',cpu&&Number.isFinite(Number(cpu.last))?'%'+uiDashNum(cpu.last,1,1):'—',t('{n} yük',{n:uiDashNum(load,0,1)}),cpu,'sk-area-cpu','sk-cpuFill',300,84);
  const memCard=uiDashResourceCard(healthSeries('host_mem_used_percent'),disk);
  const reqCard=uiDashLineCard('sk-chart-requests',t('İstek hızı'),t('İstek/s'),rates.length?uiDashNum(rates[rates.length-1][1],0,0):'—',t('istek/s · Kontrol API'),rates,'sk-area-req','sk-reqFill',300,84);
  const diskCard=uiDashLineCard('sk-chart-io',t('Disk doluluk'),t('Doluluk'),disk&&Number.isFinite(Number(disk.last))?'%'+uiDashNum(disk.last,1,1):'—',t('Kök birim'),disk,'sk-area-io','sk-ioFill',300,84);
  return `<section class="sk-monitor-grid" aria-label="${esc(t('İzleme'))}">${cpuCard}${memCard}${reqCard}${diskCard}</section>`;
}
function uiBuildDashboardTraffic(){
  const head=`<div class="sk-card-head"><h2 id="sk-traffic-title">${esc(t('Trafik'))}</h2><span class="sk-legend"><span class="sk-legend-item"><i class="sk-swatch" aria-hidden="true"></i>${esc(t('Gelen'))}</span><span class="sk-legend-item"><i class="sk-swatch sk-swatch-soft" aria-hidden="true"></i>${esc(t('Giden'))}</span></span></div>`;
  const empty=`<section class="sk-card sk-traffic-card sk-traffic-panel" aria-labelledby="sk-traffic-title">${head}<p class="sk-traffic-summary">${esc(t('Trafik verisi bekleniyor.'))}</p></section>`;
  /* The gauge values are bytes per second; MB/s is the only unit shown. */
  const rx=healthSeries('host_net_receive_bytes_per_second',{iface:'all'});
  const tx=healthSeries('host_net_transmit_bytes_per_second',{iface:'all'});
  if(!rx||!tx||!Array.isArray(rx.points)||!Array.isArray(tx.points)||rx.points.length<2||tx.points.length<2)return empty;
  const pairs=uiTrafficPairs(rx.points,tx.points).slice(-60);
  if(pairs.length<2)return empty;
  const rxPoints=pairs.map(p=>[p[0],p[1]/1048576]),txPoints=pairs.map(p=>[p[0],p[2]/1048576]);
  const rxValues=rxPoints.map(p=>p[1]),txValues=txPoints.map(p=>p[1]);
  const peak=Math.max(...rxValues),avg=rxValues.reduce((a,b)=>a+b,0)/rxValues.length,last=rxValues[rxValues.length-1];
  const bounds={min:0,max:Math.max(0.1,...rxValues,...txValues)};
  /* Shared bounds put both gauges on one y axis; neither path invents data. */
  const rxPath=uiLivePath(rxPoints,1000,300,bounds),txPath=uiLivePath(txPoints,1000,300,bounds);
  if(!rxPath.has||!txPath.has)return empty;
  const peakText=uiTrafficNum(peak),avgText=uiTrafficNum(avg),lastText=uiTrafficNum(last);
  const label=t('Trafik · Gelen tepe {gelen} MB/s · Giden son {giden} MB/s',{gelen:peakText,giden:uiTrafficNum(txValues[txValues.length-1])});
  const middle=pairs[Math.floor((pairs.length-1)/2)];
  return `<section class="sk-card sk-traffic-card sk-traffic-panel" aria-labelledby="sk-traffic-title">
   ${head}
   <div class="sk-traffic-body">
    <p class="sk-traffic-summary"><span>${uiRich(t('Tepe {n} MB/s'),{n:`<strong>${esc(peakText)}</strong>`})}</span><span>${uiRich(t('Ortalama {n} MB/s'),{n:`<strong>${esc(avgText)}</strong>`})}</span><span>${uiRich(t('Son {n} MB/s'),{n:`<strong>${esc(lastText)}</strong>`})}</span><span class="sk-summary-note">${esc(t('Tüm fiziksel arayüzler'))}</span></p>
    <div class="sk-traffic-plot">
     <div class="sk-y-axis" aria-hidden="true"><span>${esc(uiTrafficNum(bounds.max))} MB/s</span><span>${esc(uiTrafficNum(bounds.max/2))} MB/s</span><span>0 MB/s</span></div>
     <div class="sk-plot-main">
      <svg class="sk-traffic-svg" viewBox="0 0 1000 300" preserveAspectRatio="none" role="img" aria-label="${esc(label)}">
       <defs><linearGradient id="sk-trafficFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="sk-stop-top"/><stop offset="1" class="sk-stop-bottom"/></linearGradient></defs>
       <g class="sk-grid-line sk-traffic-grid"><path d="M0 0H1000"/><path d="M0 75H1000"/><path d="M0 150H1000"/><path d="M0 225H1000"/><path d="M0 300H1000"/></g>
       <path class="sk-area-traffic" d="${rxPath.area}"/>
       <path class="sk-line" d="${rxPath.line}"/>
       <path class="sk-line-soft" d="${txPath.line}"/>
      </svg>
      <div class="sk-x-axis" aria-hidden="true"><span>${esc(uiDashStamp(pairs[0]))}</span><span>${esc(uiDashStamp(middle))}</span><span>${esc(uiDashStamp(pairs[pairs.length-1]))}</span></div>
     </div>
    </div>
   </div>
  </section>`;
}
/* Live charts: every 3 s the exporter's 3-second samples replace the chart
   series and the chart DOM is patched in place (attributes and text only), so
   nothing is rebuilt, nothing blinks and focus/scroll stay where they are. */
const uiLive={timer:null,since:0,points:[],busy:false};
const UI_LIVE_SERIES=[['cpu','host_cpu_percent',{core:'all'}],['mem','host_mem_used_percent',{}],['mem_free','host_mem_available_bytes',{}],['swap','host_swap_used_percent',{}],['swap_used','host_swap_used_bytes',{}],['disk','host_disk_used_percent',{mount:'/'}],['rx','host_net_receive_bytes_per_second',{iface:'all'}],['tx','host_net_transmit_bytes_per_second',{iface:'all'}],['load','host_load1',{}]];
const UI_LIVE_TARGETS=[['.sk-monitor-grid',()=>uiBuildDashboardCharts()],['.sk-traffic-panel',()=>uiBuildDashboardTraffic()],['.health-panel',()=>healthPanel()]];
function uiLiveApply(){
 if(!health||!Array.isArray(health.series)||uiLive.points.length<2)return;
 UI_LIVE_SERIES.forEach(([key,name,labels])=>{
  const points=uiLive.points.filter(p=>Number.isFinite(Number(p[key]))).map(p=>[Number(p.t),Number(p[key])]);
  if(points.length<2)return;
  let s=healthSeries(name,labels);
  if(!s){s={name,labels:Object.assign({},labels),points:[],last:null};health.series.push(s)}
  s.points=points;s.last=points[points.length-1][1];
 });
}
function uiMorph(a,b){
 if(a.nodeType!==b.nodeType||a.nodeName!==b.nodeName){a.replaceWith(b.cloneNode(true));return}
 if(a.nodeType===3){if(a.nodeValue!==b.nodeValue)a.nodeValue=b.nodeValue;return}
 if(a.nodeType!==1)return;
 Array.from(a.attributes).forEach(at=>{if(!b.hasAttribute(at.name))a.removeAttribute(at.name)});
 Array.from(b.attributes).forEach(at=>{if(a.getAttribute(at.name)!==at.value)a.setAttribute(at.name,at.value)});
 const ac=Array.from(a.childNodes),bc=Array.from(b.childNodes);
 if(ac.length!==bc.length){a.replaceChildren(...bc.map(n=>n.cloneNode(true)));return}
 ac.forEach((n,i)=>uiMorph(n,bc[i]));
}
function uiLivePaint(){
 UI_LIVE_TARGETS.forEach(([sel,build])=>{
  const el=document.querySelector('#content '+sel);if(!el)return;
  const t=document.createElement('template');t.innerHTML=String(build()||'');
  const fresh=t.content.querySelector(sel);if(fresh)uiMorph(el,fresh);
 });
}
function uiLiveWanted(){return !!(me&&me.role==='superadmin'&&!document.hidden&&document.querySelector('#content .sk-monitor-grid,#content .sk-traffic-panel,#content .health-panel,#content .dash-alerts'))}
/* Dashboard open alerts ride the same 3 s live tick (no timer of their own).
   The block and its count are patched only when the alert set changed, so a
   resolved alert disappears without a reload and an idle tick touches no DOM.
   The count mirrors /ui/counts (status 'open', acknowledged excluded). */
function uiAlertsSig(alerts,n){return String(n)+'|'+(alerts||[]).filter(a=>a&&a.status!=='resolved').slice(0,6).map(a=>[a.id,a.status,a.severity,a.rule,a.summary,a.last_seen||a.first_seen].join('\u0001')).join('\u0002')}
function uiLiveAlertsApply(r){
 if(!health||!r||!Array.isArray(r.alerts))return false;
 const c=r.counts||{};
 const open=r.alerts.filter(a=>a&&a.status!=='resolved');
 const n=Math.max(0,uiNum(c.open,open.length)-uiNum(c.acknowledged,open.filter(a=>a.status==='acknowledged').length));
 const before=uiAlertsSig(health.alerts,uiCounts?uiNum(uiCounts.alerts):n);
 health.alerts=open;
 health.counts=Object.assign({},health.counts||{},{open:uiNum(c.open,open.length),acknowledged:uiNum(c.acknowledged,0)});
 if(uiCounts){uiCounts.alerts=n;uiCounts.open_alerts=n}
 return before!==uiAlertsSig(open,n);
}
function uiLiveAlertsPaint(){
 [['.dash-alerts',()=>uiAlertsPanel()],['.stat-grid',()=>uiStatCards()]].forEach(([sel,build])=>{
  const el=document.querySelector('#content '+sel);if(!el)return;
  const t=document.createElement('template');t.innerHTML=String(build()||'');
  const fresh=t.content.querySelector(sel);if(fresh)uiMorph(el,fresh);
 });
 document.querySelectorAll('#content .dash-alerts [data-quick]').forEach(b=>b.onclick=()=>uiQuickRun(b));
 document.querySelectorAll('[data-badge="alerts"]').forEach(el=>{const v=uiBadgeValue('alerts');el.textContent=uiFmtCount(v);el.hidden=!v});
 const dot=document.querySelector('[data-notif-dot]');if(dot)dot.hidden=!uiBadgeValue('alerts');
}
function uiLiveSchedule(){clearTimeout(uiLive.timer);uiLive.timer=setTimeout(uiLiveTick,3000)}
async function uiLiveTick(){
 if(uiLive.busy||!uiLiveWanted()){uiLiveSchedule();return}
 uiLive.busy=true;
 try{
  const wantAlerts=!!document.querySelector('#content .dash-alerts');
  const [r,al]=await Promise.all([api('/admin/metrics/live?since='+encodeURIComponent(String(uiLive.since))),wantAlerts?api('/admin/alerts?status=open').catch(()=>null):Promise.resolve(null)]);
  if(al&&uiLiveAlertsApply(al)&&document.querySelector('#content .dash-alerts'))uiLiveAlertsPaint();
  const fresh=(r&&Array.isArray(r.points)?r.points:[]).filter(p=>p&&Number(p.t)>uiLive.since);
  if(fresh.length){uiLive.points=uiLive.points.concat(fresh).slice(-120);uiLive.since=Number(fresh[fresh.length-1].t);uiLiveApply();uiLivePaint()}
 }catch(_){/* the next tick retries */}
 finally{uiLive.busy=false;uiLiveSchedule()}
}
function healthCard(title,value,note,series,label){
 return `<div class="card health-card"><span class="metric-icon">${icon('health')}</span><span class="muted">${esc(title)}</span><strong class="number">${esc(value)}</strong><small>${esc(note)}</small>${series?healthSpark(series,label||title):''}</div>`;
}
function healthPanel(){
 const status=health?health.status:'degraded';
 const labels={healthy:t('Sağlıklı'),attention:t('Dikkat'),critical:t('Kritik'),degraded:t('Bilinmiyor')};
 const note=health?t('Son güncelleme: {tarih}',{tarih:date(health.generated_at)}):t('İzleme servisi yanıt vermiyor; yalnızca kayıtlı uyarılar gösteriliyor.');
 if(healthError)return `<section class="panel"><h2>${esc(t('Sağlık'))}</h2><div class="notice danger"><strong>${esc(t('Sağlık verisi alınamadı.'))}</strong><p>${esc(healthError)}</p><button class="quiet" type="button" data-health-refresh>${esc(t('Yenile'))}</button></div></section>`;
 if(!health)return '<section class="panel"><h2>'+esc(t('Sağlık'))+'</h2><p class="empty">'+esc(t('Sağlık verisi yükleniyor…'))+'</p></section>';
 const pillow=status==='critical'?'bad':status==='attention'?'warn':'';
 const cpu=healthValue('host_cpu_percent',{core:'all'}),cpuSeries=healthSeries('host_cpu_percent',{core:'all'});
 const memUsed=healthValue('host_mem_used_percent'),memAvailable=healthValue('host_mem_available_bytes'),memTotal=healthValue('host_mem_total_bytes'),memSeries=healthSeries('host_mem_used_percent');
 const swap=healthValue('host_swap_used_percent'),disk=healthValue('host_disk_used_percent',{mount:'/'}),inodes=healthValue('host_inode_used_percent',{mount:'/'});
 const running=healthValue('docker_containers',{state:'running'}),exited=healthValue('docker_containers',{state:'exited'}),unhealthy=healthValue('docker_containers',{state:'unhealthy'});
 const jobsOpen=healthValue('jobs_open'),oldest=healthValue('jobs_oldest_open_seconds'),ok24=healthValue('job_success_total',{window:'24h'}),fail24=healthValue('job_failure_total',{window:'24h'});
 const load=[1,5,15].map(n=>healthValue('host_load'+n)).filter(v=>v!==null).map(v=>healthNumber(v)).join(' / ')||t('Bilinmiyor');
 const memText=memUsed!==null?healthNumber(memUsed,'%'):t('Bilinmiyor');
 const memNote=memAvailable!==null&&memTotal!==null?t('{bos} / {toplam} MiB kullanılabilir',{bos:healthNumber(memAvailable/1048576),toplam:healthNumber(memTotal/1048576)}):t('Bellek bilgisi yok');
 const statusLine=`<div class="health-status"><span class="muted">${esc(t('Genel durum'))}</span><span class="pill ${pillow}">${esc(labels[status]||labels.degraded)}</span><span class="muted">${esc(note)}</span>${health.exporter==='down'?'<span class="pill warn">'+esc(t('İzleme servisi kapalı'))+'</span>':''}<button class="quiet" type="button" data-health-thresholds>${esc(t('Eşikler'))}</button></div>`;
 const cards=`<div class="cards health-cards">${healthCard(t('İşlemci'),cpu!==null?healthNumber(cpu,'%'):t('Bilinmiyor'),t('Yük 1/5/15: {yuk}',{yuk:load}),cpuSeries,t('İşlemci kullanımı'))}${healthCard(t('Bellek'),memText,memNote,memSeries,t('Bellek kullanımı'))}${healthCard(t('Takas'),swap!==null?healthNumber(swap,'%'):t('Bilinmiyor'),t('Takas kullanım oranı'),null)}${healthCard(t('Disk'),disk!==null?healthNumber(disk,'%'):t('Bilinmiyor'),'Inode: '+(inodes!==null?healthNumber(inodes,'%'):t('Bilinmiyor')),null)}${healthCard(t('Kapsayıcılar'),running!==null?healthNumber(running):t('Bilinmiyor'),t('Duran: {duran} · Sağlıksız: {sagliksiz}',{duran:healthNumber(exited),sagliksiz:healthNumber(unhealthy)}),null)}${healthCard(t('İş kuyruğu'),jobsOpen!==null?healthNumber(jobsOpen):t('Bilinmiyor'),t('En eski: {sure} · 24 sa: {basarili} başarılı / {hatali} hatalı',{sure:oldest!==null?t('{n} dk',{n:healthNumber(oldest/60)}):'—',basarili:healthNumber(ok24),hatali:healthNumber(fail24)}),null)}</div>`;
 return `<section class="panel health-panel">${statusLine}${cards}<p class="footnote">${esc(t('Grafikler 3 saniyede bir canlı güncellenir; son 6 dakikayı gösterir. Ölçüm yoksa alan “Bilinmiyor” olarak kalır.'))}</p></section><div id="resource-usage"></div><section id="site-uptime" class="panel uptime-panel"></section>${healthAlertsPanel()}${healthSitesPanel()}`;
}
function healthAlertsPanel(){
 const alerts=(health&&health.alerts)||[],resolved=healthResolved||[];
 const table=KatmanTable.html({id:'health-alerts',rows:alerts,caption:N_('Uyarılar'),search:{placeholder:N_('Kural, alan adı veya özet ara')},onPaint:el=>bindAlertAcks(el),
  empty:'<p class="empty">'+esc(t('Açık uyarı yok.'))+'</p>',
  columns:[
   {key:'severity',label:N_('Önem'),value:a=>healthSeverity[a.severity]||a.severity,render:a=>'<span class="pill '+(a.severity==='critical'?'bad':'warn')+'">'+esc(healthSeverity[a.severity]||a.severity)+'</span>'},
   {key:'rule',label:N_('Kural'),value:a=>healthRules[a.rule]||a.rule},
   {key:'scope',label:N_('Kapsam'),value:a=>(healthScopes[a.scope]||a.scope)+(a.domain?' · '+a.domain:'')},
   {key:'summary',label:N_('Özet')},
   {key:'first_seen',label:N_('İlk görülme'),type:'date',searchable:false,render:a=>esc(date(a.first_seen))},
   {key:'last_seen',label:N_('Son görülme'),type:'date',searchable:false,render:a=>esc(date(a.last_seen))},
   {key:'',label:N_('İşlem'),render:a=>a.status==='acknowledged'?'<span class="pill">'+esc(t('Kabul edildi'))+'</span>':'<button class="quiet" type="button" data-ack-alert="'+esc(a.id)+'">'+esc(t('Kabul et'))+'</button>'}
  ]});
 const resolvedRows=resolved.length?`<details class="health-resolved"><summary>${uiRich(t('Çözülenleri göster ({n})'),{n:resolved.length})}</summary><div class="tablewrap"><table><thead><tr><th>${esc(t('Önem'))}</th><th>${esc(t('Kural'))}</th><th>${esc(t('Kapsam'))}</th><th>${esc(t('Özet'))}</th><th>${esc(t('İlk görülme'))}</th><th>${esc(t('Çözülme'))}</th><th>${esc(t('Durum'))}</th></tr></thead><tbody>${resolved.map(a=>`<tr><td><span class="pill">${esc(healthSeverity[a.severity]||a.severity)}</span></td><td>${esc(healthRules[a.rule]||a.rule)}</td><td>${esc(healthScopes[a.scope]||a.scope)}${a.domain?' · '+esc(a.domain):''}</td><td>${esc(a.summary)}</td><td>${esc(date(a.first_seen))}</td><td>${esc(date(a.resolved_at))}</td><td><span class="pill">${esc(t('Çözüldü'))}</span></td></tr>`).join('')}</tbody></table></div></details>`:'';
 return `<section class="panel"><div class="row health-heading"><h2>${esc(t('Uyarılar'))} <span class="pill ${alerts.some(a=>a.severity==='critical')?'bad':alerts.length?'warn':''}">${alerts.length}</span></h2><button class="quiet" type="button" data-health-resolved>${esc(t('Çözülenleri göster'))}</button></div>${table}${resolvedRows}</section>`;
}
function healthSitesPanel(){
 const sites=(health&&health.sites)||[];
 const rows=sites.length?sites.map(s=>`<tr><td>${esc(s.domain)}</td><td>${esc(UI_RUNTIME_LABEL[s.kind||'php']||s.kind)}</td><td><span class="pill ${s.state==='failed'?'bad':s.state==='ready'?'':'warn'}">${esc(statuses[s.state]||s.state)}</span></td><td>${esc(s.open_alerts||0)}</td></tr>`).join(''):'<tr><td colspan="4">'+esc(t('Site yok.'))+'</td></tr>';
 return `<section class="panel"><h2>${esc(t('Siteler'))}</h2><div class="tablewrap"><table><thead><tr><th>${esc(t('Alan adı'))}</th><th>${esc(t('Tür'))}</th><th>${esc(t('Durum'))}</th><th>${esc(t('Açık uyarı'))}</th></tr></thead><tbody>${rows}</tbody></table></div><p class="footnote">${esc(t('TLS süresi ve kapsayıcı ayrıntıları site kartlarında ve Uyarılar panelinde gösterilir.'))}</p></section>`;
}
/* Alerts live in the bell: no page banner. The bell rings while there are
   open alerts the user has not looked at yet (signature kept in memory until reload);
   opening the panel marks them seen, a new alert makes it ring again. */
function uiOpenAlerts(){
 if(me?.role==='superadmin'&&health){const open=(health.alerts||[]).filter(a=>a.status!=='resolved');return {count:open.length,critical:open.filter(a=>a.severity==='critical').length,sig:open.map(a=>a.id).join(',')}}
 const n=uiBadgeValue(me?.role==='superadmin'?'alerts':'site_alerts');
 return {count:n,critical:0,sig:'n'+n};
}
let uiNotifSeenSig='';
function uiNotifSeen(){uiNotifSeenSig=uiOpenAlerts().sig;const btn=document.querySelector('#notif-btn');if(btn)btn.classList.remove('ringing')}
function updateHealthBanner(){
 const btn=document.querySelector('#notif-btn');
 if(!btn||!me)return;
 const st=uiOpenAlerts();
 btn.classList.toggle('ringing',st.count>0&&st.sig!==uiNotifSeenSig);
 btn.classList.toggle('critical',st.critical>0);
 btn.setAttribute('aria-label',st.count?t('Bildirimler: {n} açık uyarı',{n:st.count})+(st.critical?', '+t('{n} kritik',{n:st.critical}):''):t('Bildirimler'));
 const dot=btn.querySelector('[data-notif-dot]');if(dot)dot.hidden=!st.count;
 const panel=document.querySelector('#notif-panel');if(panel)panel.innerHTML=uiNotifPanelHtml();
}
function bindAlertAcks(root){
 root.querySelectorAll('[data-ack-alert]').forEach(button=>button.onclick=async()=>{
  button.disabled=true;
  try{await api('/admin/alerts/'+encodeURIComponent(button.dataset.ackAlert)+'/ack','POST',{});tell(t('Uyarı kabul edildi.'));await load()}
  catch(error){tell(error.message,true);button.disabled=false}
 });
}
function bindHealthActions(){
 document.querySelector('[data-health-refresh]')?.addEventListener('click',()=>{healthError='';load()});
 document.querySelector('[data-health-thresholds]')?.addEventListener('click',()=>{if(window.KatmanThresholds)window.KatmanThresholds.open()});
 bindAlertAcks(document);
 document.querySelector('[data-health-resolved]')?.addEventListener('click',async()=>{
  try{const data=await api('/admin/alerts?status=all&limit=100');healthResolved=(data.alerts||[]).filter(a=>a.status==='resolved');render()}
  catch(error){tell(error.message,true)}
 });
}

/* WAF: global status/mode card plus a per-site toggle in the site card. */
function phpCard(s){
 if(s.kind!=='php')return '';
 const children=s.php_max_children||4,memory=s.php_memory_limit_mb||256,cpu=s.php_cpu_millis||250,cap=s.php_memory_max_mb||512,tasks=s.php_tasks_max||32;
 const storage=s.storage_bytes!==null&&s.storage_bytes!==undefined?backupBytes(s.storage_bytes):t('ölçülmedi');
 return `<section class="databases sleep"><p class="eyebrow">${esc(t('PHP GÜVENLİK & KAYNAKLAR'))}</p><div class="row"><span class="pill">${esc(t('{n} süreç',{n:children}))}</span><span class="pill">${esc(t('{n} MiB/süreç',{n:memory}))}</span><span class="pill">${esc((cpu/10).toFixed(0))}% CPU</span><span class="pill">${esc(t('{n} MiB tavan',{n:cap}))}</span><span class="pill">${esc(t('{n} görev',{n:tasks}))}</span></div><p class="footnote">${esc(t('open_basedir yalnızca docroot + storage'))} · ${esc(t('disable_functions etkin'))} · ${esc(t('allow_url_fopen kapalı'))} · ${esc(t('display_errors kapalı'))} · ${esc(t('oturum çerezi httponly/secure/samesite'))} · ${uiRich(t('opcache 128 MiB. Depolama: {depolama}. Composer: {composer}.'),{depolama:esc(storage),composer:esc(s.php_composer_enabled===false?t('kapalı'):t('site kullanıcısı · 256 MiB önbellek'))})}</p><button class="quiet" type="button" data-php="${esc(s.id)}">${esc(t('PHP güvenlik & kaynaklar'))}</button><div id="php-${esc(s.id)}"></div></section>`;
}
async function phpEditor(id){
 const target=document.getElementById('php-'+id);
 if(!target)return;
 target.innerHTML='<p class="empty">'+esc(t('PHP ayarları yükleniyor…'))+'</p>';
 try{
  const data=await api('/sites/'+encodeURIComponent(id)+'/php');
  const st=data.settings||{},live=data.live||{},storage=data.storage||{},composer=data.composer||{};
  const liveText=live&&live.unit_active!==undefined?t(live.unit_active?N_('Birim aktif · {bellek} MiB · {islem} işlem · CPU {cpu} sn'):N_('Birim kapalı · {bellek} MiB · {islem} işlem · CPU {cpu} sn'),{bellek:Math.round((Number(live.memory_current)||0)/1048576),islem:Number(live.pids_current)||0,cpu:((Number(live.cpu_usage_usec)||0)/1e6).toFixed(1)}):t('Canlı ölçüm alınamadı');
  const composerText=composer&&composer.available?t('{surum} · önbellek {onbellek} / {sinir} MiB',{surum:esc(composer.version||'Composer'),onbellek:esc(backupBytes(composer.cache_bytes||0)),sinir:esc(composer.quota_mb||256)}):t('Composer bulunamadı');
  const fields=[['max_children','pm.max_children',1,32],['memory_limit_mb','memory_limit (MiB)',64,2048],['max_execution_time',t('max_execution_time (sn)'),5,600],['request_terminate_timeout',t('request_terminate_timeout (sn)'),5,900],['upload_max_filesize_mb','upload_max_filesize (MiB)',1,512],['post_max_size_mb','post_max_size (MiB)',1,1024],['tasks_max','TasksMax',4,512],['cpu_millis','CPU (milliCPU)',50,1000],['memory_max_mb','MemoryMax (MiB)',128,4096]];
  const inputs=fields.map(([key,label,min,max])=>`<label>${esc(label)}<input name="${key}" type="number" min="${min}" max="${max}" value="${esc(st[key])}" required></label>`).join('');
  const form=data.editable?`<form id="php-form-${esc(id)}" class="formgrid">${inputs}<label class="check"><input name="composer_scripts" type="checkbox" ${st.composer_scripts?'checked':''}> ${esc(t('Composer betiklerine izin ver (varsayılan: --no-scripts)'))}</label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Sınırları uygula'))}</button></form>`:`<p class="footnote">${esc(t('Sınırlar salt okunurdur; değişiklik için sistem yöneticisi gerekir.'))}</p>`;
  target.innerHTML=`<section class="deployment-editor"><h3>${esc(data.domain)} · ${esc(data.profile)}</h3><p class="footnote">${esc(liveText)}</p><p class="footnote">${esc(t('Depolama (bu site): {n}',{n:backupBytes(storage.bytes||0)}))}${storage.pool?' · '+esc(t('Abonelik disk havuzu: {kullanilan} / {sinir}',{kullanilan:backupBytes(storage.pool.used_bytes||0),sinir:storage.pool.unlimited?t('sınırsız'):storage.pool.limit_mb+' MiB'}))+(storage.pool.percent!=null?' (%'+esc(storage.pool.percent)+')':''):` / ${esc(storage.quota_mb||512)} MiB`} · ${esc(composerText)}</p>${form}${data.overridden?'<p class="footnote">'+esc(t('Bu site profil varsayılanlarından farklı, yönetici tarafından ayarlanmış sınırlar kullanıyor.'))+'</p>':''}</section>`;
  const formEl=document.getElementById('php-form-'+id);
  if(formEl)formEl.onsubmit=async event=>{
   event.preventDefault();
   const button=formEl.querySelector('button[type=submit]');
   const error=formEl.querySelector('.form-error');
   if(error)error.hidden=true;
   button.disabled=true;
   try{
    const body={};fields.forEach(([key])=>body[key]=Number(formEl.elements[key].value));body.composer_scripts=formEl.elements.composer_scripts.checked;if(data.version)body.version=data.version;
    await api('/sites/'+encodeURIComponent(id)+'/php','PUT',body);
    tell(t('PHP sınırları güncellendi.'));
    await load();
   }catch(e){
    if(error){error.textContent=e.message;error.hidden=false}else tell(e.message,true);
    button.disabled=false;
   }
  };
 }catch(error){target.innerHTML='';tell(error.message,true)}
}
function publicDnsCard(s){
 if(!s.kind)return '';
 const status=s.public_dns_status||'disabled',host=s.public_dns_hostname||'',enabled=status==='enabled',failed=status==='failed';
 const link=enabled&&host?` <a href="https://${esc(host)}" target="_blank" rel="noopener">https://${esc(host)}</a>`:'';
 const error=failed&&s.public_dns_error?`<br><span class="form-error">${esc(s.public_dns_error)}</span>`:'';
 if(s.state!=='ready')return `<section class="databases sleep"><p class="eyebrow">${esc(t('GENEL DNS'))}</p><div class="row"><span class="pill warn">${esc(t('Hazır değil'))}</span></div><p class="footnote">${esc(t('Site hazır olduktan sonra genel DNS açılabilir.'))}</p></section>`;
 if(!host){return `<section class="databases sleep"><p class="eyebrow">${esc(t('GENEL DNS'))}</p><div class="row"><span class="pill">${esc(t('Kapalı'))}</span><span class="muted">${esc(t('Varsayılan olarak kapalı'))}</span></div><p class="footnote">${uiRich(t('Genel DNS isteğe bağlıdır. Açıldığında {alan} için Cloudflare tünel CNAME\'i oluşturulur; kenar TLS Universal SSL ile sağlanır. Mevcut DNS kayıtları değiştirilmez.'),{alan:`<code>${esc(s.domain)}</code>`})}</p><form id="public-dns-on-${esc(s.id)}" class="row"><label>${esc(t('Onay için alan adını yazın'))}<input name="confirm" required maxlength="253" autocomplete="off" placeholder="${esc(s.domain)}"></label><button class="primary" type="submit">${esc(t('Genel DNS\'i aç'))}</button><p class="form-error" role="alert" hidden></p></form></section>`}
 return `<section class="databases sleep"><p class="eyebrow">${esc(t('GENEL DNS'))}</p><div class="row"><span class="pill ${failed?'bad':enabled?'':'warn'}">${esc(failed?t('Hata'):enabled?t('Yayında'):t('Kapalı'))}</span><span class="muted">${esc(host)}</span>${link}</div>${error}<p class="footnote">${esc(t('Tek seviyeli ad'))} · ${esc(t('Cloudflare Universal SSL'))} · ${esc(t('tünel CNAME\'i panele aittir. Kapatmak kaydı siler; site silindiğinde uzlaştırma işi kaydı temizler.'))}</p><form id="public-dns-off-${esc(s.id)}" class="row"><label>${esc(t('Kapatmak için alan adını yazın'))}<input name="confirm" required maxlength="253" autocomplete="off" placeholder="${esc(host)}"></label><button class="quiet" type="submit">${esc(t('Genel DNS\'i kapat'))}</button><p class="form-error" role="alert" hidden></p></form></section>`;
}
function wafSiteCard(s){
 const disabled=Boolean(s.waf_disabled),editable=me.role!=='customer';
 if(!editable&&!disabled)return '';
 const toggle=editable?`<button class="quiet" type="button" role="switch" aria-checked="${disabled?'false':'true'}" data-waf-toggle="${esc(s.id)}" data-waf-disabled="${disabled?'true':'false'}">${disabled?esc(t('Sitenin WAF korumasını aç')):esc(t('Sitenin WAF korumasını devre dışı bırak'))}</button>`:'';
 return `<section class="databases sleep"><p class="eyebrow">${esc(t('GÜVENLİK DUVARI'))}</p><div class="row"><span class="pill ${disabled?'warn':''}">${esc(disabled?t('Kapalı'):t('İzleme'))}</span><div>${toggle}</div></div><p class="footnote">${esc(t('ModSecurity + OWASP CRS (PL1). Yeni siteler İzleme modunda başlar; aktif moda geçiş yönetici tarafından yapılır. Çalışan iş varsa değişiklik ertelenir.'))}</p>${editable?'':'<p class="footnote">'+esc(t('Durum salt okunurdur; WAF ayarını yönetici veya bayi değiştirebilir.'))+'</p>'}</section>`;
}
function wafPanel(){
 if(wafError)return `<section class="panel"><h2>${esc(t('Güvenlik duvarı'))}</h2><div class="notice danger"><strong>${esc(t('WAF durumu alınamadı.'))}</strong><p>${esc(wafError)}</p><button class="quiet" type="button" data-waf-refresh>${esc(t('Yenile'))}</button></div></section>`;
 if(!waf)return '<section class="panel"><h2>'+esc(t('Güvenlik duvarı'))+'</h2><p class="empty">'+esc(t('WAF durumu yükleniyor…'))+'</p></section>';
 const modes={off:t('Kapalı'),detection:t('İzleme'),active:t('Aktif'),unknown:t('Bilinmiyor')};
 const mode=modes[waf.mode]?waf.mode:'unknown';
 const tone=mode==='active'?'':mode==='detection'?'warn':'bad';
 const module=(waf.module||{}),loaded=module.loaded===true;
 const counts=waf.counts||{},rules=counts.rules||[],sites=waf.sites||[];
 const ruleRows=rules.length?rules.map(r=>`<tr><td><code>${esc(r.rule_id)}</code></td><td>${esc(modes[r.mode]||r.mode)}</td><td>${esc(r.host)}</td><td><code>${esc(r.uri)}</code></td><td>${esc(r.count)}</td><td>${esc(date(r.last_seen))}</td></tr>`).join(''):'<tr><td colspan="6">'+esc(t('Kayıtlı WAF olayı yok.'))+'</td></tr>';
 const siteRows=sites.length?sites.map(s=>`<tr><td>${esc(s.domain)}</td><td>${esc(UI_RUNTIME_LABEL[s.kind||'php']||s.kind)}</td><td><span class="pill ${s.state==='failed'?'bad':s.state==='ready'?'':'warn'}">${esc(statuses[s.state]||s.state)}</span></td><td>${s.waf_disabled?'<span class="pill warn">'+esc(t('Kapalı'))+'</span>':'<span class="pill">'+esc(t('Etkin'))+'</span>'}</td></tr>`).join(''):'<tr><td colspan="4">'+esc(t('Site yok.'))+'</td></tr>';
 const options=['off','detection','active'].map(value=>`<option value="${value}" ${waf.mode===value?'selected':''}>${modes[value]}</option>`).join('');
 return `<section class="panel waf-panel"><div class="row"><div><p class="eyebrow">MODSECURITY + OWASP CRS</p><h2>${esc(t('Güvenlik duvarı durumu'))}</h2></div><span class="pill ${tone}">${esc(modes[mode])}</span></div><div class="cards">${healthCard(t('Motor'),esc(modes[mode]),t('Genel varsayılan mod'),null)} ${healthCard(t('CRS sürümü'),waf.crs_version?'v'+waf.crs_version:t('Bilinmiyor'),loaded?t('Modül yüklü'):t('Modül yüklü değil'),null)} ${healthCard(t('Tespit edilen istek'),esc(counts.total||0),t('Aktif modda 403 ile engellenir'),null)}</div><p class="muted">${uiRich(t('ModSecurity istekleri OWASP CRS paranoia seviyesi 1 ile inceler. İzleme modu hiçbir isteği engellemez; aktif mod anomali eşiğini (5) aşan isteği 403 ile durdurur. Değişiklik öncesi {komut} çalışır ve hata olursa geri alınır.'),{komut:`<code>nginx -t</code>`})}</p><form id="waf-mode" class="formgrid"><label>${esc(t('Yeni mod'))}<select name="mode">${options}</select></label><label>${esc(t('Onaylamak için mod adını yazın'))} · ${uiRich(t('{off}, {detection} veya {active}'),{off:`<code>off</code>`,detection:`<code>detection</code>`,active:`<code>active</code>`})}<input name="confirm" required maxlength="16" autocomplete="off" spellcheck="false" placeholder="${esc(waf.mode||'detection')}"></label><p id="waf-mode-error" class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Modu değiştir'))}</button></form><p class="footnote">${esc(t('Aktif moda geçmeden önce en az bir hafta İzleme modu ve yanlış pozitif incelemesi önerilir. Genel mod kapalıyken site bazlı aktifleştirme etkisizdir.'))}</p><h3>${esc(t('Kurallara göre son olaylar'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Kural'))}</th><th>${esc(t('Mod'))}</th><th>${esc(t('Site'))}</th><th>${esc(t('İstek'))}</th><th>${esc(t('Adet'))}</th><th>${esc(t('Son görülme'))}</th></tr></thead><tbody>${ruleRows}</tbody></table></div><p class="footnote">${uiRich(t('Olaylar denetim günlüğünden artımlı olarak okunur; 949110 anomali özeti sayılmaz. Günlük: {dosya}'),{dosya:`<code>/var/log/nginx/modsec-audit.log</code>`})}</p></section><section class="panel"><h2>${esc(t('Site bazlı WAF'))}</h2><div class="tablewrap"><table><thead><tr><th>${esc(t('Alan adı'))}</th><th>${esc(t('Tür'))}</th><th>${esc(t('Durum'))}</th><th>WAF</th></tr></thead><tbody>${siteRows}</tbody></table></div><p class="footnote">${esc(t('Site kartındaki anahtar ile tek site kapatılabilir; kapatma işlemi iki adımlı onay ister.'))}</p></section>`;
}
function soakPanel(){
 if(soakError)return `<section class="panel"><h2>${esc(t('WAF soak'))}</h2><div class="notice danger"><strong>${esc(t('Soak özeti alınamadı.'))}</strong><p>${esc(soakError)}</p><button class="quiet" type="button" data-soak-refresh>${esc(t('Yenile'))}</button></div></section>`;
 if(!soak)return '<section class="panel"><h2>'+esc(t('WAF soak'))+'</h2><p class="empty">'+esc(t('Soak özeti yükleniyor…'))+'</p></section>';
 const view=soak.soak||{},summary=view.summary||{},totals=view.totals_24h||{},state=view.state||{},rules=view.top_rules||[],cands=view.candidates||[],exceptions=view.exceptions||[];
 const generated=view.generated_at?date(view.generated_at):t('henüz tarama yok');
 const tone=Number(summary.block_ratio||0)>0.35?'warn':'';
 const ruleRows=rules.length?rules.map(r=>`<tr><td><code>${esc(r.rule_id)}</code></td><td>${esc(r.hits)}</td><td>${esc(r.blocked)}</td><td>${esc(r.severity)}</td><td>${esc(date(r.last_seen))}</td></tr>`).join(''):'<tr><td colspan="5">'+esc(t('Son 24 saatte kayıtlı kural isabeti yok.'))+'</td></tr>';
 const candRows=cands.length?cands.map(c=>`<tr><td><span class="pill warn">${esc(c.kind)}</span></td><td>${esc(c.host)}</td><td><code>${esc(c.path)}</code></td><td>${c.rule_id?`<code>${esc(c.rule_id)}</code>`:'—'}</td><td>${esc(c.count)}</td><td>${esc(c.reason)}</td></tr>`).join(''):'<tr><td colspan="6">'+esc(t('Yanlış pozitif adayı yok.'))+'</td></tr>';
 const exRows=exceptions.length?exceptions.map(e=>`<tr><td>${esc(e.host)}</td><td><code>${esc(e.path_regex)}</code></td><td>${e.rule_id?`<code>${esc(e.rule_id)}</code>`:t('yol için İzleme')}</td><td>${esc(e.reason)}</td><td>${esc(date(e.expires_at))}${e.expired?' <span class="pill warn">'+esc(t('süresi doldu'))+'</span>':''}</td><td><button class="quiet" type="button" data-soak-delete="${esc(e.id)}" data-soak-host="${esc(e.host)}">${esc(t('Kaldır'))}</button></td></tr>`).join(''):'<tr><td colspan="6">'+esc(t('Etkin istisna yok.'))+'</td></tr>';
 const hosts=[...new Set(sites.map(s=>s.domain))].map(d=>`<option value="${esc(d)}"></option>`).join('');
 const expiry=new Date(Date.now()+3600000),local=new Date(expiry.getTime()-expiry.getTimezoneOffset()*60000).toISOString().slice(0,16);
 const alert=soak.alert?`<p class="footnote">${uiRich(t('Uyarı kancası: {kanca}'),{kanca:`<code>${esc(soak.alert.action||'-')}</code>`})}${soak.alert.fingerprint?` · <code>${esc(soak.alert.fingerprint)}</code>`:''}</p>`:'';
 return `<section class="panel"><div class="row"><div><p class="eyebrow">${esc(t('WAF SOAK'))}</p><h2>${esc(t('Yanlış pozitif incelemesi'))}</h2></div><button class="quiet" type="button" data-soak-refresh>${esc(t('Yenile'))}</button></div><div class="cards">${healthCard(t('Okunan istek'),esc(summary.requests||0),t('Son tarama · {tarih}',{tarih:esc(generated)}),null)} ${healthCard(t('Engellenen'),esc(summary.blocked||0),t('Oran {oran}%',{oran:esc(((Number(summary.block_ratio)||0)*100).toFixed(1))}),null)} ${healthCard(t('24 saat isabet'),esc(totals.hits||0),t('{n} engellendi',{n:esc(totals.blocked||0)}),null)} ${healthCard(t('Günlük konumu'),esc(state.offset||0),t('bayt · inode {inode}',{inode:esc(state.inode||'-')}),null)}</div><p class="muted">${esc(t('Tarayıcı yalnızca denetim günlüğünün yeni baytlarını okur ve on dakikalık kovalara yazar. İstisnalar ana makine + yol ile sınırlıdır, süresi dolunca sessizce düşer; hiçbir kural genel olarak kapatılmaz.'))}</p>${alert}<h3>${esc(t('En çok isabet alan kurallar (24 saat)'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Kural'))}</th><th>${esc(t('İsabet'))}</th><th>${esc(t('Engel'))}</th><th>${esc(t('Önem'))}</th><th>${esc(t('Son'))}</th></tr></thead><tbody>${ruleRows}</tbody></table></div><h3>${esc(t('Yanlış pozitif adayları'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Tür'))}</th><th>${esc(t('Ana makine'))}</th><th>${esc(t('Yol'))}</th><th>${esc(t('Kural'))}</th><th>${esc(t('Adet'))}</th><th>${esc(t('Gerekçe'))}</th></tr></thead><tbody>${candRows}</tbody></table></div><h3>${esc(t('Etkin istisnalar'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Ana makine'))}</th><th>${esc(t('Yol'))}</th><th>${esc(t('Kural'))}</th><th>${esc(t('Gerekçe'))}</th><th>${esc(t('Bitiş'))}</th><th></th></tr></thead><tbody>${exRows}</tbody></table></div><h3>${esc(t('Süreli istisna ekle'))}</h3><form id="soak-exception" class="formgrid"><label>${esc(t('Ana makine'))}<input name="host" list="soak-hosts" required maxlength="253" placeholder="php.demo.test"><datalist id="soak-hosts">${hosts}</datalist></label><label>${esc(t('Yol düzeni'))}<input name="path_regex" required maxlength="200" placeholder="^/api/items" spellcheck="false"></label><label>${esc(t('Kural kimliği'))} · ${esc(t('boş = yol için İzleme'))}<input name="rule_id" maxlength="10" inputmode="numeric" placeholder="942100"></label><label>${esc(t('Gerekçe'))}<input name="reason" required minlength="8" maxlength="300" placeholder="${esc(t('Sayfalama sorgusu yanlış pozitif'))}"></label><label>${esc(t('Bitiş'))}<input name="expires_at" type="datetime-local" required value="${local}"></label><label>${esc(t('Onay için ana makine adını yazın'))}<input name="confirm" required maxlength="253" autocomplete="off" spellcheck="false"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('İstisna ekle'))}</button></form><p class="footnote">${uiRich(t('En fazla 180 gün; süre dolunca kural dosyadan düşer. Silme işlemi ana makine adının yazılmasını ister. Dosya: {dosya}'),{dosya:`<code>/etc/nginx/modsecurity/exceptions.conf</code>`})}</p></section>`;
}
function bindWafActions(){
 document.querySelector('[data-waf-refresh]')?.addEventListener('click',()=>{wafError='';load()});
 document.querySelectorAll('[data-soak-refresh]').forEach(b=>b.addEventListener('click',()=>{soakError='';load()}));
 document.querySelectorAll('[data-soak-delete]').forEach(b=>b.onclick=async()=>{const host=b.dataset.soakHost||'';if(!await uiConfirm({title:N_('WAF istisnası kaldırılsın mı?'),body:N_('İstisna kaldırılır ve nginx yeniden yüklenir.'),requireText:host,requireLabel:N_('Silmek için ana makine adını birebir yazın:'),confirmLabel:N_('Kaldır'),danger:true}))return;b.disabled=true;try{await api('/admin/waf/exceptions/'+encodeURIComponent(b.dataset.soakDelete),'DELETE');tell(t('İstisna kaldırıldı ve nginx yeniden yüklendi.'));await load()}catch(e){tell(e.message,true);b.disabled=false}});
 bindForm('soak-exception',async d=>{const host=String(d.host||'').trim().toLowerCase();if(String(d.confirm||'')!==host)throw Error(t('Onay için ana makine adını birebir yazın.'));const expires=new Date(d.expires_at);if(Number.isNaN(expires.getTime())||expires<=new Date())throw Error(t('Bitiş zamanı gelecekte olmalı.'));const body={host,path_regex:String(d.path_regex||'').trim(),reason:String(d.reason||'').trim(),expires_at:expires.toISOString(),confirm:String(d.confirm)};const rule=String(d.rule_id||'').trim();if(rule)body.rule_id=rule;await api('/admin/waf/exceptions','POST',body);tell(t('İstisna eklendi ve nginx yeniden yüklendi.'));await load()});
 bindForm('waf-mode',async d=>{
  const mode=String(d.mode||'');
  if(!['off','detection','active'].includes(mode))throw Error(t('Geçersiz mod seçildi.'));
  if(String(d.confirm||'')!==mode)throw Error(t('Onay metni mod adıyla birebir eşleşmeli.'));
  await api('/admin/waf/mode','POST',{mode,confirm:d.confirm});
  tell(t('WAF modu güncellendi.'));
  await load();
 });
}

/* E-posta: SMTP ayarları, kuyruk, test gönderimi ve uyarı tercihleri. */
let mailData=null,mailError='';
const mailStatuses=uiLazyT({pending:N_('Sırada'),sending:N_('Gönderiliyor'),sent:N_('Gönderildi'),failed:N_('Başarısız'),suppressed:N_('Bastırıldı')});
const mailModes=uiLazyT({starttls:'STARTTLS',ssl:'SSL',plain:N_('Düz bağlantı')});
function mailPanel(){
 if(mailError)return `<div id="mail-panel"><section class="panel"><h2>${esc(t('E-posta'))}</h2><div class="notice danger"><strong>${esc(t('E-posta ayarları yüklenemedi.'))}</strong><p>${esc(mailError)}</p><button class="quiet" type="button" data-mail-refresh>${esc(t('Yenile'))}</button></div></section></div>`;
 if(!mailData)return '<div id="mail-panel"><section class="panel"><h2>'+esc(t('E-posta'))+'</h2><p class="empty">'+esc(t('E-posta ayarları yükleniyor…'))+'</p></section></div>';
 return `<div id="mail-panel">${mailBody()}${mailHostingShell()}</div>`;
}
function mailBody(){
 const settings=mailData.settings.settings||{},env=mailData.settings.smtp_env||{},prefs=mailData.prefs.preferences||{},health=mailData.health||{},queue=health.queue||{};
 const outbox=mailData.outbox.outbox||[],events=mailData.events.events||[];
 const enabled=Boolean(settings.enabled);
 const secret=env.configured?'<span class="pill">'+esc(t('Hazır'))+'</span>':'<span class="pill warn">'+esc(t('Eksik'))+'</span>';
 const modeOptions=['starttls','ssl','plain'].map(value=>`<option value="${value}" ${settings.mode===value?'selected':''}>${esc(mailModes[value])}</option>`).join('');
 const outboxRows=outbox.length?outbox.map(row=>`<tr><td>${esc(date(row.created_at))}</td><td>${esc(row.to)}</td><td>${esc(row.subject)}</td><td><code>${esc(row.template||'—')}</code></td><td><span class="pill ${row.status==='failed'?'bad':row.status==='sent'?'':row.status==='suppressed'?'warn':'warn'}">${esc(mailStatuses[row.status]||row.status)}</span></td><td>${esc(row.attempts)}</td><td><small>${esc(row.last_error||'—')}</small></td><td>${['failed','suppressed'].includes(row.status)?`<button class="quiet" type="button" data-mail-retry="${esc(row.id)}">${esc(t('Tekrar dene'))}</button>`:'—'}</td></tr>`).join(''):'<tr><td colspan="8">'+esc(t('Henüz e-posta kuyruğu boş.'))+'</td></tr>';
 const eventRows=events.length?events.slice(0,20).map(row=>`<tr><td>${esc(date(row.created_at))}</td><td>${esc(row.event)}</td><td><small><code>${esc(JSON.stringify(row.detail||{}))}</code></small></td></tr>`).join(''):'<tr><td colspan="3">'+esc(t('Henüz e-posta olayı yok.'))+'</td></tr>';
 return `<section class="panel mail-panel"><div class="row"><div><p class="eyebrow">${esc(t('E-POSTA'))}</p><h2>${esc(t('SMTP gönderimi ve kuyruk'))}</h2></div><span class="pill ${enabled?'':'warn'}">${esc(enabled?t('Canlı gönderim'):t('Kapalı'))}</span></div><div class="cards">${healthCard(t('Kuyruk'),esc((queue.pending||0)+(queue.sending||0)),t('Bekleyen iletiler'),null)} ${healthCard(t('Gönderildi'),esc(queue.sent||0),t('Son 24 saat değil, toplam'),null)} ${healthCard(t('Başarısız'),esc(queue.failed||0),t('Tekrar denenebilir'),null)} ${healthCard(t('Bastırıldı'),esc(queue.suppressed||0),t('Gönderim listesi'),null)}</div><p class="muted">${uiRich(t('Parola yalnızca sunucudaki 0600 dosyada tutulur: {dosya}'),{dosya:`<code>${esc(env.path||'/etc/cloudpanel-control/smtp.env')}</code>`})} · ${secret}</p><p class="footnote">${esc(t('Son test: {tarih}',{tarih:date(settings.last_test_at)}))} · ${esc(t('Son hata: {hata}',{hata:settings.last_error||'—'}))} · ${esc(t('Dakika sınırı: {n}/{sinir}',{n:(health.rate||{}).minute||0,sinir:(health.rate||{}).limit_minute||0}))} · ${esc(t('Saat sınırı: {n}/{sinir}',{n:(health.rate||{}).hour||0,sinir:(health.rate||{}).limit_hour||0}))}</p><div class="notice"><p>${esc(t('SMTP sunucusu, parola ve bildirim türleri E-posta Bildirimleri sayfasından yönetilir.'))}</p><button type="button" class="quiet" data-go="email-notifications">${esc(t('E-posta Bildirimlerini aç'))}</button></div><details class="mail-smtp"><summary>${esc(t('SMTP ayarlarını burada göster'))}</summary><form id="mail-settings" class="formgrid"><label>${esc(t('SMTP sunucusu'))}<input name="host" value="${esc(settings.host||'')}" maxlength="253" autocomplete="off" spellcheck="false" placeholder="smtp.example.com"></label><label>${esc(t('Bağlantı noktası'))}<input name="port" type="number" min="1" max="65535" value="${esc(settings.port||587)}" required></label><label>${esc(t('Güvenlik'))}<select name="mode">${modeOptions}</select></label><label>${esc(t('Kullanıcı adı'))}<input name="username" value="${esc(settings.username||'')}" maxlength="254" autocomplete="off" spellcheck="false"></label><label>${esc(t('Gönderen adresi'))}<input name="from_addr" type="email" value="${esc(settings.from_addr||'')}" maxlength="254" autocomplete="off" placeholder="bildirim@example.com"></label><label>${esc(t('Gönderen adı'))}<input name="from_name" value="${esc(settings.from_name||'CloudPanel')}" maxlength="120"></label><label>${esc(t('Yanıt adresi'))}<input name="reply_to" type="email" value="${esc(settings.reply_to||'')}" maxlength="254" autocomplete="off"></label><label class="check"><input name="tls_verify" type="checkbox" ${settings.tls_verify!==false?'checked':''}> ${esc(t('TLS sertifikasını doğrula'))}</label><label class="check"><input name="enabled" type="checkbox" ${enabled?'checked':''}> ${esc(t('Canlı gönderimi etkinleştir'))}</label><label>${esc(t('Etkinleştirme onayı'))} · <code>etkinleştir</code><input name="confirm" maxlength="32" autocomplete="off" spellcheck="false" placeholder="etkinleştir"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Ayarları kaydet'))}</button></form></details><div class="row"><button id="mail-test" class="quiet" type="button">${esc(t('Test e-postası gönder'))}</button><button class="quiet" type="button" data-mail-refresh>${esc(t('Yenile'))}</button></div><p class="footnote">${esc(t('Test iletisi yalnızca gönderen adresine gider; canlı gönderim kapalıyken test çalışmaz.'))}</p><h3>${esc(t('Uyarı tercihleri'))}</h3><form id="mail-prefs" class="formgrid"><label class="check"><input name="critical" type="checkbox" ${prefs.critical?'checked':''}> ${esc(t('Kritik uyarıları e-posta ile gönder'))}</label><label class="check"><input name="warning_digest" type="checkbox" ${prefs.warning_digest?'checked':''}> ${esc(t('Saatlik uyarı özeti'))}</label><label class="check"><input name="backup" type="checkbox" ${prefs.backup?'checked':''}> ${esc(t('Yedek hataları'))}</label><label class="check"><input name="waf" type="checkbox" ${prefs.waf?'checked':''}> ${esc(t('WAF yanlış pozitif artışı'))}</label><label>${esc(t('Özet aralığı (dakika)'))}<input name="digest_interval_minutes" type="number" min="15" max="1440" value="${esc(prefs.digest_interval_minutes||60)}" required></label><p class="form-error" role="alert" hidden></p><button type="submit">${esc(t('Tercihleri kaydet'))}</button></form><h3>${esc(t('Gönderim kuyruğu'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Tarih'))}</th><th>${esc(t('Alıcı'))}</th><th>${esc(t('Konu'))}</th><th>${esc(t('Şablon'))}</th><th>${esc(t('Durum'))}</th><th>${esc(t('Deneme'))}</th><th>${esc(t('Son hata'))}</th><th>${esc(t('İşlem'))}</th></tr></thead><tbody>${outboxRows}</tbody></table></div><h3>${esc(t('Olaylar'))}</h3><div class="tablewrap"><table><thead><tr><th>${esc(t('Tarih'))}</th><th>${esc(t('Olay'))}</th><th>${esc(t('Ayrıntı'))}</th></tr></thead><tbody>${eventRows}</tbody></table></div></section>`;
}
async function loadMail(){
 mailError='';
 const node=document.querySelector('#mail-panel');
 if(node)node.innerHTML='<p class="empty">'+esc(t('E-posta ayarları yükleniyor…'))+'</p>';
 try{
  const [s,o,e,p,h]=await Promise.all([api('/admin/mail/settings'),api('/admin/mail/outbox'),api('/admin/mail/events'),api('/admin/mail/preferences'),api('/admin/mail/health')]);
  mailData={settings:s,outbox:o,events:e,prefs:p,health:h};
  const target=document.querySelector('#mail-panel');
  if(target)target.innerHTML=mailBody();
  bindMailEvents();
 }catch(error){
  if(error.name==='AbortError')return;
  mailError=error.message;
  const target=document.querySelector('#mail-panel');
  if(target)target.innerHTML=`<section class="panel"><h2>${esc(t('E-posta'))}</h2><div class="notice danger"><strong>${esc(t('E-posta ayarları yüklenemedi.'))}</strong><p>${esc(mailError)}</p><button class="quiet" type="button" data-mail-refresh>${esc(t('Yenile'))}</button></div></section>`;
  document.querySelectorAll('[data-mail-refresh]').forEach(b=>b.onclick=()=>{mailError='';loadMail()});
 }
}
function bindMailActions(){if(mailData){const target=document.querySelector('#mail-panel');if(target)target.innerHTML=mailBody()+mailHostingShell();bindMailEvents()}else loadMail();loadMailHosting()}
function bindMailEvents(){
 document.querySelectorAll('[data-mail-refresh]').forEach(b=>b.onclick=()=>loadMail());
 const test=document.querySelector('#mail-test');
 if(test)test.onclick=async()=>{test.disabled=true;try{await api('/admin/mail/test','POST');tell(t('Test e-postası gönderildi.'));await loadMail()}catch(error){tell(error.message,true);test.disabled=false}};
 document.querySelectorAll('[data-mail-retry]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{await api('/admin/mail/outbox/'+encodeURIComponent(b.dataset.mailRetry)+'/retry','POST');tell(t('İleti yeniden kuyruğa alındı.'));await loadMail()}catch(error){tell(error.message,true);b.disabled=false}});
 bindForm('mail-settings',async d=>{
  const port=Number(d.port);
  if(!Number.isInteger(port)||port<1||port>65535)throw Error(t('Bağlantı noktası 1-65535 arasında olmalı.'));
  const body={host:String(d.host||'').trim(),port,mode:String(d.mode||'starttls'),username:String(d.username||'').trim(),from_addr:String(d.from_addr||'').trim(),from_name:String(d.from_name||'').trim(),reply_to:String(d.reply_to||'').trim(),tls_verify:d.tls_verify==='on',enabled:d.enabled==='on',confirm:String(d.confirm||'')};
  if(!body.host||!body.from_addr)throw Error(t('SMTP sunucusu ve gönderen adresi zorunludur.'));
  await api('/admin/mail/settings','PUT',body);
  tell(t('E-posta ayarları kaydedildi.'));
  await loadMail();
 });
 bindForm('mail-prefs',async d=>{
  await api('/admin/mail/preferences','PUT',{critical:d.critical==='on',warning_digest:d.warning_digest==='on',backup:d.backup==='on',waf:d.waf==='on',digest_interval_minutes:Number(d.digest_interval_minutes)});
  tell(t('Uyarı tercihleri kaydedildi.'));
  await loadMail();
 });
}

/* ---------------------------------------------------------- mail hosting (M1) */
const hostingServices=uiLazyT({stack:N_('Posta yığını'),postfix:'Postfix · SMTP',dovecot:'Dovecot · IMAP/POP3',opendkim:'OpenDKIM'});
const hostingActual=uiLazyT({active:N_('Çalışıyor'),inactive:N_('Kapalı'),failed:N_('Hata'),unknown:N_('Bilinmiyor')});
const hostingMode=uiLazyT({dev:N_('Geliştirme modu'),public:N_('Genel mod')});
const hostingModeNote=uiLazyT({dev:N_('Yalnızca 127.0.0.1 dinlenir; giden posta relay üzerinden gider. Genel MX teslimi için public mod, statik IP ve 25/465/587 gelen portları gerekir.'),public:N_('Genel mod: statik genel IP, 25/465/587 gelen portları ve PTR kaydı gerekir. MX hedefi bu sunucuya yönlenmelidir.')});
function mailHostingShell(){return '<div id="mail-hosting"><section class="panel"><p class="empty">'+esc(t('Posta barındırma yükleniyor…'))+'</p></section></div>'}
function hostingServiceCard(item){
 const name=hostingServices[item.service]||item.service;
 const tone=item.actual==='active'?'':item.actual==='failed'||item.actual==='inactive'?'warn':'';
 return `<div class="hosting-service ${item.desired?'on':''}"><div class="row"><strong>${esc(name)}</strong><span class="pill ${tone}">${esc(hostingActual[item.actual]||item.actual)}</span></div><p class="footnote">${esc(item.desired?t('İstenen: açık'):t('İstenen: kapalı'))} · ${esc(t('Gerçek: {durum}',{durum:hostingActual[item.actual]||item.actual}))}</p>${item.last_error?`<p class="hosting-error">${esc(t('Son hata: {hata}',{hata:item.last_error}))}</p>`:''}<button type="button" class="hosting-switch ${item.desired?'on':''}" role="switch" aria-checked="${item.desired?'true':'false'}" data-hosting-service="${esc(item.service)}" data-hosting-on="${item.desired?'false':'true'}">${esc(item.desired?t('Kapat'):t('Etkinleştir'))}</button></div>`;
}
function hostingSecretBox(){
 if(!hostingSecret)return '';
 return `<div class="notice hosting-secret"><p class="eyebrow">${esc(t('TEK SEFERLİK PAROLA'))}</p><p>${uiRich(t('{eposta} için parola aşağıda. Bu parola bir daha gösterilmeyecek; şimdi güvenli bir yere kaydedin.'),{eposta:`<strong>${esc(hostingSecret.email)}</strong>`})}</p><div class="row"><code id="hosting-secret-value">${esc(hostingSecret.password)}</code><button class="quiet" type="button" data-hosting-copy-secret>${esc(t('Kopyala'))}</button><button class="quiet" type="button" data-hosting-secret-close>${esc(t('Kapattım'))}</button></div></div>`;
}
function hostingDnsBlock(domain){
 if(!hostingDns||hostingDns.domain!==domain)return '';
 const rows=hostingDns.records.map((r,i)=>`<tr><td><code>${esc(r.type)}</code></td><td><code>${esc(r.name)}</code></td><td><code>${esc(r.value||t('Anahtar üretilmedi'))}</code>${r.priority!=null?`<br><small>${esc(t('Öncelik {n}',{n:r.priority}))}</small>`:''}${r.note?`<br><small>${esc(r.note)}</small>`:''}</td><td>${r.value?`<button class="quiet" type="button" data-hosting-copy="${i}">${esc(t('Kopyala'))}</button>`:'—'}</td></tr>`).join('');
 return `<div class="dns-block"><p class="muted">${esc(hostingDns.guidance||'')}</p><div class="tablewrap"><table><thead><tr><th>${esc(t('Tür'))}</th><th>${esc(t('Ad'))}</th><th>${esc(t('Değer'))}</th><th>${esc(t('Kopyala'))}</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}
function hostingMailboxRows(d){
 if(!d.mailboxes.length)return '<tr><td colspan="5">'+esc(t('Bu alan adında posta kutusu yok.'))+'</td></tr>';
 return d.mailboxes.map(m=>{
  const used=m.used_mb!=null?` value="${esc(m.used_mb)}"`:'';
  return `<tr><td><code>${esc(m.email)}</code>${m.active?'':'<br><small>'+esc(t('Kapalı'))+'</small>'}</td><td><progress class="quota-bar" max="${esc(m.quota_mb||1)}"${used} aria-label="${esc(t('Kota kullanımı'))}"></progress><small>${m.used_mb!=null?`${esc(m.used_mb)} / `:''}${esc(m.quota_mb)} MB${esc(m.used_mb==null?' · '+t('kullanım ölçülmedi'):'')}</small></td><td>${esc(date(m.last_login_at))}</td><td class="km-cell">${KatmanMenu.trigger(t('{eposta} işlemleri',{eposta:m.email}),` data-hosting-mbx="${esc(m.id)}" data-hosting-local="${esc(m.local_part)}"`)}</td></tr>`;
 }).join('');
}
function hostingAliasRows(d){
 if(!d.aliases.length)return '<tr><td colspan="3">'+esc(t('Takma ad yok.'))+'</td></tr>';
 return d.aliases.map(a=>`<tr><td><code>${esc(a.source_local)}@${esc(d.domain)}</code></td><td><code>${esc(a.destination)}</code>${a.active?'':'<br><small>'+esc(t('Kapalı'))+'</small>'}</td><td><button class="quiet" type="button" data-hosting-delete-alias="${esc(a.id)}" data-hosting-source="${esc(a.source_local)}">${esc(t('Sil'))}</button></td></tr>`).join('');
}
function hostingDomainCard(d){
 return `<article class="hosting-domain"><div class="row"><h3><span class="site-icon">${icon('mail')}</span>${esc(d.domain)}</h3><span class="pill ${d.active?'':'warn'}">${esc(d.active?t('Etkin'):t('Kapalı'))}</span><span class="pill">${esc(t('{n} MB kota',{n:d.quota_mb}))}</span></div><p class="footnote">${uiRich(t('DKIM seçici: {secici}'),{secici:`<code>${esc(d.dkim_selector)}</code>`})} · ${esc(t('Oluşturulma: {tarih}',{tarih:date(d.created_at)}))}${esc(d.site_id?' · '+t('Site bağlı'):' · '+t('Site bağlı değil'))}</p><div class="row"><button class="quiet" type="button" data-hosting-dkim="${esc(d.id)}">${esc(t('DKIM üret'))}</button><button class="quiet" type="button" data-hosting-dns="${esc(d.domain)}">MX / SPF / DKIM / DMARC</button><button class="quiet" type="button" data-hosting-delete-domain="${esc(d.id)}" data-hosting-domain="${esc(d.domain)}">${esc(t('Alan adını sil'))}</button></div>${hostingDnsBlock(d.domain)}<div class="tablewrap"><table><thead><tr><th>${esc(t('Posta kutusu'))}</th><th>${esc(t('Kota'))}</th><th>${esc(t('Son giriş'))}</th><th class="km-cell"><span class="sr-only">${esc(t('İşlemler'))}</span></th></tr></thead><tbody>${hostingMailboxRows(d)}</tbody></table></div><form id="hosting-mailbox-${esc(d.id)}" class="formgrid"><label>${esc(t('Yeni posta kutusu'))} · ${esc(t('yerel bölüm'))}<input name="local_part" required maxlength="64" pattern="[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]" placeholder="info" autocomplete="off" spellcheck="false"></label><label>${esc(t('Kota (MB)'))}<input name="quota_mb" type="number" min="0" max="102400" value="1024" required></label><label>${esc(t('Parola (isteğe bağlı)'))}<input name="password" type="password" minlength="12" maxlength="256" autocomplete="new-password"><small>${esc(t('Boş bırakılırsa sunucu güçlü bir parola üretir ve yalnızca bir kez gösterir.'))}</small></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Posta kutusu ekle'))}</button></form><div class="tablewrap"><table><thead><tr><th>${esc(t('Takma ad'))}</th><th>${esc(t('Hedef'))}</th><th>${esc(t('İşlem'))}</th></tr></thead><tbody>${hostingAliasRows(d)}</tbody></table></div><form id="hosting-alias-${esc(d.id)}" class="formgrid"><label>${esc(t('Kaynak yerel bölüm'))}<input name="source_local" required maxlength="64" pattern="[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]" placeholder="satis" autocomplete="off" spellcheck="false"></label><label>${esc(t('Hedef adres'))}<input name="destination" type="email" required maxlength="254" placeholder="info@example.com" autocomplete="off"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Takma ad ekle'))}</button></form></article>`;
}
function hostingBody(){
 const s=(hostingData.settings&&hostingData.settings.settings)||{}, st=hostingData.status||{}, u=hostingData.usage||{}, domains=hostingData.domains||[];
 const services=st.services||[], stack=st.stack||{}, mode=s.mode||'dev', dcount=u.domains||{}, bcount=u.mailboxes||{}, acount=u.aliases||{};
 const switches=services.map(hostingServiceCard).join('');
 const pending=hostingPending?`<form id="hosting-service-confirm" class="formgrid"><label>${esc(hostingPending.on?t('{servis} etkinleştirilecek',{servis:hostingServices[hostingPending.service]}):t('{servis} kapatılacak',{servis:hostingServices[hostingPending.service]}))} · ${uiRich(t('onaylamak için {metin} yazın'),{metin:`<code>${hostingPending.on?'etkinleştir':'kapat'}</code>`})}<input name="confirm" required maxlength="32" autocomplete="off" spellcheck="false" placeholder="${hostingPending.on?'etkinleştir':'kapat'}"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(hostingPending.on?t('Etkinleştir'):t('Kapat'))}</button><button class="quiet" type="button" data-hosting-cancel>${esc(t('Vazgeç'))}</button></form>`:'';
 const settingsForm=`<form id="hosting-settings" class="formgrid"><label>${esc(t('Mod'))}<select name="mode"><option value="dev" ${mode==='dev'?'selected':''}>${esc(t('Geliştirme'))} · ${esc(t('yalnızca loopback + relay'))}</option><option value="public" ${mode==='public'?'selected':''}>${esc(t('Genel'))} · ${esc(t('gelen MX'))}</option></select></label><label>${esc(t('Bağlanma adresi'))}<input name="bind_address" value="${esc(s.bind_address||'127.0.0.1')}" maxlength="45" required autocomplete="off" spellcheck="false"></label><label>${esc(t('Relay sunucusu'))}<input name="relayhost" value="${esc(s.relayhost||'')}" maxlength="253" autocomplete="off" spellcheck="false" placeholder="mail.example.com"></label><label>${esc(t('Relay portu'))}<input name="relay_port" type="number" min="1" max="65535" value="${esc(s.relay_port||587)}" required></label><label>${esc(t('Relay TLS'))}<select name="relay_tls">${['starttls','ssl','none'].map(v=>`<option value="${v}" ${s.relay_tls===v?'selected':''}>${v==='starttls'?'STARTTLS':v==='ssl'?'SSL/TLS':esc(t('Yok'))}</option>`).join('')}</select></label><label>${esc(t('Sunucu adı (hostname)'))}<input name="hostname" value="${esc(s.hostname||'')}" maxlength="253" required autocomplete="off" spellcheck="false"></label><label>${esc(t('İleti boyutu (MB)'))}<input name="message_size_limit_mb" type="number" min="1" max="1024" value="${esc(s.message_size_limit_mb||25)}" required></label><label>${esc(t('Eşzamanlı bağlantı'))}<input name="max_connections" type="number" min="1" max="10000" value="${esc(s.max_connections||50)}" required></label><label>${esc(t('Mod değişikliği onayı'))} · <code>${esc(mode)}</code><input name="confirm" maxlength="32" autocomplete="off" spellcheck="false" placeholder="${esc(mode)}"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Ayarları kaydet'))}</button></form>`;
 const cards=domains.length?domains.map(hostingDomainCard).join(''):'<p class="empty">'+esc(t('Henüz posta alan adı yok. Aşağıdan ekleyin.'))+'</p>';
 return `<section class="panel hosting"><div class="row"><div><p class="eyebrow">${esc(t('POSTA BARINDIRMA'))}</p><h2>Postfix · Dovecot · OpenDKIM</h2></div><span class="pill ${stack.healthy?'':'warn'}">${esc(stack.detail||t('Durum bilinmiyor'))}</span></div><div class="notice hosting-mode ${mode==='dev'?'':'warn'}"><strong>${esc(hostingMode[mode]||mode)}</strong><br>${esc(hostingModeNote[mode]||'')}</div><div class="hosting-grid">${switches}</div>${pending}<p class="footnote">${esc(t('Servis anahtarları root yardımcı üzerinden uygulanır. Alt servisler yalnızca posta yığını açıkken etkinleştirilebilir.'))}</p><div class="cards hosting-usage">${healthCard(t('Alan adı'),esc((dcount.total||0)+' / '+(dcount.active||0)),t('Toplam / etkin'),null)} ${healthCard(t('Posta kutusu'),esc(bcount.total||0),t('Etkin: {n}',{n:esc(bcount.active||0)}),null)} ${healthCard(t('Takma ad'),esc(acount.total||0),t('Yönlendirme'),null)} ${healthCard(t('Kota'),esc(bcount.quota_mb||0),t('MB toplam'),null)}</div><h3>${esc(t('Çalışma ayarları'))}</h3>${settingsForm}</section>${hostingSecretBox()}<section class="panel hosting-domains"><div class="row"><h2>${esc(t('Alan adları ve posta kutuları'))}</h2><button class="quiet" type="button" data-hosting-refresh>${esc(t('Yenile'))}</button></div><form id="hosting-domain" class="formgrid"><label>${esc(t('Yeni alan adı'))}<input name="domain" required maxlength="253" placeholder="example.com" autocomplete="off" spellcheck="false"></label><p class="form-error" role="alert" hidden></p><button class="primary" type="submit">${esc(t('Alan adı ekle'))}</button></form>${cards}</section>`;
}
async function loadMailHosting(){
 const node=document.querySelector('#mail-hosting');
 if(!node)return;
 if(!hostingData)node.innerHTML='<section class="panel"><p class="empty">'+esc(t('Posta barındırma yükleniyor…'))+'</p></section>';
 try{
  const [s,st,u,d]=await Promise.all([api('/admin/mail/hosting/settings'),api('/admin/mail/status'),api('/admin/mail/usage'),api('/admin/mail/domains')]);
  hostingData={settings:s,status:st,usage:u,domains:d.domains||[]};hostingError='';
  const target=document.querySelector('#mail-hosting');
  if(target){target.innerHTML=hostingBody();const ops=document.createElement('div');ops.className='mail-ops-admin';target.append(ops);if(window.KatmanMailOps)window.KatmanMailOps.mountAdmin(ops)}
  bindHostingEvents();
 }catch(error){
  if(error.name==='AbortError')return;
  hostingError=error.message;
  const target=document.querySelector('#mail-hosting');
  if(target)target.innerHTML=`<section class="panel"><div class="notice danger"><strong>${esc(t('Posta barındırma yüklenemedi.'))}</strong><p>${esc(hostingError)}</p><button class="quiet" type="button" data-hosting-refresh>${esc(t('Yenile'))}</button></div></section>`;
  bindHostingEvents();
 }
}
function bindHostingEvents(){
 document.querySelectorAll('[data-hosting-refresh]').forEach(b=>b.onclick=()=>{hostingData=null;loadMailHosting()});
 document.querySelectorAll('[data-hosting-service]').forEach(b=>b.onclick=()=>{hostingPending={service:b.dataset.hostingService,on:b.dataset.hostingOn==='true'};hostingData?document.querySelector('#mail-hosting').innerHTML=hostingBody():null;bindHostingEvents()});
 const cancel=document.querySelector('[data-hosting-cancel]');if(cancel)cancel.onclick=()=>{hostingPending=null;document.querySelector('#mail-hosting').innerHTML=hostingBody();bindHostingEvents()};
 bindForm('hosting-service-confirm',async d=>{
  const pending=hostingPending;if(!pending)throw Error(t('Onay zaman aşımına uğradı; yeniden deneyin.'));
  const expected=pending.on?'etkinleştir':'kapat';
  if(String(d.confirm||'').trim().toLowerCase()!==expected)throw Error(t('Onay metni servis işlemiyle birebir eşleşmeli.'));
  await api('/admin/mail/services/'+encodeURIComponent(pending.service),'POST',{on:pending.on,confirm:String(d.confirm||'')});
  hostingPending=null;tell(t('{servis} durumu güncellendi.',{servis:hostingServices[pending.service]}));await loadMailHosting();
 });
 bindForm('hosting-settings',async d=>{
  const body={mode:d.mode,bind_address:String(d.bind_address||'').trim(),relayhost:String(d.relayhost||'').trim(),relay_port:Number(d.relay_port),relay_tls:d.relay_tls,hostname:String(d.hostname||'').trim(),message_size_limit_mb:Number(d.message_size_limit_mb),max_connections:Number(d.max_connections),confirm:String(d.confirm||'')};
  await api('/admin/mail/hosting/settings','PUT',body);
  tell(t('Posta ayarları kaydedildi.'));await loadMailHosting();
 });
 bindForm('hosting-domain',async d=>{
  const domain=String(d.domain||'').trim().toLowerCase();
  if(!domain)throw Error(t('Alan adı gerekli.'));
  const result=await api('/admin/mail/domains','POST',{domain});
  tell(t('Alan adı eklendi · {alan}',{alan:result.domain}));await loadMailHosting();
 });
 (hostingData?.domains||[]).forEach(domain=>{
  bindForm('hosting-mailbox-'+domain.id,async d=>{
   const body={domain_id:domain.id,local_part:String(d.local_part||'').trim().toLowerCase(),quota_mb:Number(d.quota_mb)};
   if(d.password)body.password=String(d.password);
   const result=await api('/admin/mail/mailboxes','POST',body);
   hostingSecret=result.password?{email:result.email,password:result.password}:null;
   tell(t('Posta kutusu oluşturuldu · {eposta}',{eposta:result.email})+(result.password?' · '+t('parola yalnızca bir kez gösteriliyor.'):''));
   await loadMailHosting();
  });
  bindForm('hosting-alias-'+domain.id,async d=>{
   await api('/admin/mail/aliases','POST',{domain_id:domain.id,source_local:String(d.source_local||'').trim().toLowerCase(),destination:String(d.destination||'').trim().toLowerCase()});
   tell(t('Takma ad eklendi.'));await loadMailHosting();
  });
 });
 const hostingMailboxReset=async id=>{
  const value=await uiPrompt({title:N_('Parola sıfırla'),label:N_('Yeni parola (en az 12 karakter). Boş bırakılırsa sunucu üretir.'),inputType:'password',confirmLabel:N_('Parolayı yenile')});
  if(value===null)return;
  const body={};if(value.trim())body.password=value.trim();
  try{const result=await api('/admin/mail/mailboxes/'+encodeURIComponent(id)+'/password','POST',body);hostingSecret={email:result.email,password:result.password};tell(result.password?t('Parola yenilendi; yalnızca bir kez gösteriliyor.'):t('Parola güncellenemedi.'));await loadMailHosting()}catch(error){tell(error.message,true)}
 };
 const hostingMailboxDelete=async(id,local)=>{
  if(!await uiConfirm({title:N_('Posta kutusu silinsin mi?'),body:t('{ad} posta kutusu ve içindeki iletiler kalıcı olarak silinir.',{ad:local}),requireText:local,requireLabel:N_('Onaylamak için yerel bölümü yazın:'),danger:true}))return;
  const value=local;
  try{await api('/admin/mail/mailboxes/'+encodeURIComponent(id),'DELETE',{confirm:value});tell(t('Posta kutusu silindi.'));await loadMailHosting()}catch(error){tell(error.message,true)}
 };
 KatmanMenu.bind(document,'[data-hosting-mbx]',b=>[{label:t('Parola sıfırla'),onSelect:()=>hostingMailboxReset(b.dataset.hostingMbx)},{separator:true},{label:t('Sil'),danger:true,onSelect:()=>hostingMailboxDelete(b.dataset.hostingMbx,b.dataset.hostingLocal)}]);
 document.querySelectorAll('[data-hosting-delete-alias]').forEach(b=>b.onclick=async()=>{
  const source=b.dataset.hostingSource;
  if(!await uiConfirm({title:N_('Takma ad silinsin mi?'),requireText:source,requireLabel:N_('Onaylamak için kaynak adı yazın:'),danger:true}))return;
  const value=source;
  try{await api('/admin/mail/aliases/'+encodeURIComponent(b.dataset.hostingDeleteAlias),'DELETE',{confirm:value});tell(t('Takma ad silindi.'));await loadMailHosting()}catch(error){tell(error.message,true)}
 });
 document.querySelectorAll('[data-hosting-delete-domain]').forEach(b=>b.onclick=async()=>{
  const domain=b.dataset.hostingDomain;
  if(!await uiConfirm({title:N_('Posta alan adı silinsin mi?'),requireText:domain,requireLabel:N_('Onaylamak için alan adını yazın:'),danger:true}))return;
  const value=domain;
  try{await api('/admin/mail/domains/'+encodeURIComponent(b.dataset.hostingDeleteDomain),'DELETE',{confirm:value});tell(t('Alan adı silindi.'));await loadMailHosting()}catch(error){tell(error.message,true)}
 });
 document.querySelectorAll('[data-hosting-dkim]').forEach(b=>b.onclick=async()=>{
  b.disabled=true;
  try{const result=await api('/admin/mail/domains/'+encodeURIComponent(b.dataset.hostingDkim)+'/dkim','POST');tell(t('DKIM anahtarı üretildi · {ad}',{ad:result.dns_name}));hostingDns={domain:result.domain,records:[{type:'DKIM',name:result.dns_name,value:result.record,note:t('Üretilen anahtar; DNS TXT kaydı olarak yayınlayın.')}],guidance:t('DKIM anahtarı sunucuda üretildi. Aşağıdaki TXT kaydını DNS sağlayıcınızda yayınlayın.')};await loadMailHosting()}catch(error){tell(error.message,true);b.disabled=false}
 });
 document.querySelectorAll('[data-hosting-dns]').forEach(b=>b.onclick=async()=>{
  b.disabled=true;
  try{const result=await api('/admin/mail/dns/'+encodeURIComponent(b.dataset.hostingDns));hostingDns={domain:result.domain,records:result.records,guidance:result.guidance};await loadMailHosting()}catch(error){tell(error.message,true);b.disabled=false}
 });
 document.querySelectorAll('[data-hosting-copy]').forEach(b=>b.onclick=async()=>{
  const record=hostingDns&&hostingDns.records?hostingDns.records[Number(b.dataset.hostingCopy)]:null;
  if(!record||!record.value)return;
  try{await navigator.clipboard.writeText(record.value);tell(t('DNS değeri panoya kopyalandı.'))}catch(e){tell(t('Kopyalanamadı; metni seçip elle kopyalayın.'),true)}
 });
 const copySecret=document.querySelector('[data-hosting-copy-secret]');
 if(copySecret)copySecret.onclick=async()=>{try{await navigator.clipboard.writeText(hostingSecret.password);tell(t('Parola panoya kopyalandı.'))}catch(e){tell(t('Parola kopyalanamadı; metni seçip elle kopyalayın.'),true)}};
 const closeSecret=document.querySelector('[data-hosting-secret-close]');
 if(closeSecret)closeSecret.onclick=()=>{hostingSecret=null;document.querySelector('#mail-hosting').innerHTML=hostingBody();bindHostingEvents()};
}

/* ---------------------------------------------------------------- UI shell v2 */
/* Real remaining capacity for the domain wizard: plan slots (same rule as the
 * server's admission gate, limit 0 = none) and the host runtime envelope. */
const UI_CAP_LABEL=uiLazyT({max_addon:N_('Ek alan adı'),max_subdomains:N_('Alt alan adı'),max_aliases:N_('Takma ad'),max_sites:N_('Site'),max_domains:N_('Alan adı toplamı'),max_disk_mb:N_('Disk')});
let uiCapCache={};
async function uiWizardCapacity(subId){
 const key=String(subId);
 const hit=uiCapCache[key];
 if(hit&&Date.now()-hit.at<15000)return hit.data;
 try{const data=await api('/subscriptions/'+encodeURIComponent(key)+'/capacity');uiCapCache[key]={at:Date.now(),data};return data}catch(e){return null}
}
function uiWizardCapNotice(cap,kind){
 const k=(cap.kinds||{})[kind];
 if(!k)return '';
 const rows=(k.checks||[]).map(c=>'<li>'+esc(t('{tur}: {kullanilan} / {sinir} kullanılıyor, {kalan} kaldı',{tur:UI_CAP_LABEL[c.key]||c.key,kullanilan:uiFmtCount(c.used),sinir:uiFmtCount(c.limit),kalan:uiFmtCount(c.remaining)}))+'</li>').join('');
 const h=cap.host||{};
 const runtime=kind!=='alias';
 let hostLine='';
 if(runtime&&h.remaining){
  hostLine='<p>'+esc(t('Sunucu: {ram} MiB RAM ve {cpu} milliCPU boş; bu alan adı {ayrilan_ram} MiB / {ayrilan_cpu} milliCPU ayırır (yaklaşık {n} runtime daha sığar).',{ram:uiFmtCount(h.remaining.ram_mb),cpu:uiFmtCount(h.remaining.cpu_millis),ayrilan_ram:uiFmtCount(h.requested.ram_mb),ayrilan_cpu:uiFmtCount(h.requested.cpu_millis),n:uiFmtCount(h.runtimes_left)}))+'</p>';
 }
 if(!k.allowed){
  const why=(k.blocked_by||[]).map(b=>UI_CAP_LABEL[b]||b).join(', ');
  return '<div class="notice danger" data-addon-capacity><strong>'+esc(t('Limit dolu: {neden}.',{neden:why}))+'</strong><p>'+esc(t('Bu abonelikte bu türden yeni alan adı eklenemez; planı yükseltin veya kullanılmayan bir alan adını silin.'))+'</p><ul>'+rows+'</ul></div>';
 }
 if(runtime&&h.fits===false){
  return '<div class="notice danger" data-addon-capacity><strong>'+esc(t('Sunucu kapasitesi dolu.'))+'</strong>'+hostLine+'<p>'+esc(t('Boş bir runtime kapatın veya sunucu kaynağını artırın.'))+'</p></div>';
 }
 const tone=k.remaining<=1||(runtime&&h.runtimes_left<=1)?'notice warn':'notice';
 return '<div class="'+tone+'" data-addon-capacity><strong>'+esc(t('Kalan kapasite: bu türden {n} alan adı daha eklenebilir.',{n:uiFmtCount(k.remaining)}))+'</strong><ul>'+rows+'</ul>'+hostLine+'</div>';
}
// UI-SHELL-BEGIN
function shell(){uiShell()}
/* Plesk-style navigation tree. Labels are the product contract: the static
 * contract test and /ui/menu MENU_TREE pin the same groups/items. `disabled`
 * items stay focusable but never navigate; `badge` is a /ui/counts key and is
 * set only on the five items named in the requirement. Single-item groups
 * (Anasayfa) render as a direct link so the sidebar has no duplicate header. */
const UI_DISABLED_TOOLTIP=N_('Henüz kullanılamıyor');
const UI_MENU=[
 {id:'home',label:'Anasayfa',icon:'overview',items:[
  {key:'dashboard',label:'Anasayfa'},
  {key:'alerts',label:'Uyarılar',badge:'site_alerts',roles:['customer','reseller']},
  {key:'usage',label:'Kaynak kullanımı',roles:['customer','reseller']}]},
 {id:'hosting',label:'Barındırma Hizmetleri',icon:'sites',items:[
  {key:'customers',label:'Müşteriler',badge:'customers',roles:['superadmin','reseller']},
  {key:'resellers',label:'Bayiler',badge:'resellers',roles:['superadmin']},
  {key:'domains',label:'Alan Adları',badge:'domains'},
  {key:'subscriptions',label:'Abonelikler',badge:'subscriptions'},
  {key:'plans',label:'Servis Planları',roles:['superadmin','reseller']},
  {key:'billing',label:'Ödemeler'}]},
 {id:'services',label:'Servis Bağlantıları',icon:'link',roles:['superadmin','reseller'],items:[
  {key:'jobs',label:'İşlem Listesi',badge:'jobs_open'}]},
 {id:'server',label:'Sunucu Yönetimi',icon:'server',items:[
  {key:'settings',label:'Araçlar ve Ayarlar',roles:['superadmin']},
  {key:'metrics',label:'İstatistikler',roles:['superadmin']},
  {key:'extensions',label:'Uzantılar',roles:['superadmin']},
  {key:'wordpress',label:'WordPress',roles:['superadmin']},
  {key:'health',label:'Monitoring',roles:['superadmin']},
  {key:'security-overview',label:'Güvenlik Özeti',roles:['superadmin']},
  {key:'firewall',label:'Güvenlik Duvarı',roles:['superadmin']},
  {key:'host-services',label:'Servisler',roles:['superadmin']},
  {key:'updates',label:'Güvenlik ve Güncellemeler',roles:['superadmin']},
  {key:'email-notifications',label:'E-posta Bildirimleri',roles:['superadmin']},
  {key:'nodejs',label:'Node.js',roles:['superadmin','reseller']},
  {key:'python',label:'Python',roles:['superadmin','reseller']},
  {key:'dotnet',label:'.NET',roles:['superadmin','reseller']},
  {key:'docker',label:'Docker',roles:['superadmin']},
  {key:'files',label:'Dosya Yöneticisi',roles:['superadmin']}]},
 {id:'profile',label:'Profilim',icon:'user',items:[
  {key:'profile',label:'Profil ve Tercihler'},
  {key:'password',label:'Şifre Değiştir'}]}
];
/* Pages that keep working without a sidebar entry (Sites, Databases, Mail,
 * Backups, Catalog, Audit, 2FA, ...). They are reachable from dashboard cards,
 * subscription/domain detail or profile, and a legacy flat hash may still open
 * them; they are never re-added as duplicate top-level nav entries. */
const UI_EXTRA_ROUTES=['sites','databases','mail','backups','security','audit','api-token','notifications','cloudflare','capacity','overview','subscription-new','domain-new','reconcile','waf','users'];
const UI_PLACEHOLDER={
 connections:{title:N_('Ek servis bağlantıları'),desc:N_('Dokümantasyon, durum sayfası ve destek bağlantıları burada yönetilecek. Yapılandırılabilir dış linkler henüz backend tarafında hazır değil.'),icon:'link'},
 'dns-tunnel':{title:N_('DNS ve tünel'),desc:N_('Yerel DNS, Cloudflare tüneli ve genel DNS kayıtları bu ekranda toplanacak. Şimdilik site kartlarındaki DNS bölümünü kullanın.'),icon:'cloud'},
 settings:{title:N_('Genel ayarlar'),desc:N_('Panel geneli tercihler, dil ve görünüm seçenekleri burada yer alacak. Tema seçimi Profilim ekranından yapılabilir.'),icon:'settings'},
 'api-token':{title:N_('API tokenları'),desc:N_('Makine erişimi için token oluşturma ve iptal etme bu ekranda olacak. Token yönetimi backend uç noktaları hazır olduğunda açılır.'),icon:'lock'},
 notifications:{title:N_('Bildirimler'),desc:N_('E-posta ve panel içi uyarı tercihleri. Şimdilik e-posta tercihleri Mail ekranından yönetilir.'),icon:'bell'},
 cloudflare:{title:'Cloudflare',desc:N_('Alan adı bazlı proxy, DNS ve tünel ayarları bu ekranda toplanacak. Cloudflare entegrasyonu henüz etkin değil.'),icon:'cloud'},
 metrics:{title:N_('Metrikler'),desc:N_('İşlemci, bellek, disk ve trafik serileri. Canlı metrikler Sağlık & İzleme ekranında.'),icon:'chart'},
 capacity:{title:N_('Kapasite'),desc:N_('Runtime slotları, RAM ve CPU rezervasyon özeti. Kapasite raporu backend uç noktası hazır olduğunda açılır.'),icon:'chart'}
};
const UI_STATUS=uiLazyT({active:N_('Aktif'),ready:N_('Hazır'),suspended:N_('Askıda'),disabled:N_('Kapalı'),pending:N_('Bekliyor'),provisioning:N_('Kuruluyor'),running:N_('Çalışıyor'),queued:N_('Sırada'),failed:N_('Hata'),deleted:N_('Silindi'),terminated:N_('Kapandı'),expired:N_('Süresi doldu'),locked:N_('Kilitli'),succeeded:N_('Tamamlandı'),verified:N_('Doğrulandı'),warning:N_('Uyarı'),critical:N_('Kritik'),unknown:N_('Bilinmiyor')});
const UI_DOMAIN_KINDS=uiLazyT({primary:N_('Birincil'),addon:N_('Addon'),subdomain:N_('Alt alan adı'),alias:N_('Takma ad')});
const UI_SSL=uiLazyT({active:N_('Etkin'),valid:N_('Geçerli'),pending:N_('Bekliyor'),expired:N_('Süresi doldu'),failed:N_('Hata'),none:t('Yok'),disabled:N_('Kapalı')});
const UI_RUNTIME=uiLazyT({php:'PHP',node:'Node.js',python:'Python',dotnet:'.NET',docker:'Docker',static:N_('Statik')});
const UI_WAF=uiLazyT({active:N_('Etkin'),detection:N_('İzleme'),off:N_('Kapalı')});
const UI_HOSTING_KINDS=uiLazyT({php:'PHP 8.3',node:'Node.js',python:'Python',dotnet:'.NET',mail_only:N_('Yalnızca mail'),dns_only:N_('Yalnızca DNS'),standard:N_('Standart')});
const UI_TABS_SUB=[['domains',N_('Web Siteleri ve Alan Adları')],['mail',N_('Posta')],['databases',N_('Veritabanları')],['docker','Docker'],['stats',N_('İstatistikler')],['cron',N_('Zamanlanmış Görevler')],['backups',N_('Yedekler')],['billing',N_('Ödemeler')],['account',N_('Hesap')]];
const UI_TABS_DOMAIN_BASE=[['general',N_('Genel')],['dns','DNS'],['ssl','SSL'],['mail',N_('Mail')],['files',N_('Dosyalar')]];
/* Domain-tab registry. static/views/*.js register themselves when they load;
 * a double registration keeps the last (most specific) implementation. The
 * shell never assumes a module exists: a missing key renders a retry notice. */
window.KatmanDomainTabs=(function(){const registry=Object.create(null);return{
 register:function(key,spec){if(key&&spec)registry[String(key)]=spec},
 get:function(key){return registry[String(key)]||null},
 has:function(key){return Boolean(registry[String(key)])},
 keys:function(){return Object.keys(registry)}
}})();
/* "Dağıtım" tab: the existing release editor (ZIP / public GitHub) mounted in
 * the domain view, so a container site can get its first app from where it
 * was created. */
window.KatmanDomainTabs.register('deploy',{label:N_('Dağıtım'),render:function(host){
 const d=domDetailData||{};const id=d.site_id;const site=id?sites.find(s=>s.id===id):null;
 if(!id||!site||!site.kind){host.innerHTML='<div class="notice">'+esc(t('Bu alan adının dağıtılabilir bir sitesi yok (takma ad veya eski site).'))+'</div>';return null}
 if(site.state!=='ready'){host.innerHTML='<div class="notice">'+esc(t('Site henüz hazır değil; kurulum bitince proje yükleyebilirsiniz.'))+'</div>';return null}
 host.innerHTML='<div id="releases-'+esc(id)+'"><p class="empty">'+esc(t('Dağıtım bilgisi yükleniyor…'))+'</p></div>';
 releaseEditor(id);return null}});
/* Page-module registry. static/views/{operations,stats-page,settings,
 * profile,extensions}.js register here; app.js owns only the shell and the
 * dispatch. A key with no module keeps its built-in/legacy renderer, so a
 * missing script degrades to the previous screen instead of a blank page. */
window.KatmanPages=(function(){const registry=Object.create(null);return{
 register:function(key,spec){if(key&&spec)registry[String(key)]=spec},
 get:function(key){return registry[String(key)]||null},
 has:function(key){return Boolean(registry[String(key)])},
 keys:function(){return Object.keys(registry)}
}})();
let uiPageInstance=null,uiPageKey='',uiPageHostEl=null;
function uiDestroyPage(){const inst=uiPageInstance;uiPageInstance=null;uiPageKey='';uiPageHostEl=null;if(inst&&typeof inst.destroy==='function'){try{inst.destroy()}catch(e){}}}
let uiCounts=null,uiMenu=null,uiChromeBusy=false,uiMenuCollapsed=false;
let svcPlans=null,svcPlansLoaded=false,svcPlansError='',svcCapacity=null;
let subList=null,subLoaded=false,subLoading=false,subError='',subFilter={q:'',status:'',plan:'',page:1,per:10};
let subDetail=null,subDetailData=null,subDetailError='',subTab='general',subDomains=null,subDomainsFor=null,subDomainsLoading=false,subDetailLoading=false,subOpenRows={},subRowTab={},subDomQuery='',subMail=null,subMailFor=null,subMailLoading=false,subMailError='',subMailTab='addresses',subDbs=null,subDbsFor=null,subDbsLoading=false,subDbsError='',subDbOpen={},subDbStats={},subDbCheck={},subAccTab='resources',subPreview={},subCron=null,subCronFor=null,subCronLoading=false,subCronError='',uiSubDiskTimer=null;
let domList=null,domLoaded=false,domLoading=false,domError='',domFilter={q:'',kind:'',status:'',page:1,per:12};
let domDetail=null,domDetailData=null,domDetailError='',domTab='general',domDetailLoading=false;
let uiModal=null,uiWizardOpen=false;
let uiSearchData=null,uiSearchBusy=false,uiSearchFailed=false;

/* Domain tab bar: the built-in tabs plus every module that registered through
 * KatmanDomainTabs before the detail view was painted. Registry order is the
 * script order in index.html; an already-known key keeps its built-in label. */
function uiDomainTabs(){const tabs=UI_TABS_DOMAIN_BASE.slice();if(domDetailData&&KatmanSiteType.has(domDetailData,'deploy'))tabs.splice(1,0,['deploy',N_('Dağıtım')]);const reg=window.KatmanDomainTabs;
 if(reg&&typeof reg.keys==='function')reg.keys().forEach(k=>{if(tabs.some(t=>t[0]===k))return;const spec=typeof reg.get==='function'?reg.get(k):null;tabs.push([k,uiText(spec&&spec.label,k)])});
 return tabs.map(x=>[x[0],t(x[1])])}
function uiArr(value,key){if(Array.isArray(value))return value;if(value&&Array.isArray(value[key]))return value[key];return []}
function uiNum(value,fallback){const n=Number(value);return Number.isFinite(n)?n:Number(fallback||0)}
function uiText(value,fallback){const s=value===undefined||value===null?'':String(value);return s||fallback||''}
function uiPill(text,tone){return `<span class="pill ${esc(tone||'')}">${esc(text)}</span>`}
function uiTone(status){return ['failed','suspended','disabled','critical','deleted','expired','locked','terminated'].includes(status)?'bad':['pending','provisioning','queued','warning','unknown'].includes(status)?'warn':''}
function uiStatusLabel(status){return UI_STATUS[status]||uiText(status,t('Bilinmiyor'))}
function uiStatusPill(status){return uiPill(uiStatusLabel(status),uiTone(status))}
function uiBytes(mb){const n=uiNum(mb);if(n>=1024)return (n/1024).toFixed(1).replace('.', ',')+' GB';return (n<10?Math.round(n*10)/10:Math.round(n))+' MB'}
function uiFmtCount(value){return uiNum(value).toLocaleString('tr-TR')}
function uiRoleLabel(role){return roles[role]?t(roles[role]):uiText(role,'—')}
function uiBar(used,limit,tone){const u=uiNum(used),l=uiNum(limit);const value=l>0?Math.min(100,Math.round(u/l*100)):0;return `<div class="usage"><div class="usage-track"><span class="usage-fill ${esc(tone||'')}" data-pct="${esc(value)}"></span></div><small>${esc(uiBytes(u))} / ${esc(l>0?uiBytes(l):t('sınırsız'))}</small></div>`}
// CSP forbids inline style attributes (style-src 'self'), so usage widths are
// applied through the CSSOM after the markup is in the document.
function uiPaintBars(){document.querySelectorAll('.usage-fill[data-pct]').forEach(el=>{el.style.width=uiNum(el.dataset.pct)+'%'})}
/* Bars are painted from data-pct (CSP forbids inline style attributes); any
   re-render anywhere repaints them so a bar never shows a stale or full width. */
let uiBarFrame=0;new MutationObserver(()=>{if(uiBarFrame)return;uiBarFrame=requestAnimationFrame(()=>{uiBarFrame=0;uiPaintBars()})}).observe(document.documentElement,{childList:true,subtree:true});
function uiEmpty(title,desc,action){return `<div class="empty-state"><div class="empty-icon">${icon('layers')}</div><strong>${esc(title)}</strong><p>${esc(desc)}</p>${action||''}</div>`}
function uiSkeleton(rows,cols){const cell='<span class="skeleton-cell"></span>'.repeat(uiNum(cols,4));const row='<div class="skeleton-row">'+cell+'</div>';return '<div class="skeleton-wrap" aria-hidden="true">'+row.repeat(uiNum(rows,5))+'</div>'}
function uiPageHead(eyebrow,title,desc,actions){return `<div class="pagehead"><div><p class="eyebrow">${esc(eyebrow)}</p><h1>${esc(title)}</h1><p class="muted">${esc(desc)}</p></div><div class="page-actions">${actions||''}</div></div>`}
function uiTabBar(tabs,active,attr){return `<div class="tabbar" role="tablist">${tabs.map(t=>`<button type="button" class="tab ${t[0]===active?'active':''}" role="tab" aria-selected="${t[0]===active?'true':'false'}" data-tab-key="${esc(t[0])}" ${esc(attr)}="${esc(t[0])}">${esc(t[1])}</button>`).join('')}</div>`}
function uiField(label,control,hint,topic){return `<label class="field"><span>${esc(label)}${window.KatmanHelp?topic?KatmanHelp.button(topic):KatmanHelp.field(label):''}</span>${control}${hint?`<small>${esc(hint)}</small>`:''}</label>`}
function uiSelect(name,options,selected,attrs){return `<select name="${esc(name)}" ${attrs||''}>${options.map(o=>`<option value="${esc(o[0])}" ${String(o[0])===String(selected)?'selected':''}>${esc(o[1])}</option>`).join('')}</select>`}
function uiStat(label,value,note,iconName,tone){return `<article class="stat-card ${esc(tone||'')}"><span class="stat-icon">${icon(iconName||'layers')}</span><div><span class="stat-label">${esc(label)}</span><strong class="stat-value">${esc(value)}</strong><small>${esc(note)}</small></div></article>`}
function uiStatGrid(cards){return `<div class="stat-grid">${cards.map(c=>uiStat(c[0],c[1],c[2],c[3],c[4])).join('')}</div>`}
function uiStripTop(map){let best='',n=0;Object.keys(map).forEach(k=>{if(map[k]>n){n=map[k];best=k}});return n?[best,n]:['',0]}
function uiStripDomains(){
 const l=domList||[];if(!l.length)return '';
 const k=x=>uiText(x.kind,'primary'),cnt=n=>l.filter(d=>k(d)===n).length;
 const ssl=l.filter(d=>uiDomainSsl(d).tone==='').length,susp=l.filter(d=>uiText(d.status||d.state)==='suspended').length;
 return uiStatGrid([[t('Toplam alan adı'),uiFmtCount(l.length),t('Tüm abonelikler'),'domain',''],[t('Birincil'),uiFmtCount(cnt('primary')),t('{alt} alt · {addon} addon · {takma} takma',{alt:uiFmtCount(cnt('subdomain')),addon:uiFmtCount(cnt('addon')),takma:uiFmtCount(cnt('alias'))}),'layers',''],[t('SSL etkin'),uiFmtCount(ssl)+' / '+uiFmtCount(l.length),ssl<l.length?t('{n} alan adında eksik',{n:uiFmtCount(l.length-ssl)}):t('Tümü korumalı'),'waf',ssl<l.length?'warn':''],[t('Askıda'),uiFmtCount(susp),susp?t('Erişime kapalı'):t('Askıda alan adı yok'),'clock',susp?'warn':'']]);
}
function uiStripSubs(){
 const l=subList||[];if(!l.length)return '';
 let used=0,limit=0,unl=false;l.forEach(s=>{const d=uiSubDisk(s);used+=d[0];if(d[1]>0)limit+=d[1];else unl=true});
 const plans={};l.forEach(s=>{const n=uiSubPlanName(s);plans[n]=(plans[n]||0)+1});const top=uiStripTop(plans);
 const act=l.filter(s=>uiSubStatus(s)==='active').length,susp=l.filter(s=>uiSubStatus(s)==='suspended').length;
 return uiStatGrid([[t('Toplam abonelik'),uiFmtCount(l.length),t('{n} aktif',{n:uiFmtCount(act)}),'layers',''],[t('Disk kullanımı'),uiBytes(used),unl||!limit?t('Sınırsız planlar dahil'):t('/ {n} limit',{n:uiBytes(limit)}),'chart',limit&&!unl&&used>=limit*0.9?'warn':''],[t('Plan dağılımı'),top[0]||'—',top[0]?t('{n} abonelik · {plan} plan',{n:uiFmtCount(top[1]),plan:uiFmtCount(Object.keys(plans).length)}):t('Plan yok'),'database',''],[t('Askıda'),uiFmtCount(susp),susp?t('Kullanıma kapalı'):t('Askıda abonelik yok'),'clock',susp?'warn':'']]);
}
function uiStripPlans(plans){
 if(!plans||!plans.length)return '';
 const def=plans.find(p=>p.is_default),prof={};plans.forEach(p=>{const n=uiText(p.profile,'micro');prof[n]=(prof[n]||0)+1});
 const profTxt=Object.keys(prof).map(k=>k+' '+uiFmtCount(prof[k])).join(' · ');
 const cards=[[t('Toplam plan'),uiFmtCount(plans.length),t('{n} aktif',{n:uiFmtCount(plans.filter(p=>uiText(p.status||'active')==='active').length)}),'layers',''],[t('Varsayılan plan'),def?uiText(def.name,def.key):'—',def?t('Yeni aboneliklerde seçili gelir'):t('Varsayılan tanımlı değil'),'waf',def?'':'warn']];
 if(subLoaded&&subList){const keys=plans.map(p=>String(p.key||p.id||p.name));const n=subList.filter(s=>keys.includes(String(s.plan_key||s.plan_id||s.service_plan_id||uiSubPlanName(s)))).length;cards.push([t('Plana bağlı abonelik'),uiFmtCount(n),t('{n} abonelikten',{n:uiFmtCount(subList.length)}),'database',''])}
 cards.push([t('Profil dağılımı'),profTxt||'—',t('Site kaynak profili'),'chart','']);
 return uiStatGrid(cards);
}
function uiSubDomain(s){return uiText(s.primary_hostname||s.primary_domain||s.domain||s.name,'abonelik')}
function uiSubOwner(s){const owner=s.owner;return uiText(s.owner_username||s.owner_name||(owner&&(owner.username||owner.name)),'—')}
function uiSubPlanName(s){const plan=s.plan;return uiText(s.plan_name||s.service_plan_name||(plan&&plan.name),'—')}
function uiSubStatus(s){return uiText(s.status||s.state,'active')}
function uiSubLimits(s){return s.limits||s.limits_snapshot||{}}
function uiSubDisk(s){
 const u=s.usage||{},l=uiSubLimits(s);
 const used=u.disk_bytes!==undefined?Math.round(uiNum(u.disk_bytes)/1048576):uiNum(s.disk_used_mb!==undefined?s.disk_used_mb:u.disk_mb);
 const limit=uiNum(l.max_disk_mb!==undefined?l.max_disk_mb:(l.disk_mb!==undefined?l.disk_mb:s.disk_limit_mb));
 return [used,limit];
}
function uiSubDomains(s){
 const u=s.usage||{},l=uiSubLimits(s);
 const used=u.domains!==undefined?u.domains:(s.domain_count!==undefined?s.domain_count:s.domains_count);
 /* No usage yet: count the loaded domains, never show the limit as usage. */
 if(used===undefined)return (domList||[]).filter(d=>String(d.subscription_id)===String(s.id)).length||1;
 return uiNum(used);
}
function uiPlanLimits(p){
 const l=(p&&(p.limits||p.limits_json))||p||{};
 return {disk_mb:uiNum(l.max_disk_mb!==undefined?l.max_disk_mb:(l.disk_mb!==undefined?l.disk_mb:l.disk)),
  domains:uiNum(l.max_domains!==undefined?l.max_domains:l.domains),
  sites:uiNum(l.max_sites!==undefined?l.max_sites:l.sites),
  mailboxes:uiNum(l.max_mailboxes!==undefined?l.max_mailboxes:l.mailboxes),
  databases:uiNum(l.max_databases!==undefined?l.max_databases:l.databases),
  addon:uiNum(l.max_addon),subdomains:uiNum(l.max_subdomains),aliases:uiNum(l.max_aliases),
  ram_mb:uiNum(l.ram_mb),cpu_millis:uiNum(l.cpu_millis)};
}
function uiCanGroup(group){return !group.roles||group.roles.includes(me.role)}
function uiCanItem(item){return !item.roles||item.roles.includes(me.role)}
/* Labels stay Turkish literals in UI_MENU (contract test); t() runs here. */
function uiVisibleMenu(){return UI_MENU.filter(uiCanGroup).map(g=>({id:g.id,label:t(g.label),icon:g.icon,items:g.items.filter(uiCanItem).map(it=>Object.assign({},it,{label:t(it.label)}))})).filter(g=>g.items.length)}
function uiExpandedGroups(){try{const raw=localStorage.getItem('clp_nav_groups');if(raw)return new Set(JSON.parse(raw))}catch(e){}return new Set(['home','hosting'])}
function uiSaveExpanded(set){try{localStorage.setItem('clp_nav_groups',JSON.stringify(Array.from(set)))}catch(e){}}
let uiGroupsOpen=uiExpandedGroups();
function uiFindItem(key){for(const group of UI_MENU){const item=group.items.find(it=>it.key===key);if(item)return {group,item}}return null}
function uiMenuKeyValid(key){const hit=uiFindItem(key);return Boolean(hit&&!hit.item.disabled&&uiCanGroup(hit.group)&&uiCanItem(hit.item))}
function uiRouteKeyValid(key){return uiMenuKeyValid(key)||UI_EXTRA_ROUTES.includes(key)}
function uiBadgeValue(key){if(!uiCounts)return 0;const direct=uiCounts[key];if(direct!==undefined)return uiNum(direct);const usage=uiCounts.usage||{};return uiNum(usage[key])}
function uiBadgeHtml(key){const n=uiBadgeValue(key);return `<span class="nav-badge" data-badge="${esc(key)}" ${n?'':'hidden'}>${esc(uiFmtCount(n))}</span>`}
function uiNavItemHtml(item){
  if(item.disabled)return `<button type="button" class="nav-item disabled" aria-disabled="true" title="${esc(t(item.tooltip||UI_DISABLED_TOOLTIP))}" data-nav-disabled="${esc(item.key)}"><span class="nav-item-label">${esc(item.label)}</span></button>`;
 const on=item.key===tab;
 return `<button type="button" class="nav-item ${on?'active':''}" data-go="${esc(item.key)}" aria-current="${on?'page':'false'}" title="${esc(item.label)}"><span class="nav-item-label">${esc(item.label)}</span>${item.badge?uiBadgeHtml(item.badge):''}</button>`;
}
/* Icon-only (collapsed) rows keep the label and the badge counts reachable via
 * title/aria-label, because the visible text and badges are hidden there. */
function uiGroupTip(group,fallback){
 const parts=[];
 group.items.forEach(it=>{if(!it.badge)return;const n=uiBadgeValue(it.badge);if(n)parts.push(it.label+' '+uiFmtCount(n))});
 /* Plain text for title/aria-label (setAttribute), never HTML. */
 return parts.length?fallback+' · '+parts.join(' · '):fallback;
}
function uiRefreshGroupTips(){
 const menu=uiVisibleMenu?uiVisibleMenu():[];
 menu.forEach(group=>{
  const sec=document.querySelector('.nav-group[data-group="'+CSS.escape(String(group.id))+'"]');if(!sec)return;
  const btn=sec.querySelector('.nav-group-btn');if(!btn||btn.disabled)return;
  const tip=uiGroupTip(group,group.label);
  btn.setAttribute('title',tip);btn.setAttribute('aria-label',tip);
 });
}
function uiGroupHtml(group){
 const active=group.items.some(it=>it.key===tab);
 /* A lone entry is a direct link, so it carries the page's own name. */
 if(group.items.length===1){
  const item=group.items[0];
   if(item.disabled)return `<section class="nav-group single" data-group="${esc(group.id)}"><button type="button" class="nav-group-btn nav-single disabled" aria-disabled="true" title="${esc(t(item.tooltip||UI_DISABLED_TOOLTIP))}" data-nav-disabled="${esc(item.key)}"><span class="nav-group-icon">${icon(group.icon)}</span><span class="nav-group-label">${esc(item.label)}</span></button></section>`;
  const tip=uiGroupTip(group,item.label);
  return `<section class="nav-group single ${active?'open active':''}" data-group="${esc(group.id)}"><button type="button" class="nav-group-btn nav-single ${active?'active':''}" data-go="${esc(item.key)}" aria-current="${active?'page':'false'}" aria-label="${esc(tip)}" title="${esc(tip)}"><span class="nav-group-icon">${icon(group.icon)}</span><span class="nav-group-label">${esc(item.label)}</span>${item.badge?uiBadgeHtml(item.badge):''}</button></section>`;
 }
 const open=uiGroupsOpen.has(group.id)||active;
 const body=group.items.map(uiNavItemHtml).join('');
 const tip=uiGroupTip(group,group.label);
 return `<section class="nav-group ${open?'open':''} ${active?'active':''}" data-group="${esc(group.id)}"><button type="button" class="nav-group-btn" data-group-toggle="${esc(group.id)}" aria-expanded="${open?'true':'false'}" aria-label="${esc(tip)}" title="${esc(tip)}"><span class="nav-group-icon">${icon(group.icon)}</span><span class="nav-group-label">${esc(group.label)}</span><span class="nav-chevron">${icon('chevron')}</span></button><div class="nav-items" ${open?'':'hidden'}>${body}</div></section>`;
}
function uiDomCrumb(){
 const d=domDetailData,sep='<span class="crumb-sep">/</span>';
 const name=d?uiText(d.hostname||d.domain,domDetail):uiText((domList||[]).find(x=>String(x.id)===String(domDetail))?.hostname,'…');
 const parts=['<button type="button" class="crumb-link" data-go="subscriptions">'+esc(t('Abonelikler'))+'</button>'];
 const subName=d?uiText(d.subscription_name,uiSubNameById(d.subscription_id)):'';
 if(d&&d.subscription_id&&subName!==name)parts.push(`<button type="button" class="crumb-link" data-crumb-sub="${esc(d.subscription_id)}">${esc(subName)}</button>`);
 if(d&&d.parent&&d.parent.hostname&&d.parent_id&&d.parent.hostname!==subName)parts.push(`<button type="button" class="crumb-link" data-crumb-dom="${esc(d.parent_id)}">${esc(d.parent.hostname)}</button>`);
 if(domTab&&domTab!=='dash'){parts.push(`<button type="button" class="crumb-link" data-crumb-dash>${esc(name)}</button>`);parts.push(`<strong role="heading" aria-level="1">${esc(uiDomToolTitle(domTab))}</strong>`)}
 else parts.push(`<strong role="heading" aria-level="1">${esc(name)}</strong>`);
 return parts.join(sep);
}
/* Pages without a sidebar entry still say where they belong. */
const UI_ROUTE_PARENT={sites:N_('Barındırma Hizmetleri'),databases:N_('Barındırma Hizmetleri'),users:N_('Barındırma Hizmetleri'),mail:N_('Sunucu Yönetimi'),backups:N_('Sunucu Yönetimi'),waf:N_('Sunucu Yönetimi'),audit:N_('Sunucu Yönetimi'),reconcile:N_('Sunucu Yönetimi'),security:N_('Profilim')};
function uiBreadcrumb(){
 const menu=uiVisibleMenu();
 const group=menu.find(g=>g.items.some(it=>it.key===tab));
 const item=group?group.items.find(it=>it.key===tab):null;
 if(subDetail&&tab==='subscriptions'){const name=subDetailData?uiSubDomain(subDetailData):t('Abonelik');return `<button type="button" class="crumb-link" data-go="subscriptions">${esc(t('Abonelikler'))}</button><span class="crumb-sep">/</span><strong role="heading" aria-level="1">${esc(name)}</strong>`}
 if(domDetail&&tab==='domains')return uiDomCrumb();
 const label=item?item.label:t(uiText(names[tab],N_('Panel')));
 const parent=group?(group.items.length>1&&tab!=='dashboard'?group.label:''):(UI_ROUTE_PARENT[tab]?t(me&&me.role==='customer'?UI_ROUTE_PARENT.sites:UI_ROUTE_PARENT[tab]):'');
 if(parent)return `<span>${esc(parent)}</span><span class="crumb-sep">/</span><strong role="heading" aria-level="1">${esc(label)}</strong>`;
 return `<strong role="heading" aria-level="1">${esc(label)}</strong>`;
}
function uiAgo(v){const at=Date.parse(v||'');if(!at)return '';const m=Math.max(0,Math.round((Date.now()-at)/60000));if(m<1)return t('şimdi');if(m<60)return t('{n} dk önce',{n:m});const h=Math.round(m/60);if(h<24)return t('{n} sa önce',{n:h});const d=Math.round(h/24);return d<30?t('{n} gün önce',{n:d}):date(v)}
function uiNotifItems(){
 const items=[];
 const alerts=(health&&health.alerts)||[];
 alerts.filter(a=>a.status!=='resolved').slice(0,8).forEach(a=>{
  const raw=uiText(a.summary);const m=/^([a-z0-9][a-z0-9.-]*\.[a-z]{2,}):\s*(.+)$/i.exec(raw);
  items.push({tone:a.severity==='critical'?'bad':'warn',sev:a.severity==='critical'?t('Kritik'):t('Uyarı'),label:uiText(healthRules[a.rule],''),host:m?m[1]:'',text:m?m[2]:raw,when:uiAgo(a.last_seen||a.opened_at),route:'health'});
 });
 if(!items.length&&me&&me.role!=='superadmin'){const n=uiBadgeValue('site_alerts');if(n)items.push({tone:'warn',sev:t('Uyarı'),label:t('Site uyarısı'),host:'',text:t('{n} açık uyarı sitelerinizde.',{n:uiFmtCount(n)}),when:'',route:'alerts'})}
 if(!items.length){const n=uiBadgeValue('alerts');if(n&&me&&me.role==='superadmin')items.push({tone:'warn',sev:t('Uyarı'),label:t('Açık uyarı'),host:'',text:t('{n} uyarı izleme ekranında.',{n:uiFmtCount(n)}),when:'',route:'health'})}
 return items;
}
function uiNotifPanelHtml(){
 const items=uiNotifItems();
 const st=me?uiOpenAlerts():{count:0,critical:0};const route=me&&me.role==='superadmin'?'health':'alerts';
 const sub=st.count?t('{n} açık uyarı',{n:uiFmtCount(st.count)})+(st.critical?' · '+t('{n} kritik',{n:uiFmtCount(st.critical)}):''):t('Her şey yolunda');
 const head=`<div class="nt-head"><strong>${esc(t('Bildirimler'))}</strong><small>${esc(sub)}</small></div>`;
 if(!items.length)return head+`<div class="nt-empty"><span class="nt-ok" aria-hidden="true">${icon('health')}</span><p>${esc(t('Açık bildirim yok.'))}</p></div>`;
 const list=items.map(i=>`<button type="button" class="nt-item ${esc(i.tone)}" data-go="${esc(i.route)}"><span class="nt-bar" aria-hidden="true"></span><span class="nt-body"><span class="nt-top"><span class="nt-sev">${esc(i.sev)}</span>${i.host?`<span class="nt-host">${esc(i.host)}</span>`:''}<span class="nt-time">${esc(i.when)}</span></span><span class="nt-text">${esc(i.text)}</span>${i.label&&i.label!==i.sev?`<span class="nt-rule">${esc(i.label)}</span>`:''}</span></button>`).join('');
 return head+'<div class="nt-list">'+list+`</div><div class="nt-foot"><button type="button" class="nt-all" data-go="${esc(route)}">${esc(route==='health'?t('Sağlık ve izleme ekranına git'):t('Tüm uyarıları gör'))}</button></div>`;
}
/* Scroll affordance: the nav fades only while more content exists above or
 * below. Scrollbars stay custom/thin; the fade is the always-visible cue. */
function uiNavFade(){
 const nav=document.querySelector('.nav-scroll');if(!nav)return;
 const max=Math.max(0,nav.scrollHeight-nav.clientHeight);
 const top=nav.scrollTop>4;
 const bottom=(max-nav.scrollTop)>4;
 nav.toggleAttribute('data-fade-top',top);
 nav.toggleAttribute('data-fade-bottom',bottom);
}
function uiBindNavScroll(){
 const nav=document.querySelector('.nav-scroll');if(!nav)return;
 if(nav.dataset.scrollBound!=='1'){
  nav.dataset.scrollBound='1';
  nav.addEventListener('scroll',uiNavFade,{passive:true});
  window.addEventListener('resize',uiNavFade);
 }
 requestAnimationFrame(uiNavFade);
}
/* "Müşteri olarak oturum aç": banner + start/stop (impersonation.py). */
function uiImpBanner(){
 const imp=me&&me.impersonation;if(!imp)return '';
 const until=imp.expires_at?new Date(imp.expires_at).toLocaleTimeString('tr-TR',{hour:'2-digit',minute:'2-digit'}):'';
 return `<div class="imp-banner" role="status"><span>${icon('user')} ${uiRich(me.role==='reseller'?t('{kullanici} bayisi olarak görüntülüyorsunuz'):t('{kullanici} müşterisi olarak görüntülüyorsunuz'),{kullanici:`<strong>${esc(me.username)}</strong>`})} · ${esc(t('açan: {kullanici}',{kullanici:imp.by||'—'}))}${until?esc(' · '+t('{saat}\'e kadar',{saat:until})):''} · ${esc(t('şifre ve 2FA değişiklikleri kapalı'))}</span><button type="button" class="quiet" data-imp-stop>${esc(t('Yöneticiye dön'))}</button></div>`;
}
function uiImpersonate(userId,username){
 uiOpenModal({eyebrow:t('MÜŞTERİ OLARAK OTURUM AÇ'),title:username,body:`<p>${uiRich(t('Panel {kullanici} hesabının gördüğü haliyle açılacak. Yaptığınız işlemler bu hesap adına yapılır ve denetim kaydına sizin adınızla da yazılır.'),{kullanici:`<strong>${esc(username)}</strong>`})}</p><ul class="imp-list"><li>${esc(t('Oturum 30 dakika sürer, uzatılamaz.'))}</li><li>${esc(t('Şifre, 2FA ve kullanıcı ayarları değiştirilemez.'))}</li><li>${esc(t('Başlatma ve bitiş denetim kaydına sizin adınızla yazılır.'))}</li><li>${esc(t('Üstteki banttan “Yöneticiye dön” ile kendi oturumunuza dönersiniz.'))}</li></ul>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="go">'+esc(t('Oturum aç'))+'</button>',onAction:async(action,host,btn)=>{
  if(action!=='go'){uiCloseModal();return}
  btn.disabled=true;
  try{await api('/browser/impersonation/start','POST',{user_id:userId});location.hash='#dashboard';sessionChanged();location.reload()}catch(e){tell(e.message,true);btn.disabled=false}
 }});
}
async function uiStopImpersonation(){
 try{const r=await api('/browser/impersonation/stop','POST');location.hash=r&&r.restored?'#customers':'';sessionChanged();location.reload()}catch(e){leaveSession(e.message)}
}
window.KatmanImpersonate=uiImpersonate;
function uiShell(){
 const groups=uiVisibleMenu().map(uiGroupHtml).join('');
 const collapse=uiMenuCollapsed?'collapsed':'';
 const alertCount=uiBadgeValue('alerts');
 root.innerHTML=`<div class="app-shell ${esc(collapse)}"><div class="nav-scrim" data-nav-close hidden></div><aside class="sidebar" id="sidebar" aria-label="${esc(t('Ana menü'))}"><div class="side-head"><button type="button" class="brand-btn" data-go="dashboard" aria-label="${esc(t('Genel duruma git'))}">${brand()}</button><button type="button" class="icon-btn nav-collapse" data-collapse aria-label="${esc(uiMenuCollapsed?t('Menüyü genişlet'):t('Menüyü daralt'))}" aria-expanded="${uiMenuCollapsed?'false':'true'}">${icon('menu')}</button><button type="button" class="icon-btn nav-drawer-close" data-nav-close aria-label="${esc(t('Menüyü kapat'))}">${icon('close')}</button></div><nav class="nav nav-scroll" id="sidebar-nav" aria-label="${esc(t('Bölümler'))}">${groups}</nav><div class="sidefoot"><span class="environment-dot"></span> ${esc(uiEnvironmentLabel())}<p>${esc(uiRoleLabel(me.role))} · ${esc(t('Özel çalışma alanı'))}</p></div></aside><div class="workspace"><header class="app-topbar"><button type="button" class="icon-btn nav-toggle" id="nav-toggle" aria-label="${esc(t('Menüyü aç'))}" aria-controls="sidebar" aria-expanded="false">${icon('menu')}</button><nav class="breadcrumb" id="breadcrumb" aria-label="${esc(t('Konum'))}">${uiBreadcrumb()}</nav>${window.KatmanHelp?KatmanHelp.button('@page'):''}<div class="top-actions"><div class="top-page" id="top-page-actions" aria-label="${esc(t('Sayfa işlemleri'))}"></div><div class="global-search" id="global-search-wrap"><span class="search-icon">${icon('search')}</span><input id="global-search" type="search" placeholder="${esc(t('Site, alan adı veya abonelik ara'))}" aria-label="${esc(t('Genel arama'))}" autocomplete="off" spellcheck="false" maxlength="120"><kbd class="search-kbd" aria-hidden="true">/</kbd><div id="search-results" class="search-results" hidden role="listbox" aria-label="${esc(t('Arama sonuçları'))}"></div></div><div class="version-wrap" id="version-wrap"></div><div class="tasks-wrap" id="tasks-wrap"></div><div class="notif-wrap"><button type="button" class="icon-btn notif-btn" id="notif-btn" aria-label="${esc(t('Bildirimler'))}" aria-expanded="false" aria-controls="notif-panel">${icon('bell')}<span class="notif-dot" data-notif-dot ${alertCount?'':'hidden'}></span></button><div class="popover notif-pop" id="notif-panel" role="dialog" aria-label="${esc(t('Bildirimler'))}" hidden>${uiNotifPanelHtml()}</div></div><div class="user-wrap"><button type="button" class="user-btn" id="user-btn" aria-expanded="false" aria-controls="user-panel" aria-label="${esc(t('Hesap: {user}',{user:me.username}))}" title="${esc(me.username)}"><span class="avatar">${esc(me.username.slice(0,1).toLocaleUpperCase('tr'))}</span></button><div class="popover user-pop" id="user-panel" role="menu" hidden><p class="pop-head"><strong>${esc(me.username)}</strong><small>${esc(uiRoleLabel(me.role))}</small></p><button type="button" role="menuitem" data-go="profile">${esc(t('Profilim'))}</button><button type="button" role="menuitem" data-go="security">${esc(t('Güvenlik ve 2FA'))}</button><button type="button" role="menuitem" data-theme-toggle title="${esc(t('Sistem → Açık → Koyu'))}">${esc(uiThemeMenuLabel())}</button>${me.role==='superadmin'?`<button type="button" role="menuitem" data-panel-version>${esc(t('Sürüm notları'))}</button>`:''}<button type="button" role="menuitem" id="logout">${esc(t('Çıkış yap'))}</button></div></div></div></header>${uiImpBanner()}<main class="workspace-main"><div id="content" aria-live="polite"><p class="empty">${esc(t('Veriler yükleniyor…'))}</p></div></main></div><div id="modal-root"></div></div>`;
 uiBindShell();
 uiPaintBars();
 uiBindNavScroll();
 if(document.body.classList.contains('nav-open'))uiSetDrawer(true);
}
function uiClosePopovers(){
 ['#notif-panel','#user-panel'].forEach(sel=>{const el=document.querySelector(sel);if(el)el.hidden=true});
 const nb=document.querySelector('#notif-btn'),ub=document.querySelector('#user-btn');
 if(nb)nb.setAttribute('aria-expanded','false');
 if(ub)ub.setAttribute('aria-expanded','false');
 uiHideSearch();
}
function uiTogglePopover(id,btn){const panel=document.querySelector(id);if(!panel)return;const open=panel.hidden;uiClosePopovers();panel.hidden=!open;if(btn)btn.setAttribute('aria-expanded',open?'true':'false')}
/* Mobile drawer (≤900px, mobile.css): while open the workspace is inert (no
   tabbing/taps behind the scrim), focus moves into the drawer and returns to
   the ☰ button on close; leaving the drawer width closes it. */
const UI_DRAWER_MQ=window.matchMedia?window.matchMedia('(max-width:900px)'):null;
function uiSetDrawer(open){
 const was=document.body.classList.contains('nav-open');
 document.body.classList.toggle('nav-open',open);
 const tg=document.querySelector('#nav-toggle');if(tg)tg.setAttribute('aria-expanded',open?'true':'false');
 const scrim=document.querySelector('.nav-scrim');if(scrim)scrim.hidden=!open;
 const drawer=Boolean(open&&UI_DRAWER_MQ&&UI_DRAWER_MQ.matches);
 const ws=document.querySelector('.app-shell>.workspace');if(ws){if(drawer)ws.setAttribute('inert','');else ws.removeAttribute('inert')}
 if(open){requestAnimationFrame(uiNavFade);if(drawer&&!was)requestAnimationFrame(()=>{const c=document.querySelector('.nav-drawer-close');if(c)c.focus({preventScroll:true})})}
 else if(was){const sb=document.querySelector('#sidebar');if(tg&&sb&&sb.contains(document.activeElement))tg.focus({preventScroll:true})}
}
if(UI_DRAWER_MQ){const f=e=>{if(!e.matches&&document.body.classList.contains('nav-open'))uiSetDrawer(false)};if(UI_DRAWER_MQ.addEventListener)UI_DRAWER_MQ.addEventListener('change',f);else if(UI_DRAWER_MQ.addListener)UI_DRAWER_MQ.addListener(f)}
/* Touch has no hover: tapping a chart mark that carries an SVG <title>
   (resources sparklines, stats bars) shows that text as a toast. */
document.addEventListener('click',e=>{
 if(!(window.matchMedia&&window.matchMedia('(hover:none)').matches))return;
 let el=e.target;
 while(el&&el.namespaceURI==='http://www.w3.org/2000/svg'&&String(el.tagName).toLowerCase()!=='svg'){
  const ti=Array.from(el.children||[]).find(c=>String(c.tagName).toLowerCase()==='title');
  if(ti&&ti.textContent.trim()){tell(ti.textContent.trim());return}
  el=el.parentNode;
 }
});
/* Phones scroll tab bars sideways; keep the active tab visible once per
   activation (data-tab-seen) so a manual scroll is not fought. */
function uiTabsIntoView(){
 document.querySelectorAll('#content .tabbar').forEach(bar=>{
  if(bar.scrollWidth<=bar.clientWidth+1)return;
  const act=bar.querySelector('.tab.active,[aria-selected="true"]');if(!act)return;
  const key=act.dataset.tabKey||act.textContent.trim();
  if(bar.dataset.tabSeen===key)return;
  bar.dataset.tabSeen=key;
  const b=bar.getBoundingClientRect(),a=act.getBoundingClientRect();
  if(a.left<b.left+8)bar.scrollLeft+=a.left-b.left-24;
  else if(a.right>b.right-8)bar.scrollLeft+=a.right-b.right+24;
 });
}
function uiToggleCollapsed(){uiMenuCollapsed=!uiMenuCollapsed;try{localStorage.setItem('clp_nav_collapsed',uiMenuCollapsed?'1':'0')}catch(e){}const shell=document.querySelector('.app-shell');if(shell)shell.classList.toggle('collapsed',uiMenuCollapsed);const btn=document.querySelector('[data-collapse]');if(btn){btn.setAttribute('aria-expanded',uiMenuCollapsed?'false':'true');btn.setAttribute('aria-label',uiMenuCollapsed?t('Menüyü genişlet'):t('Menüyü daralt'))}requestAnimationFrame(uiNavFade)}
function uiBindShell(){
 if(document.body.dataset.uiKeybound!=='1'){
  document.body.dataset.uiKeybound='1';
  document.addEventListener('keydown',uiKeydown);
  window.addEventListener('hashchange',()=>{const deep=uiParseHash();if(!deep)return;if(deep.invalid||(deep.key&&!uiRouteKeyValid(deep.key))){uiHashToast();if(tab!=='dashboard')uiGo('dashboard');else uiSetHash('dashboard');return}if(deep.key&&deep.key!==tab)uiGo(deep.key)});
  document.addEventListener('click',e=>{
   if(e.target.closest('[data-nav-disabled]')){e.preventDefault();return}
   const cs=e.target.closest('[data-crumb-sub]');
   if(cs){e.preventDefault();const id=cs.dataset.crumbSub;uiGo('subscriptions');uiOpenSub(id);return}
   const cd=e.target.closest('[data-crumb-dom]');
   if(cd){e.preventDefault();uiOpenDomain(cd.dataset.crumbDom);return}
   if(e.target.closest('[data-crumb-dash]')){e.preventDefault();domFrom=null;domTab='dash';uiPaintDomDetail();return}
   const subDb=e.target.closest('[data-open-subdb]');
   if(subDb){e.preventDefault();window.KatmanOpenSubscription(subDb.dataset.openSubdb,'databases');return}
   const go=e.target.closest('[data-go]');
   if(go){e.preventDefault();uiClosePopovers();uiGo(go.dataset.go);return}
   if(!e.target.closest('#global-search-wrap')&&!e.target.closest('#notif-panel')&&!e.target.closest('#user-panel')&&!e.target.closest('#notif-btn')&&!e.target.closest('#user-btn'))uiClosePopovers();
  });
 }
 document.querySelectorAll('[data-group-toggle]').forEach(b=>b.onclick=()=>{
  if(document.querySelector('.app-shell').classList.contains('collapsed')){uiMenuCollapsed=false;document.querySelector('.app-shell').classList.remove('collapsed');uiGroupsOpen.add(b.dataset.groupToggle);uiSaveExpanded(uiGroupsOpen);uiShell();return}
  const id=b.dataset.groupToggle;
  if(uiGroupsOpen.has(id))uiGroupsOpen.delete(id);else uiGroupsOpen.add(id);
  uiSaveExpanded(uiGroupsOpen);
  const group=b.closest('.nav-group');const items=group?group.querySelector('.nav-items'):null;const open=uiGroupsOpen.has(id);
  b.setAttribute('aria-expanded',open?'true':'false');
  if(items)items.hidden=!open;
  if(group)group.classList.toggle('open',open);
  requestAnimationFrame(uiNavFade);
 });
 document.querySelector('[data-collapse]')?.addEventListener('click',uiToggleCollapsed);
 document.querySelector('#nav-toggle')?.addEventListener('click',()=>uiSetDrawer(!document.body.classList.contains('nav-open')));
 document.querySelectorAll('[data-nav-close]').forEach(el=>el.addEventListener('click',()=>uiSetDrawer(false)));
 document.querySelector('#notif-btn')?.addEventListener('click',e=>{e.stopPropagation();uiNotifSeen();uiTogglePopover('#notif-panel',e.currentTarget)});
 document.querySelector('#user-btn')?.addEventListener('click',e=>{e.stopPropagation();uiTogglePopover('#user-panel',e.currentTarget)});
 document.querySelector('[data-theme-toggle]')?.addEventListener('click',uiToggleTheme);
 document.querySelector('#logout')?.addEventListener('click',async()=>{if(me&&me.impersonation){uiStopImpersonation();return}try{await api('/browser/logout','POST');uiClearHash();clearSession();location.reload()}catch(e){tell(e.message,true)}});
 document.querySelectorAll('[data-imp-stop]').forEach(b=>b.onclick=()=>uiStopImpersonation());
 uiWatchPageActions();
 const search=document.querySelector('#global-search');
 /* Ctrl+K palette (views/palette.js) and task bar (views/tasks.js) take over
    the top-bar search input / #tasks-wrap when their modules are loaded. */
 if(window.KatmanTasks)window.KatmanTasks.mount(document.querySelector('#tasks-wrap'));
 if(window.KatmanVersion)window.KatmanVersion.mount(document.querySelector('#version-wrap'));
 if(search&&window.KatmanPalette){window.KatmanPalette.bindTrigger(search)}
 else if(search){
   search.addEventListener('focus',()=>{if(uiSearchFailed){uiSearchFailed=false;uiSearchData=null}uiEnsureSearchData();if(search.value)uiRunSearch(search.value)});
  search.addEventListener('input',()=>uiRunSearch(search.value));
  search.addEventListener('keydown',e=>{
   if(e.key==='Escape'){search.value='';uiHideSearch()}
   if(e.key==='Enter'){const first=document.querySelector('#search-results [data-search-hit]');if(first){e.preventDefault();first.click()}}
  });
 }
 const results=document.querySelector('#search-results');
 if(results)results.addEventListener('click',e=>{const hit=e.target.closest('[data-search-hit]');if(!hit)return;e.preventDefault();uiOpenSearchHit(hit)});
 uiUpdateChrome();
}
function uiSearchArrow(key){
  const hits=Array.from(document.querySelectorAll('#search-results [data-search-hit]'));
  if(!hits.length)return;
  const i=hits.indexOf(document.activeElement);
  const next=key==='ArrowDown'?(i+1)%hits.length:(i<1?hits.length-1:i-1);
  hits[next].focus();
}
function uiKeydown(e){
  if(uiModal&&e.key!=='Escape'&&e.key!=='Tab')return;
  const tag=(e.target.tagName||'').toLowerCase();
  const typing=['input','textarea','select'].includes(tag)||e.target.isContentEditable;
  if(e.key==='/'&&!typing&&window.KatmanPalette){e.preventDefault();window.KatmanPalette.open('');return}
  if(e.key==='/'&&!typing){e.preventDefault();const s=document.querySelector('#global-search');if(s){s.focus();s.select()}}
  if(e.key==='Escape'){
   if(uiModal){e.preventDefault();uiCloseModal();return}
   const active=document.activeElement;
   const onHit=active&&active.closest?active.closest('[data-search-hit]'):null;
   if(onHit){e.preventDefault();uiHideSearch();const input=document.querySelector('#global-search');if(input){input.value='';input.focus()}return}
   uiClosePopovers();uiSetDrawer(false);
   const s=document.querySelector('#global-search');if(s&&document.activeElement===s){s.value='';s.blur()}
  }
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){
   const active=document.activeElement;
   const onHit=active&&active.closest?active.closest('[data-search-hit]'):null;
   const s=document.querySelector('#global-search');
   if(onHit||(s&&active===s)){e.preventDefault();uiSearchArrow(e.key)}
  }
  if(e.key==='Tab'&&uiModal)uiTrapFocus(e);
}
function uiTrapFocus(e){
 const dialog=document.querySelector('#modal-root [role="dialog"]');if(!dialog)return;
 const nodes=Array.from(dialog.querySelectorAll('button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),a[href],[tabindex]:not([tabindex="-1"])')).filter(el=>el.offsetParent!==null);
 if(!nodes.length)return;
 const first=nodes[0],last=nodes[nodes.length-1];
 if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus()}
 else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus()}
}
function uiFallbackCounts(){
 const lastRun=(backups&&(backups.runs||[]).find(r=>['succeeded','verified'].includes(r.status)))||null;
 return {sites:sites.length,subscriptions:subList?subList.length:0,domains:domList?domList.length:0,customers:users.filter(u=>u.role==='customer').length,resellers:users.filter(u=>u.role==='reseller').length,mailboxes:0,dbs:0,alerts:(health&&health.alerts?health.alerts.filter(a=>a.status!=='resolved').length:0),jobs:jobs.filter(j=>['queued','running','pending','provisioning'].includes(j.status)).length,last_backup:lastRun};
}
function uiNormalizeCounts(raw){
 const c=Object.assign({},raw||{});
 const aliases={dbs:'databases',alerts:'open_alerts',jobs:'jobs_open'};
 Object.keys(aliases).forEach(k=>{if(c[k]===undefined&&c[aliases[k]]!==undefined)c[k]=c[aliases[k]]});
 return c;
}
async function uiUpdateChrome(){
 if(uiChromeBusy)return;uiChromeBusy=true;
 try{
  const results=await Promise.all([api('/ui/counts').catch(()=>null),api('/ui/menu').catch(()=>null)]);
  if(results[0])uiCounts=uiNormalizeCounts(results[0].counts||results[0]);
  if(results[1]){uiMenu=results[1];if(results[1].counts)uiCounts=uiNormalizeCounts(Object.assign({},results[1].counts,uiCounts||{}))}
  if(!uiCounts)uiCounts=uiNormalizeCounts(uiFallbackCounts());
 }catch(e){uiCounts=uiCounts||uiNormalizeCounts(uiFallbackCounts())}
 uiChromeBusy=false;
 document.querySelectorAll('[data-badge]').forEach(el=>{const n=uiBadgeValue(el.dataset.badge);el.textContent=uiFmtCount(n);el.hidden=!n});
 uiRefreshGroupTips();
 const dot=document.querySelector('[data-notif-dot]');if(dot)dot.hidden=!uiBadgeValue('alerts');
 const panel=document.querySelector('#notif-panel');if(panel)panel.innerHTML=uiNotifPanelHtml();
 updateHealthBanner();
 if(me&&tab==='dashboard'&&!uiHoldRender()){const host=document.querySelector('#content');if(host){const t=document.createElement('template');t.innerHTML=uiDashboardView();const box=document.createElement('div');box.append(t.content);if(host.childNodes.length===box.childNodes.length)Array.from(host.childNodes).forEach((n,i)=>uiMorph(n,box.childNodes[i]));else host.replaceChildren(...box.childNodes);uiBindDashboard()}}
}
function uiRefreshChrome(){uiUpdateChrome();const crumb=document.querySelector('#breadcrumb');if(crumb)crumb.innerHTML=uiBreadcrumb()}
function uiHashRaw(){return String(location.hash||'').replace(/^#\/?/,'')}
/* Deep links are `#<group>/<item>`; a flat `#<item>` is accepted for existing
 * bookmarks. The parser reports disabled and unknown values so the caller can
 * fall back to the dashboard and show a toast instead of painting empty page. */
function uiParseHash(raw){
 const value=String(raw===undefined?uiHashRaw():raw).replace(/^#\/?/,'');
 if(!value)return null;
 const parts=value.split('/').filter(Boolean);
 let group=null,item=null;
 if(parts.length>=2){group=UI_MENU.find(g=>g.id===parts[0])||null;item=group?group.items.find(it=>it.key===parts[1])||null:null}
 else{const hit=uiFindItem(parts[0]);if(hit){group=hit.group;item=hit.item}else if(UI_EXTRA_ROUTES.includes(parts[0]))return {extra:true,key:parts[0]}}
 if(group&&item)return {group:group.id,item:item.key,key:item.key,disabled:Boolean(item.disabled)};
 return {invalid:true,key:value};
}
function uiHashToast(){tell(t('Bağlantı kullanılamıyor; genel duruma dönüldü.'),true)}
function uiSetHash(key){const hit=uiFindItem(key);const value=hit?hit.group.id+'/'+hit.item.key:key;if(uiHashRaw()===value)return;try{history.replaceState(null,'','#'+value)}catch(e){}}
/* Page transition: freeze a blurred, tinted snapshot of the current page
   over the workspace and run a thin top progress bar while the next view
   renders hidden underneath; swap when its loading markers are gone. */
let uiNav=null;
function uiNavReady(c){
 if(!c||!c.children.length)return false;
 if(c.querySelector('.skeleton-wrap,[aria-busy="true"],.starting'))return false;
 return !/yükleniyor…/i.test(c.textContent.slice(0,6000));
}
function uiNavProgress(on){
 let bar=document.querySelector('#nav-progress');
 if(!bar){bar=document.createElement('div');bar.id='nav-progress';bar.setAttribute('aria-hidden','true');document.body.appendChild(bar)}
 bar.classList.remove('run','done');void bar.offsetWidth;
 bar.classList.add(on?'run':'done');
}
function uiNavEnd(){
 const n=uiNav;if(!n)return;uiNav=null;
 clearTimeout(n.timer);clearTimeout(n.max);n.obs.disconnect();
 n.layer.remove();document.body.classList.remove('nav-loading');
 const c=document.querySelector('#content');
 if(c){c.classList.remove('nav-enter');void c.offsetWidth;c.classList.add('nav-enter')}
 uiNavProgress(false);
}
/* The shell may re-render on navigation, so the frozen snapshot lives in a
   fixed layer on <body> clipped to the workspace rectangle. */
function uiNavStart(){
 const main=document.querySelector('.workspace-main'),c=document.querySelector('#content'),root=document.querySelector('#root');
 if(!main||!c||!root||!c.children.length)return;
 if(uiNav)uiNavEnd();
 const mr=main.getBoundingClientRect(),cr=c.getBoundingClientRect();
 const layer=document.createElement('div');layer.className='nav-layer';layer.setAttribute('aria-hidden','true');
 layer.style.left=mr.left+'px';layer.style.top=mr.top+'px';layer.style.width=mr.width+'px';layer.style.height=mr.height+'px';
 const g=c.cloneNode(true);g.removeAttribute('id');g.querySelectorAll('[id]').forEach(x=>x.removeAttribute('id'));
 g.className='nav-ghost';g.inert=true;
 g.style.left=(cr.left-mr.left)+'px';g.style.top=(cr.top-mr.top)+'px';g.style.width=cr.width+'px';
 layer.appendChild(g);document.body.appendChild(layer);document.body.classList.add('nav-loading');
 const check=()=>{if(uiNav&&uiNavReady(document.querySelector('#content')))uiNavEnd()};
 const obs=new MutationObserver(()=>{if(!uiNav)return;clearTimeout(uiNav.timer);uiNav.timer=setTimeout(check,140)});
 obs.observe(root,{childList:true,subtree:true,characterData:true});
 uiNav={layer,obs,timer:setTimeout(check,450),max:setTimeout(uiNavEnd,6000)};
 uiNavProgress(true);
}
function uiGo(key,opts){
 const keep=Boolean(opts&&opts.keepDetail);
 if(!uiRouteKeyValid(key)){uiHashToast();key='dashboard'}
 if(key!==tab||!keep)uiNavStart();
 uiClosePopovers();uiSetDrawer(false);uiCloseModal();clearTimeout(poll);
 if(key!==tab)uiDestroyPage();
 uiSetHash(key);
 if(key==='subscription-new'){tab='subscriptions';subDetail=null;load().then(uiOpenSubWizard);return}
 if(key==='domain-new'){tab='domains';domDetail=null;load().then(uiOpenDomainWizard);return}
 tab=key;
 if(key==='subscriptions'&&!keep)subDetail=null;
 if(key==='domains'&&!keep)domDetail=null;
 if(key!=='subscriptions'&&key!=='domains'){subDetail=null;domDetail=null}
 window.scrollTo({top:0,behavior:'auto'});
 load({nav:true});
}
/* Theme + preferences. i18n.js (KatmanTheme/KatmanPrefs/KatmanI18n) applies
 * the cached values before paint; GET /me/preferences is the source of truth
 * and every change is saved with PUT /me/preferences. */
const UI_THEME_LABELS={system:N_('Sistem'),light:N_('Açık'),dark:N_('Koyu')};
let uiPrefOptions=null;
function uiTheme(){return window.KatmanTheme?window.KatmanTheme.effective():'light'}
function uiThemePref(){return window.KatmanTheme?window.KatmanTheme.pref():'system'}
function uiThemeLabel(pref){return t(UI_THEME_LABELS[pref]||UI_THEME_LABELS.system)}
function uiThemeMenuLabel(){return t('Tema: {ad}',{ad:uiThemeLabel(uiThemePref())})}
function uiApplyTheme(pref){if(window.KatmanTheme)window.KatmanTheme.set(pref)}
function uiPrefLanguages(){return ((uiPrefOptions&&uiPrefOptions.languages)||[{code:'tr'}]).map(l=>l.code)}
async function uiPrefsLoad(){
 if(!window.KatmanPrefs)return;
 try{
  const r=await apiRequest('/me/preferences');
  uiPrefOptions=r.options||null;
  const prefs=Object.assign({},r.preferences||{});
  /* First login after the server-side store shipped: keep the theme this
   * browser already used. Only when no preference was ever cached here (else it
   * is another user's theme) and never for an impersonated customer. */
  const firstRun=window.KatmanPrefs.firstRun();
  if(r.stored===false&&firstRun&&!(me&&me.impersonation)&&uiThemePref()!=='system'){prefs.theme=uiThemePref();apiRequest('/me/preferences','PUT',{theme:prefs.theme}).catch(()=>{})}
  window.KatmanPrefs.apply(prefs,{languages:uiPrefLanguages()});
 }catch(e){/* cached values stay in effect */}
}
async function uiPrefsSave(patch){
 const next=Object.assign(window.KatmanPrefs.get(),patch);
 window.KatmanPrefs.apply(next,{languages:uiPrefLanguages()});
 const r=await apiRequest('/me/preferences','PUT',patch);
 if(r&&r.options)uiPrefOptions=r.options;
 if(r&&r.preferences)window.KatmanPrefs.apply(r.preferences,{languages:uiPrefLanguages()});
 return r;
}
/* After a login form: a valid deep link wins, otherwise the landing page. */
async function uiAfterLogin(){await uiPrefsLoad();const deep=uiParseHash();tab=deep&&deep.key&&uiRouteKeyValid(deep.key)?deep.key:uiLandingTab();uiSetHash(tab)}
/* Explicit sign-out drops the last page so the next login opens the landing page. */
function uiClearHash(){try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}}
function uiLandingTab(){const key=window.KatmanPrefs?window.KatmanPrefs.landingPage():null;return key&&uiMenuKeyValid(key)?key:'dashboard'}
/* Landing choices: every enabled menu page the role can open. */
function uiLandingOptions(){const out=[];uiVisibleMenu().forEach(g=>g.items.forEach(it=>{if(!it.disabled&&it.key!=='password')out.push({key:it.key,label:g.items.length>1&&g.label!==it.label?g.label+' › '+it.label:it.label})}));return out}
function uiToggleTheme(){const next=window.KatmanTheme?window.KatmanTheme.next():'light';uiPrefsSave({theme:next}).catch(e=>{if(e&&e.name!=='AbortError'&&me&&!me.legacy)tell(t('Tema bu tarayıcıda uygulandı; sunucuya kaydedilemedi.'),true)});tell(t('Tema: {ad}',{ad:uiThemeLabel(next)}))}
function uiEnsureSearchData(){
  if(uiSearchData||uiSearchBusy)return;uiSearchBusy=true;
  let failed=0;
  const collect=async()=>{
   const out={sites:(sites||[]).map(s=>({kind:'site',label:s.domain,sub:t('Site'),route:'sites'})),domains:[],subscriptions:[]};
   if(!subList){try{subList=uiNormalizeSubs(await api('/subscriptions?page_size=100'));subLoaded=true}catch(e){failed++}}
   (subList||[]).forEach(s=>out.subscriptions.push({kind:'subscription',label:uiSubDomain(s),sub:uiSubOwner(s)+' · '+uiSubPlanName(s),route:'subscriptions',id:s.id}));
   if(!domList){try{domList=await uiFetchDomains()}catch(e){failed++}}
   (domList||[]).forEach(d=>out.domains.push({kind:'domain',label:uiText(d.hostname||d.domain),sub:uiText(UI_DOMAIN_KINDS[d.kind]||d.kind,t('Alan adı')),route:'domains',id:d.id}));
   out.failed=failed;
   return out;
  };
  const input=document.querySelector('#global-search');
  collect().then(data=>{uiSearchData=data;uiSearchBusy=false;uiSearchFailed=Boolean(data.failed);if(input&&input.value)uiRunSearch(input.value)}).catch(()=>{uiSearchBusy=false;uiSearchFailed=true;if(input&&input.value)uiRunSearch(input.value)});
}
function uiSearchMatches(q){
 const needle=q.trim().toLocaleLowerCase('tr');if(!needle)return [];
 const data=uiSearchData||{sites:(sites||[]).map(s=>({kind:'site',label:s.domain,sub:t('Site'),route:'sites'})),domains:[],subscriptions:[]};
 const all=[].concat(data.domains,data.subscriptions,data.sites);
 return all.filter(item=>uiText(item.label).toLocaleLowerCase('tr').includes(needle)||uiText(item.sub).toLocaleLowerCase('tr').includes(needle)).slice(0,8);
}
function uiRunSearch(value){
  const box=document.querySelector('#search-results');if(!box)return;
  const q=uiText(value);
  if(!q.trim()){uiHideSearch();return}
  if(!uiSearchData)uiEnsureSearchData();
  box.hidden=false;
  if(uiSearchBusy){box.innerHTML='<p class="pop-empty">'+esc(t('Aranıyor…'))+'</p>';return}
  if(uiSearchFailed){box.innerHTML='<p class="pop-empty">'+esc(t('Arama sonuçları yüklenemedi. Lütfen tekrar deneyin.'))+'</p>';return}
  const hits=uiSearchMatches(q);
  if(!hits.length){box.innerHTML='<p class="pop-empty">'+esc(t('Sonuç bulunamadı.'))+'</p>';return}
  const kinds=[['site',t('Site')],['domain',t('Alan adı')],['subscription',t('Abonelik')]];
  let rows='<p class="search-count muted">'+esc(t('{n} sonuç bulundu. İlk 8 sonuç gösterilir.',{n:hits.length}))+'</p>';
  kinds.forEach(function(pair){
    const part=hits.filter(function(hit){return hit.kind===pair[0]});
    if(!part.length)return;
    rows+='<p class="search-group muted">'+esc(pair[1])+' <span class="pill">'+esc(part.length)+'</span></p>';
    part.forEach(function(hit){
      rows+='<button type="button" class="search-hit" role="option" data-search-hit data-hit-kind="'+esc(hit.kind)+'" data-hit-route="'+esc(hit.route)+'" data-hit-id="'+esc(hit.id||'')+'"><span class="hit-kind">'+esc(pair[1])+'</span><span class="hit-label">'+esc(hit.label)+'</span><small>'+esc(hit.sub)+'</small></button>';
    });
  });
  box.innerHTML=rows;
}
function uiHideSearch(){const box=document.querySelector('#search-results');if(box){box.hidden=true;box.innerHTML=''}}
function uiOpenSearchHit(el){
 const route=el.dataset.hitRoute||'dashboard';const id=el.dataset.hitId;
 if(route==='subscriptions'&&id){subDetail=id;subDetailData=null;subDetailError='';subTab='general'}
 if(route==='domains'&&id){domDetail=id;domDetailData=null;domDetailError='';domTab='general'}
 uiGo(route,{keepDetail:true});
}
function uiOpenModal(opts){
 const host=document.querySelector('#modal-root');
 if(!host)return;
 if(!uiModal)uiModal={prev:document.activeElement};
 uiWizardOpen=Boolean(opts.wizard);
 host.innerHTML=`<div class="modal-backdrop" data-modal-backdrop><div class="modal ${esc(opts.size||'')}" role="dialog" aria-modal="true" aria-labelledby="ui-modal-title" tabindex="-1"><header class="modal-head"><div><p class="eyebrow">${esc(opts.eyebrow||'')}</p><h2 id="ui-modal-title">${esc(opts.title||'')}</h2></div><button type="button" class="icon-btn" data-modal-close aria-label="${esc(t('Kapat'))}">${icon('close')}</button></header><div class="modal-body">${opts.body||''}</div><footer class="modal-foot">${opts.footer||''}</footer></div></div>`;
 host.querySelector('[data-modal-close]').onclick=uiCloseModal;
 host.querySelector('[data-modal-backdrop]').onclick=e=>{if(e.target===e.currentTarget)uiCloseModal()};
 host.querySelectorAll('[data-modal-action]').forEach(b=>b.onclick=()=>{if(opts.onAction)opts.onAction(b.dataset.modalAction,host,b)});
 host.querySelectorAll('[data-modal-form]').forEach(form=>{form.onsubmit=e=>{e.preventDefault();if(opts.onSubmit)opts.onSubmit(form,host)}});
 const dialog=host.querySelector('[role="dialog"]');
 const first=dialog.querySelector('input,select,textarea,button:not([data-modal-close])');
 window.setTimeout(()=>{(first||dialog).focus()},30);
}
function uiCloseModal(){
 const host=document.querySelector('#modal-root');
 const prev=uiModal&&uiModal.prev;
 uiModal=null;uiWizardOpen=false;
 if(host)host.innerHTML='';
 if(prev&&typeof prev.focus==='function')try{prev.focus()}catch(e){}
}
/* Promise-based replacements for window.alert/confirm/prompt. Each dialog is
 * its own layer on <body> (independent of #modal-root, so it can sit on top
 * of an open modal and survives re-renders). Text is set via textContent.
 * Esc, the close button and a backdrop click cancel. requireText: the confirm
 * button stays disabled until the user types that exact text. */
const uiDialogStack=[];
function uiDialog(kind,raw){
 const T=s=>window.t?window.t(s):s;
 const o=typeof raw==='string'?{body:raw}:(raw||{});
 return new Promise(resolve=>{
  const prev=document.activeElement;
  const id='ui-dialog-'+Math.random().toString(36).slice(2,9);
  const layer=document.createElement('div');
  layer.className='modal-backdrop ui-dialog-layer';
  const box=document.createElement('form');
  box.className='modal ui-dialog'+(o.danger?' ui-dialog-danger':'');
  box.setAttribute('role',kind==='prompt'?'dialog':'alertdialog');
  box.setAttribute('aria-modal','true');
  box.setAttribute('aria-labelledby',id+'-t');
  box.setAttribute('aria-describedby',id+'-b');
  box.tabIndex=-1;box.noValidate=true;
  const head=document.createElement('header');head.className='modal-head';
  const h=document.createElement('h2');h.id=id+'-t';h.textContent=o.title?T(o.title):(kind==='alert'?t('Bilgi'):kind==='prompt'?t('Değer girin'):o.danger?t('Emin misiniz?'):t('Onay'));
  const x=document.createElement('button');x.type='button';x.className='icon-btn';x.setAttribute('aria-label',t('Kapat'));x.innerHTML=icon('close');
  head.append(h,x);
  const body=document.createElement('div');body.className='modal-body';
  const text=document.createElement('p');text.id=id+'-b';text.className='ui-dialog-text';text.textContent=T(o.body||'');
  if(o.body)body.append(text);
  let input=null;
  const need=o.requireText!==undefined&&o.requireText!==null&&o.requireText!==''?String(o.requireText):null;
  if(kind==='prompt'||need!==null){
   const label=document.createElement('label');label.className='ui-dialog-field';
   const cap=document.createElement('span');
   if(need!==null){cap.append(document.createTextNode(T(o.requireLabel||N_('Onaylamak için yazın:'))+' '));const code=document.createElement('code');code.textContent=need;cap.append(code)}
   else cap.textContent=T(o.label||'');
   input=document.createElement('input');
   input.type=o.inputType||'text';input.autocomplete='off';input.spellcheck=false;
   if(o.value!==undefined&&o.value!==null)input.value=String(o.value);
   if(o.placeholder||need)input.placeholder=o.placeholder||need;
   if(o.readonly)input.readOnly=true;
   label.append(cap,input);body.append(label);
  }
  const err=document.createElement('p');err.className='form-error';err.setAttribute('role','alert');err.hidden=true;body.append(err);
  const foot=document.createElement('footer');foot.className='modal-foot';
  const ok=document.createElement('button');ok.type='submit';ok.className=o.danger?'danger':'primary';
  ok.textContent=o.confirmLabel?T(o.confirmLabel):(kind==='alert'?t('Tamam'):o.danger?t('Sil'):t('Onayla'));
  let cancel=null;
  if(kind!=='alert'){cancel=document.createElement('button');cancel.type='button';cancel.className='quiet';cancel.textContent=o.cancelLabel||t('Vazgeç');foot.append(cancel)}
  foot.append(ok);
  box.append(head,body,foot);layer.append(box);
  const sync=()=>{if(need!==null)ok.disabled=input.value.trim()!==need};
  if(input&&need!==null){input.addEventListener('input',sync);sync()}
  const entry={layer};
  const done=value=>{
   window.removeEventListener('keydown',onKey,true);
   const i=uiDialogStack.indexOf(entry);if(i>=0)uiDialogStack.splice(i,1);
   layer.remove();
   if(prev&&typeof prev.focus==='function'&&document.contains(prev))try{prev.focus()}catch(e){}
   resolve(value);
  };
  const dismiss=()=>done(kind==='confirm'?false:kind==='prompt'?null:undefined);
  function onKey(e){
   if(uiDialogStack[uiDialogStack.length-1]!==entry)return;
   if(e.key==='Escape'){e.preventDefault();e.stopImmediatePropagation();dismiss();return}
   if(e.key==='Tab'){
    const nodes=Array.from(box.querySelectorAll('button:not([disabled]),input:not([disabled])'));
    if(!nodes.length)return;
    const first=nodes[0],last=nodes[nodes.length-1];
    if(e.shiftKey&&(document.activeElement===first||!box.contains(document.activeElement))){e.preventDefault();last.focus()}
    else if(!e.shiftKey&&(document.activeElement===last||!box.contains(document.activeElement))){e.preventDefault();first.focus()}
    e.stopImmediatePropagation();
   }
  }
  box.addEventListener('submit',e=>{
   e.preventDefault();
   if(need!==null&&input.value.trim()!==need){err.textContent=t('Onay metni birebir eşleşmeli.');err.hidden=false;input.focus();return}
   done(kind==='prompt'?input.value:kind==='confirm'?true:undefined);
  });
  x.onclick=dismiss;if(cancel)cancel.onclick=dismiss;
  layer.addEventListener('mousedown',e=>{if(e.target===layer)dismiss()});
  uiDialogStack.push(entry);
  window.addEventListener('keydown',onKey,true);
  document.body.append(layer);
  window.setTimeout(()=>{if(input){input.focus();if(o.readonly||o.select)input.select()}else if(cancel&&o.danger)cancel.focus();else ok.focus()},20);
 });
}
const uiConfirm=o=>uiDialog('confirm',o);
const uiAlert=o=>uiDialog('alert',o);
const uiPrompt=o=>uiDialog('prompt',o);
window.KatmanUI=Object.assign(window.KatmanUI||{},{confirm:uiConfirm,alert:uiAlert,prompt:uiPrompt});
function uiFormError(host,message){const box=host.querySelector('.modal-body .form-error');if(box){box.textContent=message;box.hidden=false;box.scrollIntoView({block:'nearest'})}else tell(message,true)}
function uiDashboardCharts(){ return uiBuildDashboardCharts() }
function uiDashboardTraffic(){ return uiBuildDashboardTraffic() }
function uiStatCards(){
 const c=uiCounts||uiFallbackCounts();
 const cards=[
  [t('Siteler'),uiFmtCount(c.sites),t('Barındırılan site'),'sites',''],
  [t('Abonelikler'),uiFmtCount(c.subscriptions),t('Aktif ve askıda'),'layers',''],
  [t('Alan adları'),uiFmtCount(c.domains),t('Alt alan adları dahil'),'domain',''],
  [t('Posta kutuları'),uiFmtCount(c.mailboxes),t('Tanımlı hesap'),'mail',''],
  [t('Veritabanları'),uiFmtCount(c.dbs),'MariaDB / PostgreSQL','database',''],
  [t('Açık uyarı'),uiFmtCount(c.alerts),t('İzleme kuralları'),'bell',uiNum(c.alerts)?'warn':'ok']
 ];
 return `${String(uiDashboardCharts())}<div class="stat-grid">${cards.map(card=>uiStat(card[0],card[1],card[2],card[3],card[4])).join('')}</div>${String(uiDashboardTraffic())}`;
}
function uiLastBackup(){
 const c=uiCounts||{};
 if(backups){const runs=backups.runs||[];const last=runs.find(r=>['succeeded','verified','failed'].includes(r.status));if(last)return {status:last.status,at:date(last.finished_at||last.started_at)}}
 if(c.last_backup)return {status:uiText(c.last_backup.status||c.last_backup,'unknown'),at:date(c.last_backup.at||c.last_backup.finished_at)};
 return null;
}
function uiSystemStrip(){
 const c=uiCounts||{};
 const last=uiLastBackup();
 const apiOk=Boolean(health)||Boolean(c.sites!==undefined);
 const wafOk=Boolean(waf);
 const mailN=uiNum(c.mailboxes);
 const strip=[
  ['API',apiOk?t('Çalışıyor'):t('Bilinmiyor'),apiOk?'ok':'warn'],
  ['WAF',wafOk?uiText(UI_WAF[uiText(waf.mode||waf.status)],t('Bilinmiyor')):t('Bilinmiyor'),wafOk?'ok':'warn'],
  [t('Mail'),mailN?t('{n} kutu',{n:uiFmtCount(mailN)}):t('Bilinmiyor'),mailN?'ok':'warn'],
  [t('Yedek'),last?uiStatusLabel(last.status):t('Bilinmiyor'),last?(uiTone(last.status)||'ok'):'warn']
 ];
 return `<div class="status-strip">${strip.map(s=>`<div class="status-item"><span class="status-dot ${esc(s[2])}"></span><span class="status-name">${esc(s[0])}</span><strong>${esc(s[1])}</strong></div>`).join('')}</div>`;
}
/* aaPanel-style context bar: the page head is hidden (CSS) and its buttons
   are mirrored into the topbar as proxies that click the original, so every
   view keeps its own handlers/lookups untouched. The dashboard (no head)
   gets the global quick actions instead. */
let uiPageObs=null,uiPageFrame=0;
function uiWatchPageActions(){
 if(uiPageObs)uiPageObs.disconnect();
 const c=document.querySelector('#content');if(!c)return;
 uiPageObs=new MutationObserver(()=>{if(uiPageFrame)return;uiPageFrame=requestAnimationFrame(()=>{uiPageFrame=0;uiSyncPageActions();uiTabsIntoView()})});
 uiPageObs.observe(c,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled','hidden']});
 uiSyncPageActions();
 uiTabsIntoView();
}
function uiSyncPageActions(){
 const host=document.querySelector('#top-page-actions'),c=document.querySelector('#content');
 if(!host||!c)return;
 const head=c.querySelector('.pagehead');
 const src=head?[...head.querySelectorAll('button')].filter(b=>!b.hidden):[];
 const sig=head?'h:'+src.map(b=>b.textContent.trim()+(b.disabled?'!':'')).join('|'):(tab==='dashboard'?'dash':'none');
 if(host.dataset.sig===sig)return;
 host.dataset.sig=sig;
 host.replaceChildren();
 if(!head){
  if(tab==='dashboard'&&me&&me.role!=='customer'){host.innerHTML=uiQuickActions();host.querySelectorAll('[data-quick]').forEach(b=>b.onclick=()=>uiQuickRun(b))}
  return;
 }
 src.forEach(b=>{
  const p=b.cloneNode(true);
  [...p.attributes].forEach(a=>{if(!['class','title','aria-label','disabled','type'].includes(a.name))p.removeAttribute(a.name)});
  p.querySelectorAll('[id]').forEach(n=>n.removeAttribute('id'));
  p.classList.add('top-proxy');
  p.addEventListener('click',e=>{e.preventDefault();e.stopPropagation();b.click()});
  host.appendChild(p);
 });
}
function uiQuickActions(){
 const sub=me.role!=='customer'?'<button type="button" class="primary" data-quick="subscription">'+esc(t('Yeni Abonelik'))+'</button>':'';
 const backup=me.role==='superadmin'?'<button type="button" data-quick="backup">'+esc(t('Yedek Al'))+'</button>':'';
 const domain=me.role!=='customer'?'<button type="button" data-quick="domain">'+esc(t('Alan Adı Ekle'))+'</button>':'';
 return `<div class="quick-actions">${sub}<button type="button" data-quick="site">${esc(t('Site Ekle'))}</button>${domain}${backup}</div>`;
}
function uiAlertsPanel(){
 const alerts=((health&&health.alerts)||[]).filter(a=>a.status!=='resolved');
 if(!alerts.length)return `<section class="panel dash-alerts"><h2>${esc(t('Açık uyarılar'))}</h2>${uiEmpty(t('Açık uyarı yok'),t('İzleme kuralları temiz görünüyor.'),'')}</section>`;
 const rows=alerts.slice(0,6).map(a=>`<tr><td>${uiStatusPill(a.severity==='critical'?'critical':'warning')}</td><td><strong>${esc(uiText(healthRules[a.rule],t('Uyarı')))}</strong><br><small>${esc(uiText(a.summary))}</small></td><td>${esc(date(a.last_seen||a.first_seen))}</td></tr>`).join('');
 return `<section class="panel dash-alerts"><div class="panel-head"><h2>${esc(t('Açık uyarılar'))}</h2><button type="button" class="quiet" data-quick="alerts">${esc(t('Tümünü gör'))}</button></div><div class="tablewrap"><table><thead><tr><th>${esc(t('Önem'))}</th><th>${esc(t('Kural'))}</th><th>${esc(t('Son görülme'))}</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}
/* Customer home: own subscriptions with Plesk-style shortcuts, no server-wide
   tiles and no operator quick actions. */
function uiCustLink(id,t,ic,label){return `<button type="button" class="sub-ql" data-cust-go="${esc(String(id))}" data-cust-tab="${esc(t)}"><span class="sub-ql-icon">${icon(ic)}</span>${esc(label)}</button>`}
function uiCustomerDashboard(){
 if(!subLoaded){setTimeout(()=>uiLoadSubs().then(()=>{if(tab==='dashboard')render()}),0);return `${uiPageHead(t('KONTROL PANELİ'),t('Hoş geldiniz'),t('Barındırma hizmetlerinizin özeti.'),'')}<section class="panel">${uiSkeleton(3,3)}</section>`}
 const subs=subList||[];
 const card=x=>{const disk=uiSubDisk(x);
  return `<section class="panel cust-card"><div class="panel-head"><div><h2>${esc(uiSubDomain(x))}</h2><p class="muted">${esc(uiSubPlanName(x))} · ${uiStatusPill(uiSubStatus(x))}</p></div><button type="button" class="primary" data-cust-go="${esc(String(x.id))}" data-cust-tab="domains">${esc(t('Yönet'))}</button></div><div class="sub-meter"><div><small>${esc(t('Disk alanı'))}</small><small>${esc(uiBytes(disk[0]))} / ${esc(disk[1]?uiBytes(disk[1]):t('sınırsız'))}</small></div>${uiBar(disk[0],disk[1])}</div><div class="cust-links">${uiCustLink(x.id,'domains','sites',t('Web siteleri ve alan adları'))}${uiCustLink(x.id,'mail','mail',t('Posta'))}${uiCustLink(x.id,'databases','database',t('Veritabanları'))}${uiCustLink(x.id,'stats','chart',t('İstatistikler'))}${uiCustLink(x.id,'account','plan',t('Hesap'))}</div></section>`};
 const body=subs.length?subs.map(card).join(''):uiEmpty(t('Abonelik yok'),t('Hesabınızda henüz barındırma aboneliği yok. Hizmet sağlayıcınızla görüşün.'),'');
 const jobsHtml=jobs.length?jobTable(jobs.slice(0,5)):uiEmpty(t('İşlem yok'),t('Henüz bir işlem yok.'),'');
 return `<div id="billing-banner" hidden></div><div class="cust-grid">${body}</div><section class="panel"><div class="panel-head"><h2>${esc(t('Son işlemler'))}</h2></div>${jobsHtml}</section>`;
}
function uiDashboardView(){
 if(me&&me.role==='customer')return uiCustomerDashboard();
 const c=uiCounts||uiFallbackCounts();
 const last=uiLastBackup();
 const jobsHtml=jobs.length?jobTable(jobs.slice(0,5)):uiEmpty(t('İşlem yok'),t('Henüz çalışan veya tamamlanmış bir iş bulunmuyor.'),'');
 return `${uiStatCards()}<div class="dash-grid"><section class="panel"><div class="panel-head"><h2>${esc(t('Son işlemler'))}</h2><button type="button" class="quiet" data-quick="jobs">${esc(t('İşlem listesi'))}</button></div>${jobsHtml}</section>${me.role==='superadmin'?uiAlertsPanel():''}</div><div class="dash-grid wide-left">${me.role==='superadmin'?`<section class="panel"><div class="panel-head"><h2>${esc(t('Sistem durumu'))}</h2><span class="muted">${esc(health?(t('Son güncelleme: {tarih}',{tarih:date(health.generated_at)})):t('Canlı izleme verisi yok'))}</span></div>${uiSystemStrip()}<div class="mini-grid"><div class="mini-item"><small>${esc(t('Son yedek'))}</small><strong>${esc(last?(uiStatusLabel(last.status)+' · '+last.at):t('Kayıt yok'))}</strong></div><div class="mini-item"><small>${esc(t('Çalışan iş'))}</small><strong>${esc(uiFmtCount(c.jobs))}</strong></div><div class="mini-item"><small>${esc(t('Disk kullanımı'))}</small><strong>${esc(healthValue('host_disk_used_percent',{mount:'/'})!==null?'%'+uiDashNum(healthValue('host_disk_used_percent',{mount:'/'}),0,1):'—')}</strong></div><div class="mini-item"><small>${esc(t('Sonraki yedek'))}</small><strong>${esc(backups?date(backups.next_run):'—')}</strong></div></div></section>`:''}<section class="panel"><div class="panel-head"><h2>${esc(t('Hızlı işlemler'))}</h2></div><div class="quick-grid"><button type="button" data-quick="subscription"><span class="quick-icon">${icon('layers')}</span><strong>${esc(t('Yeni abonelik'))}</strong><small>${esc(t('Plan, sahip ve limitlerle abonelik aç'))}</small></button><button type="button" data-quick="site"><span class="quick-icon">${icon('sites')}</span><strong>${esc(t('Site ekle'))}</strong><small>${esc(t('PHP, Node.js, Python veya .NET'))}</small></button><button type="button" data-quick="domain"><span class="quick-icon">${icon('domain')}</span><strong>${esc(t('Alan adı ekle'))}</strong><small>${esc(t('Ek, alt alan adı veya takma ad'))}</small></button>${me.role==='superadmin'?`<button type="button" data-quick="backup"><span class="quick-icon">${icon('backups')}</span><strong>${esc(t('Yedek al'))}</strong><small>${esc(t('Elle yedek işlemini başlat'))}</small></button>`:''}</div></section></div>`;
}
function uiBindDashboard(){
 document.querySelectorAll('[data-cust-go]').forEach(b=>b.onclick=async()=>{const id=b.dataset.custGo,t=b.dataset.custTab;uiGo('subscriptions');await uiOpenSub(id);subTab=t;uiPaintSubDetail()});
 document.querySelectorAll('#content [data-quick]').forEach(b=>b.onclick=()=>uiQuickRun(b));
 const billBanner=document.querySelector('#billing-banner');if(billBanner&&window.KatmanBilling)window.KatmanBilling.mountBanner(billBanner);
}
async function uiQuickRun(b){
  const q=b.dataset.quick;
  if(q==='subscription'){uiOpenSubWizard();return}
  if(q==='domain'){uiOpenDomainWizard();return}
  if(q==='site'){tab='sites';if(me.role!=='customer'){newSiteOpen=true;newSiteRequest=crypto.randomUUID()}b.disabled=true;try{await load()}finally{b.disabled=false}return}
  if(q==='backup'){
   if(me.role!=='superadmin'){tell(t('Yedek alma yetkisi yalnızca sistem yöneticisindedir.'),true);return}
   b.disabled=true;
   try{await api('/admin/backups/run','POST',{request_id:crypto.randomUUID()});tell(t('Yedek sıraya alındı.'));await load()}catch(e){tell(e.message,true);b.disabled=false}
   return;
  }
  if(q==='alerts'){uiGo('health');return}
  if(q==='jobs'){uiGo('jobs')}
}

function uiNormalizeSubs(data){return uiArr(data,'subscriptions').map(s=>Object.assign({},s))}
async function uiFetchDomains(){
 // One scoped list endpoint (role, filter, pagination done server-side); no
 // per-subscription fan-out and no 404 probe. Pages are drained so the client
 // keeps its local filter/pager over the complete visible set.
 const out=[];let page=1,pages=1;
 do{
  const data=await api('/domains?page='+page+'&page_size=100');
  out.push.apply(out,uiArr(data,'domains'));
  pages=uiNum(data.pages,1);
  page+=1;
 }while(page<=pages&&page<=20);
 return out;
}
function uiDomainSsl(d){
 const raw=d.ssl_status||d.ssl;
 if(raw)return {label:uiText(UI_SSL[raw],raw),tone:(raw==='active'||raw==='valid')?'':'warn'};
 return d.ssl_enabled?{label:t('Etkin'),tone:''}:{label:t('Kapalı'),tone:'warn'};
}
function uiDomainRuntime(d){
 if(d.docker_app||d.docker_mode)return 'Docker'+(d.docker_app?' · '+d.docker_app:'');
 const sub=(subList||[]).find(s=>String(s.id)===String(d.subscription_id));
 const kind=d.runtime||d.hosting_kind||(sub&&sub.hosting_kind);
 if(!kind)return '—';
 if(kind==='standard')return 'PHP';
 if(kind==='mail_only')return t('Yok (mail)');
 if(kind==='dns_only')return t('Yok (DNS)');
 return uiText(UI_RUNTIME[kind],kind);
}
function uiSubNameById(id){
 const sub=(subList||[]).find(s=>String(s.id)===String(id));
 if(sub)return uiSubDomain(sub);
 return uiText(id,'—');
}
async function uiLoadSubs(force){
 if(subLoading)return;
 if(subLoaded&&!force)return;
 subLoading=true;subError='';
 if(tab==='subscriptions'&&!subDetail)uiPaintSubs();
 try{
  const data=await api('/subscriptions?page_size=100');
  subList=uiNormalizeSubs(data);
  if(uiCounts&&subList.length)uiCounts.subscriptions=subList.length;
  subLoaded=true;
 }catch(e){subError=e.message;subLoaded=true}
 subLoading=false;
 if(tab==='subscriptions'&&!subDetail){uiPaintSubs();uiRefreshChrome()}
}
function uiSubsFiltered(){
 let list=(subList||[]).slice();
 const status=subFilter.status,plan=subFilter.plan;
 if(status)list=list.filter(s=>uiSubStatus(s)===status);
 if(plan)list=list.filter(s=>String(s.plan_key||s.plan_id||s.service_plan_id||uiSubPlanName(s))===String(plan));
 return list;
}
/* Abonelik listesi: arama, sıralama ve sayfalama KatmanTable'da (views/table.js);
 * durum/plan filtreleri araç çubuğunda kalır. Satır tıklaması delegasyonla. */
function uiSubsTable(list){
 return KatmanTable.html({id:'subs',rows:list,caption:N_('Abonelikler'),search:{placeholder:N_('Domain, sahip veya plan ara')},
  toolbar:uiSelect('sub-status',[['',t('Tüm durumlar')],['active',t('Aktif')],['suspended',t('Askıda')],['provisioning',t('Kuruluyor')],['failed',t('Hata')]],subFilter.status,'data-sub-status aria-label="'+esc(t('Duruma göre filtrele'))+'"')+uiSelect('sub-plan',[['',t('Tüm planlar')]].concat((svcPlans||[]).map(p=>[String(p.key||p.id||p.name),uiText(p.name,p.key||p.id)])),subFilter.plan,'data-sub-plan aria-label="'+esc(t('Plana göre filtrele'))+'"'),
  rowAttrs:s=>'class="row-link" data-sub-open="'+esc(uiText(s.id))+'"',
  empty:uiEmpty(t('Abonelik bulunamadı'),t('Filtreleri değiştirin veya yeni bir abonelik oluşturun.'),''),
  columns:[
   {key:'domain',label:N_('Birincil alan adı'),value:s=>uiSubDomain(s),render:s=>'<strong>'+esc(uiSubDomain(s))+'</strong><br><small>'+esc(UI_HOSTING_KINDS[s.hosting_kind]||uiText(s.hosting_kind||s.kind,t('Standart')))+'</small>'},
   {key:'owner',label:N_('Sahip'),value:s=>uiSubOwner(s)},
   {key:'plan',label:N_('Plan'),value:s=>uiSubPlanName(s)},
   {key:'status',label:N_('Durum'),searchable:false,value:s=>uiSubStatus(s),render:s=>uiStatusPill(uiSubStatus(s))},
   {key:'domains',label:N_('Alan adı'),type:'number',searchable:false,value:s=>uiSubDomains(s),render:s=>esc(uiFmtCount(uiSubDomains(s)))},
   {key:'disk',label:N_('Disk kullanımı'),type:'number',searchable:false,className:'cell-usage',value:s=>uiSubDisk(s)[0],render:s=>uiBar(uiSubDisk(s)[0],uiSubDisk(s)[1])},
   {key:'created_at',label:N_('Oluşturma'),type:'date',searchable:false,render:s=>esc(date(s.created_at))}
  ]});
}
function uiSubsListHtml(){
 const list=uiSubsFiltered();
 const table=subLoading&&!subList?uiSkeleton(6,7):uiSubsTable(list);
 const actions=(me.role!=='customer'?'<button type="button" class="primary" data-sub-new>'+esc(t('Yeni Abonelik'))+'</button>':'')+'<button type="button" class="quiet" data-sub-refresh>'+icon('refresh')+' '+esc(t('Yenile'))+'</button>';
 return `${uiPageHead(t('ABONELİKLER'),t('Abonelikler'),t('Plan limitleri, alan adları ve durum bilgisi tek listede.'),actions)}${subError?`<div class="notice danger"><strong>${esc(t('Abonelikler yüklenemedi.'))}</strong><p>${esc(subError)}</p></div>`:''}${uiStripSubs()}<section class="panel">${table}</section>`;
}
function uiPaintSubs(){const c=document.querySelector('#content');if(!c||tab!=='subscriptions'||subDetail)return;if(me&&me.role==='customer'&&!subDetail&&subLoaded&&subList&&subList.length===1&&!uiSubsBackToList){uiOpenSub(String(subList[0].id));return}c.innerHTML=uiSubsListHtml();uiBindSubs()}
let uiSubsBackToList=false;
function uiBindSubs(){
 document.querySelector('[data-sub-new]')?.addEventListener('click',uiOpenSubWizard);
 document.querySelector('[data-sub-refresh]')?.addEventListener('click',()=>{subLoaded=false;subList=null;uiLoadSubs(true)});
 document.querySelector('[data-sub-status]')?.addEventListener('change',e=>{subFilter.status=e.target.value;uiPaintSubs()});
 document.querySelector('[data-sub-plan]')?.addEventListener('change',e=>{subFilter.plan=e.target.value;uiPaintSubs()});
 const box=document.querySelector('[data-kt="subs"]');
 if(box)box.onclick=e=>{const row=e.target.closest('[data-sub-open]');if(!row||e.target.closest('button,a,input,select'))return;uiOpenSub(row.dataset.subOpen)};
}
async function uiOpenSub(id){
 subDetail=id;subDetailData=null;subDetailError='';subTab='domains';subDomains=null;subDomainsFor=null;subOpenRows={};subRowTab={};subDomQuery='';subMail=null;subMailFor=null;subMailTab='addresses';subDbs=null;subDbsFor=null;subDbOpen={};subDbStats={};subDbCheck={};subPreview={};subCron=null;subCronFor=null;
 uiPaintSubDetail();
 await uiLoadSubDetail(id);
}
/* GET for the record that is open. An answer for a record the user has left is
   dropped (null), so a page never shows, or acts on, another record; a read that
   load() aborted is asked again. */
async function uiGetCurrent(path,current){
 for(;;){
  try{const data=await api(path);return me&&current()?{data}:null}
  catch(e){if(!me||!current())return null;if(e.name!=='AbortError')return {error:e.message}}
 }
}
let subDetailSeq=0;
async function uiLoadSubDetail(id){
 if(!id||subDetail!==id)return;
 const seq=++subDetailSeq;subDetailLoading=id;
 const r=await uiGetCurrent('/subscriptions/'+encodeURIComponent(id),()=>seq===subDetailSeq&&subDetail===id);
 if(seq===subDetailSeq)subDetailLoading='';
 if(!r)return;
 if(r.error)subDetailError=r.error;else{subDetailData=r.data.subscription||r.data;subDetailError=''}
 if(tab==='subscriptions'){uiPaintSubDetail();uiRefreshChrome()}
}
async function uiLoadSubDomains(id){
 if(subDomainsLoading===id)return;
 subDomainsLoading=id;
 const r=await uiGetCurrent('/subscriptions/'+encodeURIComponent(id)+'/domains',()=>subDetail===id);
 if(subDomainsLoading===id)subDomainsLoading='';
 if(!r)return;
 subDomains=r.error?[]:uiArr(r.data,'domains');subDomainsFor=id;
 uiPaintSubDetail();
 uiDomPoll();
}
/* A new (sub)domain is 'pending' until its provisioning job finishes; poll
   quietly so the row flips to Aktif without a manual refresh. */
let uiDomPollT=0;
function uiDomPoll(){
 clearTimeout(uiDomPollT);
 const pend=l=>(l||[]).some(d=>d.status==='pending');
 const subWait=tab==='subscriptions'&&subDetail&&subDomainsFor===subDetail&&pend(subDomains);
 const listWait=tab==='domains'&&!domDetail&&pend(domList);
 const detWait=tab==='domains'&&domDetail&&domDetailData&&domDetailData.status==='pending';
 if(!subWait&&!listWait&&!detWait)return;
 uiDomPollT=setTimeout(async()=>{
  if(subWait&&tab==='subscriptions'&&subDetail){const id=subDetail;try{const data=await api('/subscriptions/'+encodeURIComponent(id)+'/domains');if(tab==='subscriptions'&&subDetail===id){subDomains=uiArr(data,'domains');if(!uiEditing())uiPaintSubDetail()}}catch(e){}}
  else if(listWait&&tab==='domains'&&!domDetail){try{const list=await uiFetchDomains();if(tab==='domains'&&!domDetail){domList=list;if(!uiEditing())uiPaintDomains()}}catch(e){}}
  else if(detWait&&tab==='domains'&&domDetail){try{const data=await api('/domains/'+encodeURIComponent(domDetail));const d=data.domain||data;if(domDetail===d.id&&d.status!=='pending'){domDetailData=d;if(domTab==='dash'&&!uiEditing())uiPaintDomDetail()}}catch(e){}}
  uiDomPoll();
 },4000);
}
const UI_RUNTIME_LABEL=uiLazyT({mail_only:N_('Yalnızca mail'),dns_only:N_('Yalnızca DNS'),php:'PHP',node:'Node.js',python:'Python',dotnet:'.NET'});
function uiSubFmtBytes(n){if(n===null||n===undefined)return '—';if(n<1048576)return (n/1024).toFixed(1).replace('.', ',')+' KB';if(n<1073741824)return (n/1048576).toFixed(1).replace('.', ',')+' MB';return (n/1073741824).toFixed(2).replace('.', ',')+' GB'}
/* Plesk-style expanded domain row: inner tabs (Pano / Barındırma ve DNS /
   Posta / Başlarken), a stats card on the left and a footer. Every tool opens
   the matching domain tab; nothing here mutates state. */
const UI_SUB_ROW_TABS=[['dash',N_('Pano')],['hosting',N_('Barındırma ve DNS')],['mail',N_('Posta')],['start',N_('Başlarken')]];
function uiSubTool(d,key,label,ic,hint,show){
 if(!show)return '';
 return `<button type="button" class="sub-tool" data-sub-tool="${esc(key)}" data-sub-tool-domain="${esc(d.id)}"><span class="sub-tool-icon">${icon(ic)}</span><span><strong>${esc(label)}</strong>${hint?`<small>${esc(hint)}</small>`:''}</span></button>`;
}
function uiSubToolLink(href,label,ic,hint){
 return `<a class="sub-tool" href="${esc(href)}" target="_blank" rel="noopener noreferrer"><span class="sub-tool-icon">${icon(ic)}</span><span><strong>${esc(label)}</strong>${hint?`<small>${esc(hint)}</small>`:''}</span></a>`;
}
function uiSubJoin(parts){return parts.join('')}
function uiSubTools(d,which){
 const site=Boolean(d.site_id)&&d.kind!=='alias';
 /* What belongs on this page follows the site type (views/site-type.js). */
 const tool=(key,...a)=>KatmanSiteType.has(d,key)?uiSubTool(d,key,...a,true):'';
 const rt=UI_RUNTIME_LABEL[d.runtime]||d.runtime||'';
 let groups;
 if(which==='hosting')groups=[['',[tool('general',t('Barındırma'),'settings',t('Barındırma ayarları ve erişim')),tool('dns','DNS','domain',t('Kayıtlar ve DNS modu')),tool('ssl',t('SSL/TLS Sertifikaları'),'lock',"Let's Encrypt"),tool('php',t('PHP Ayarları'),'settings',d.php_version?t('Sürüm {surum}',{surum:d.php_version}):'')]]];
 else if(which==='mail'){
  const mailOk=d.kind!=='alias'&&(d.kind!=='subdomain'||d.mail_enabled);
  groups=mailOk?[['',[tool('mail',t('Posta Hesapları'),'mail',d.mail_enabled?t('Posta açık'):t('Posta kapalı')),tool('mail',t('Posta Ayarları'),'settings',t('Yönlendirme, otomatik yanıt, spam')),d.mail_enabled?uiSubToolLink('https://webmail.'+d.hostname+'/','Webmail','link','webmail.'+d.hostname):'',tool('dns',t('Posta DNS Kayıtları'),'domain','MX, SPF, DKIM, DMARC')]]]:[];
  if(!groups.length)return '<p class="muted">'+esc(t('Bu alan adında posta barındırılmıyor.'))+(esc(d.kind==='alias'?' '+t('Takma adlar posta kutusu taşımaz.'):''))+'</p>';
 }
 else if(which==='start'){
  if(!site)return '<p class="muted">'+esc(t('Takma ad bağlı olduğu sitenin içeriğini gösterir; burada ayrıca site kurulmaz.'))+'</p>';
  groups=[[t('Bu alan adında bir web sitesi veya uygulama oluşturun'),[tool('files',t('Dosyaları karşıya yükleyin'),'layers',t('Dosya yöneticisi')),tool('git',t("Git'i kullanarak dağıtın"),'link',t('Depo bağla, otomatik dağıt')),tool('wordpress','WordPress','sites',t('Tek tıkla kurulum')),tool('node',t('Node.js uygulamasını ayarlayın'),'server',t('Paketleri kur, derle, başlat')),tool('python',t('Python uygulamasını ayarlayın'),'server',t('Paketleri kur, derle, başlat')),tool('dotnet',t('.NET uygulamasını ayarlayın'),'server',t('Paketleri kur, derle, başlat')),tool('deploy',t('Sürüm yayınlayın'),'cloud',t('Arşivden yayın')),tool('databases',t('Veritabanı oluşturun'),'database','MariaDB / PostgreSQL')]]];
 }
 else groups=[
  [t('Dosyalar ve Veritabanları'),[tool('files',t('Dosyalar'),'layers',t('Dosya yöneticisi')),tool('sftp','SFTP','link',t('FileZilla ile bağlan')),tool('databases',t('Veritabanları'),'database','MariaDB / PostgreSQL'),tool('backups',t('Yedekle ve Geri Yükle'),'backups','')]],
  [t('Geliştirme Araçları'),[tool('php','PHP','settings',d.php_version?t('Sürüm {surum}',{surum:d.php_version}):''),tool('node','Node.js','server',t('Uygulama, paketler, günlük')),tool('python','Python','server',t('Uygulama, paketler, günlük')),tool('dotnet','.NET','server',t('Uygulama, paketler, günlük')),tool('deploy',t('Dağıtım'),'cloud',t('Sürüm yayınlama')),tool('commands',t('Komutlar'),'jobs',t('Composer, Laravel, kuyruk')),tool('git','Git','link',''),tool('wordpress','WordPress','sites',''),tool('logs',t('Günlükler'),'jobs',t('Erişim ve hata kayıtları')),tool('redirects',t('Yönlendirme ve Bakım'),'link',t('301/302, bakım modu')),tool('stats',t('İstatistikler'),'chart',t('Ziyaret ve trafik'))]],
  [t('Güvenlik'),[tool('ssl',t('SSL/TLS Sertifikaları'),'lock',''),tool('webrules',t('Web Kuralları'),'waf',t('Hız sınırı, IP engeli, parolalı klasör')),tool('dns',t('DNS Ayarları'),'domain','')]]
 ];
 return groups.filter(g=>g[1].join('')).map(g=>`<div class="sub-tool-group">${g[0]?`<h4>${esc(g[0])}</h4>`:''}<div class="sub-tool-grid">${uiSubJoin(g[1])}</div></div>`).join('');
}
function uiSubRowBody(d,hostOverride){
 const which=subRowTab[d.id]||'dash';
 const host=hostOverride||subDetailData&&subDetailData.hosting||{};
 const site=Boolean(d.site_id)&&d.kind!=='alias';
 const tabs=`<div class="sub-row-tabs" role="tablist">${UI_SUB_ROW_TABS.map(([k,l])=>`<button type="button" role="tab" aria-selected="${k===which?'true':'false'}" class="${k===which?'active':''}" data-sub-rowtab="${esc(k)}" data-sub-rowtab-domain="${esc(d.id)}">${esc(t(l))}</button>`).join('')}</div>`;
 const pv=subPreview[d.id];
 if(!pv&&d.kind!=='alias'){subPreview[d.id]={loading:true};setTimeout(()=>uiSubLoadPreview(d.id),0)}
 const preview=d.kind==='alias'?'':uiSubPreviewCard(d,subPreview[d.id]||{loading:true});
 const stats=preview+`<div class="sub-row-stats"><div class="sub-row-stats-head"><h4>${esc(t('İstatistikler'))}</h4></div><dl><div><dt>${esc(t('Disk alanı'))}</dt><dd>${esc(uiSubFmtBytes(d.disk_bytes))}</dd></div><div><dt>${esc(t('Bu ayki trafik'))}</dt><dd>${esc(uiSubFmtBytes(uiNum(d.traffic_month_bytes)))}</dd></div><div><dt>${esc(t('Bu ayki istek'))}</dt><dd>${esc(uiFmtCount(uiNum(d.requests_month)))}</dd></div></dl>${site?`<button type="button" class="linkish" data-sub-tool="stats" data-sub-tool-domain="${esc(d.id)}">${esc(t('Daha fazla istatistik ›'))}</button>`:''}<a class="linkish" href="https://${esc(d.hostname)}/" target="_blank" rel="noopener noreferrer">${esc(t('Siteyi aç ↗'))}</a></div>`;
 const foot=`<div class="sub-foot"><span>${uiRich(t('Web sitesi konumu {yol}'),{yol:`<code>${esc(d.docroot||'—')}</code>`})}</span><span>${uiRich(t('IP Adresi {ip}'),{ip:`<strong>${esc(host.public_ip||'—')}</strong>`})}</span>${d.site_id?`<span>${uiRich(t('Sistem kullanıcısı {ad}'),{ad:`<code>${esc('ks'+String(d.site_id).replace(/-/g,'').slice(0,18))}</code>`})}</span>`:''}</div>`;
 const type=which==='dash'?KatmanSiteType.card(d):'';
 return `<div class="sub-row-layout"><div class="sub-row-side">${stats}</div><div class="sub-row-main">${tabs}<div class="sub-row-panel">${type?`<div class="sub-tool-group"><h4>${esc(t('Site türü'))}</h4>${type}</div>`:''}${uiSubTools(d,which)}</div></div></div>${foot}`;
}
async function uiSubLoadPreview(id,refresh){
 subPreview[id]={loading:true,prev:subPreview[id]&&subPreview[id].data};
 if(refresh&&tab==='subscriptions')uiPaintSubDetail();
 if(refresh&&tab==='domains'&&domDetail===id&&domTab==='dash')uiPaintDomDetail();
 try{subPreview[id]={data:await api('/domains/'+encodeURIComponent(id)+'/preview'+(refresh?'?refresh=true':''))}}catch(e){subPreview[id]={error:e.message}}
 if(tab==='subscriptions'&&subTab==='domains'&&subOpenRows[id])uiPaintSubDetail();
 if(tab==='domains'&&domDetail===id&&domTab==='dash')uiPaintDomDetail();
}
function uiSubShotHtml(d,p){
 const at=p&&p.shot_at;
 const img=at?`<a href="https://${esc(d.hostname)}/" target="_blank" rel="noopener noreferrer" class="sub-shot" data-shot-src="/domains/${esc(d.id)}/preview.png?t=${esc(String(at))}" data-shot-alt="${esc(t('{host} ekran görüntüsü',{host:d.hostname}))}"></a>`:'';
 return `${img}<button type="button" class="linkish sub-shot-btn" data-sub-shot="${esc(d.id)}">${at?esc(t('Görüntüyü yenile')):esc(t('Ekran görüntüsü al'))}</button>${at?`<small class="muted">${esc(t('Görüntü: {tarih}',{tarih:date(new Date(at*1000).toISOString())}))} · ${esc(t('JavaScript kapalı çekilir'))}</small>`:''}`;
}
function uiSubPreviewCard(d,pv){
 const head=`<div class="sub-row-stats-head"><h4>${esc(t('Site önizleme'))}</h4><button type="button" class="sub-quick" data-sub-preview-refresh="${esc(d.id)}" title="${esc(t('Yeniden kontrol et'))}" aria-label="${esc(t('{host} önizlemesini yenile',{host:d.hostname}))}">${icon('refresh')}</button></div>`;
 if(pv.loading&&!pv.prev)return `<div class="sub-row-stats sub-preview">${head}<p class="muted">${esc(t('Kontrol ediliyor…'))}</p></div>`;
 if(pv.error)return `<div class="sub-row-stats sub-preview">${head}<p class="muted">${esc(pv.error)}</p></div>`;
 const p=pv.data||pv.prev||{};
 if(p.state!=='ok')return `<div class="sub-row-stats sub-preview">${head}<p>${uiPill(t('Yanıt yok'),'bad')}</p><p class="muted">${esc(t('Sunucu bu alan adı için yanıt vermedi.'))}</p></div>`;
 const st=uiNum(p.status);const tone=st>=500?'bad':st>=400?'warn':st>=300?'muted':'';
 const cert=p.certificate;
 const certTxt=cert?(cert.matches_host?(cert.days_left<0?uiPill(t('Sertifika süresi dolmuş'),'bad'):cert.days_left<15?uiPill(t('{n} gün kaldı',{n:cert.days_left}),'warn'):`<small class="muted">${esc(cert.issuer||'SSL')} · ${esc(t('{n} gün',{n:String(cert.days_left)}))}</small>`):uiPill(t('Sertifika bu ada ait değil'),'bad')):'<small class="muted">'+esc(t('Sertifika okunamadı'))+'</small>';
 return `<div class="sub-row-stats sub-preview">${head}${uiSubShotHtml(d,p)}<div class="sub-preview-status">${uiPill('HTTP '+(st||'?'),tone)} <small class="muted">${esc(uiFmtCount(uiNum(p.response_ms)))} ms</small></div>${p.title?`<strong class="sub-preview-title">${esc(p.title)}</strong>`:'<span class="muted">'+esc(t('Başlık yok'))+'</span>'}${p.description?`<small class="sub-preview-desc">${esc(p.description)}</small>`:''}${p.location?`<small class="muted">→ ${esc(p.location)}</small>`:''}${certTxt}</div>`;
}
function uiDomStatusDialog(id,host,state){
 const suspend=state!=='suspended';
 uiOpenModal({eyebrow:t('ALAN ADI DURUMU'),title:host,body:suspend?`<p>${uiRich(t('{host} askıya alınsın mı?'),{host:`<strong>${esc(host)}</strong>`})}</p><ul class="imp-list"><li>${esc(t('Ziyaretçiler “Bu web sitesi geçici olarak askıya alındı” sayfası (HTTP 503) görür.'))}</li><li>${esc(t('Bu alan adına bağlı takma adlar da askıya alınır.'))}</li><li>${esc(t('Dosyalar, veritabanları ve posta silinmez; posta çalışmaya devam eder.'))}</li><li>${esc(t('Abonelik yeniden etkinleştirilse bile bu alan adı siz açana kadar askıda kalır.'))}</li></ul>`:`<p>${uiRich(t('{host} yeniden etkinleştirilsin mi? Site hemen yayına döner.'),{host:`<strong>${esc(host)}</strong>`})}</p>`,footer:`<button type="button" class="quiet" data-modal-action="cancel">${esc(t('Vazgeç'))}</button><button type="button" class="${suspend?'danger':'primary'}" data-modal-action="go">${esc(suspend?t('Askıya al'):t('Etkinleştir'))}</button>`,onAction:async(action,hostEl,btn)=>{
  if(action!=='go'){uiCloseModal();return}
  btn.disabled=true;
  try{const r=await api('/domains/'+encodeURIComponent(id)+'/'+(suspend?'suspend':'resume'),'POST');uiCloseModal();tell((suspend?t('{host} askıya alındı.',{host}):t('{host} etkinleştirildi.',{host}))+(r.web_enforced===false?' '+t('Uyarı: web sunucusu güncellenemedi; yöneticiye bildirin.'):''),r.web_enforced===false)}catch(e){tell(e.message,true);btn.disabled=false;return}
  domLoaded=false;subDomainsFor=null;
  if(tab==='domains'&&!domDetail)uiLoadDomains(true);
  if(subDetail){subDetailData=null;uiLoadSubDetail(subDetail)}
 }});
}
function uiSubDomainsTab(){
 const list=subDomainsFor===subDetail?subDomains:null;
 if(!list)return uiSkeleton(3,4);
 const staff=me.role!=='customer';
 const add=staff?'<div class="sub-dom-actions"><button type="button" class="primary" data-domain-new="addon">'+esc(t('Alan Adı Ekle'))+'</button><button type="button" class="quiet" data-domain-new="subdomain">'+esc(t('Alt Alan Adı Ekle'))+'</button><button type="button" class="quiet" data-domain-new="alias">'+esc(t('Takma Alan Adı Ekle'))+'</button></div>':'';
 if(!list.length)return uiEmpty(t('Alan adı yok'),t('Bu abonelik altında henüz alan adı tanımlanmamış.'),add);
 if(!Object.keys(subOpenRows).length&&list[0])subOpenRows[list[0].id]=true;
 const q=subDomQuery.trim().toLowerCase();
 const shown=q?list.filter(d=>String(d.hostname).toLowerCase().includes(q)):list;
 const rows=shown.map(d=>{
  const open=Boolean(subOpenRows[d.id]);
  const site=Boolean(d.site_id)&&d.kind!=='alias';
  const type=uiText(UI_DOMAIN_KINDS[d.kind]||d.kind,'—')+(d.docker_app||d.docker_mode?' · Docker'+(d.docker_app?' · '+d.docker_app:''):d.runtime?' · '+uiText(UI_RUNTIME_LABEL[d.runtime],d.runtime):'');
  const qb=(key,ic,title,show)=>show?`<button type="button" class="sub-quick" data-sub-tool="${esc(key)}" data-sub-tool-domain="${esc(d.id)}" title="${esc(title)}" aria-label="${esc(d.hostname+' · '+title)}">${icon(ic)}</button>`:'';
  const quick=qb('wordpress','sites','WordPress',KatmanSiteType.has(d,'wordpress'))+qb('node','server','Node.js',KatmanSiteType.has(d,'node'))+qb('python','server','Python',KatmanSiteType.has(d,'python'))+qb('dotnet','server','.NET',KatmanSiteType.has(d,'dotnet'))+qb('files','layers',t('Dosyalar'),site)+qb('mail','mail',t('Posta'),d.kind!=='alias'&&(d.kind!=='subdomain'||d.mail_enabled))+qb('databases','database',t('Veritabanları'),site)+qb('general','settings',t('Barındırma ayarları'),true);
  return `<div class="sub-dom ${open?'open':''}"><div class="sub-dom-row" data-sub-row="${esc(d.id)}"><button type="button" class="sub-chev" aria-expanded="${open?'true':'false'}" aria-label="${esc(open?t('{ad} araçlarını gizle',{ad:d.hostname}):t('{ad} araçlarını göster',{ad:d.hostname}))}">${icon('chevron')}</button><div class="sub-dom-name"><button type="button" class="linkish" data-domain-open="${esc(d.id)}"><strong>${esc(d.hostname)}</strong></button><small>${esc(type)}</small></div><div>${staff&&['active','suspended'].includes(d.status)?`<button type="button" class="sub-status-btn" data-dom-status="${esc(d.id)}" data-host="${esc(d.hostname)}" data-state="${esc(d.status)}" aria-label="${esc(t('{host} durumunu değiştir',{host:d.hostname}))}">${uiStatusPill(d.status)}${d.suspended_self?'':''}<span aria-hidden="true">▾</span></button>`:uiStatusPill(uiText(d.status,'active'))}</div><div class="sub-dom-num">${esc(uiSubFmtBytes(d.disk_bytes))}</div><div class="sub-dom-num">${esc(uiSubFmtBytes(uiNum(d.traffic_month_bytes)))}<small>${esc(t('/ay'))}</small></div><div class="sub-dom-quick">${quick}</div></div>${open?`<div class="sub-dom-body">${uiSubRowBody(d)}</div>`:''}</div>`;
 }).join('')||'<p class="muted sub-dom-none">'+esc(t('Aramayla eşleşen alan adı yok.'))+'</p>';
 return `<div class="sub-dom-toolbar">${add}<label class="sub-dom-search"><input type="search" aria-label="${esc(t('Alan adı bul'))}" placeholder="${esc(t('Alan adı bul…'))}" value="${esc(subDomQuery)}" data-sub-dom-search autocomplete="off"></label></div><p class="muted sub-dom-count">${esc(t('Toplam {n} öğe',{n:uiFmtCount(list.length)}))}</p><div class="sub-dom-head"><span></span><span>${esc(t('Alan adı'))}</span><span>${esc(t('Durum'))}</span><span>${esc(t('Disk kullanımı'))}</span><span>${esc(t('Trafik'))}</span><span></span></div>${rows}`;
}
function uiSubSide(s){
 const status=uiSubStatus(s),admin=me.role==='superadmin';
 const host=s.hosting||{},u=s.usage||{},l=uiPlanLimits(s);
 const disk=uiSubDisk(s);
 const kv=(k,v)=>`<div class="cu-kv"><small>${esc(k)}</small><span>${v}</span></div>`;
 const bar=(label,used,limit,fmt)=>`<div class="sub-meter"><div><small>${esc(label)}</small><small>${esc(fmt(used))} / ${esc(limit?fmt(limit):t('sınırsız'))}</small></div>${uiBar(used,limit)}</div>`;
 const cnt=v=>uiFmtCount(v);
 const owner=s.owner_contact&&s.owner_contact.contact_name?s.owner_contact.contact_name+' ('+uiSubOwner(s)+')':uiSubOwner(s);
 const dk=s.disk||{};const fb=v=>uiSubFmtBytes(uiNum(v));
 const diskDetail='<details class="sub-disk-detail"><summary>'+esc(t('Disk dökümü'))+'</summary><div class="sub-disk-rows">'+[['Web',dk.web],[t('Günlük'),dk.logs],[t('Posta'),dk.mail],[t('Veritabanı'),dk.databases],[t('Yedek'),dk.backups]].map(r=>'<div><span>'+esc(r[0])+'</span><span>'+esc(fb(r[1]))+'</span></div>').join('')+'</div><small class="muted">'+(dk.refreshing?esc(t('Ölçülüyor…')):(dk.measured_at?t('Ölçüm: {tarih}',{tarih:esc(date(dk.measured_at))}):esc(t('Henüz ölçülmedi'))))+' · <button type="button" class="linkish" data-sub-disk>'+esc(t('Yeniden ölç'))+'</button></small></details>';
 const pd=(subDomainsFor===subDetail&&subDomains||[]).find(d=>d.kind==='primary')||null;
 const pid=pd?pd.id:s.primary_domain_id;
 const ql=(ic,label,attrs)=>`<button type="button" class="sub-ql" ${attrs}><span class="sub-ql-icon">${icon(ic)}</span>${esc(label)}</button>`;
 const quickLinks=`<section class="panel cu-card sub-ql-card sub-side-card" aria-label="${esc(t('Hızlı erişim'))}"><h2>${esc(t('Hızlı Erişim'))}</h2>${ql('backups',t('Yedekle ve Geri Yükle'),'data-sub-tab-go="backups"')}${ql('database',t('Veritabanları'),'data-sub-tab-go="databases"')}${ql('clock',t('Zamanlanmış Görevler'),'data-sub-tab-go="cron"')}${ql('mail',t('Posta'),'data-sub-tab-go="mail"')}${pid&&pd&&KatmanSiteType.has(pd,'wordpress')?ql('sites','WordPress',`data-sub-tool="wordpress" data-sub-tool-domain="${esc(pid)}"`):''}${pid?ql('jobs',t('Günlükler'),`data-sub-tool="logs" data-sub-tool-domain="${esc(pid)}"`):''}${pd&&pd.mail_enabled?`<a class="sub-ql" href="https://webmail.${esc(pd.hostname)}/" target="_blank" rel="noopener noreferrer"><span class="sub-ql-icon">${icon('link')}</span>Webmail</a>`:''}${admin?ql('plan',t('Eylem Günlüğü'),'data-go="audit"'):''}</section>`;

 const tr=s.traffic||{};
 const pctTxt=(u,l)=>l>0?'%'+Math.min(999,Math.round(u/l*100)):'';
 const dp=s.disk_pool,dUsed=dp?Math.round(uiNum(dp.used_bytes)/1048576):uiNum(disk[0]),dLim=dp?uiNum(dp.limit_mb):uiNum(disk[1]);
 const dPct=dLim>0?dUsed/dLim*100:0,dTone=dPct>=100?'bad':dPct>=80?'warn':'';
 const quotaWarn=dp&&(dp.error||!dp.active)?' '+uiSubQuotaState(dp):'';
 const dAlert=dp?uiSubQuotaAlert(dp):'';
 const diskBlock='<div class="sub-stat"><div class="sub-stat-head"><span>'+esc(t('Disk alanı'))+(dLim>0?': <strong>'+esc(pctTxt(dUsed,dLim))+'</strong>':'')+quotaWarn+'</span></div>'+(dLim>0?uiBar(dUsed,dLim,dTone):'')+'<small>'+esc(t('{kullanilan} kullanılan {sinir}',{kullanilan:uiBytes(dUsed),sinir:dLim>0?uiBytes(dLim):t('(sınırsız)')}))+'</small>'+(dAlert?'<small class="'+(dPct>=100?'form-error':'muted')+'">'+esc(dAlert)+'</small>':'')+'</div>';
 const tUsedMb=Math.round(uiNum(tr.month_bytes)/1048576),tLimMb=uiNum(tr.limit_gb)*1024;
 const trafficInfo='<div class="sub-stat"><div class="sub-stat-head"><span>'+esc(t('Trafik'))+(tLimMb>0?': <strong>'+esc(pctTxt(tUsedMb,tLimMb))+'</strong>':'')+'</span></div>'+(tLimMb>0?uiBar(tUsedMb,tLimMb,tr.over?'bad':''):'')+'<small>'+esc(t('{kullanilan} kullanılan {sinir}',{kullanilan:uiSubFmtBytes(uiNum(tr.month_bytes)),sinir:tLimMb>0?t('{n} GB/ay',{n:uiFmtCount(tr.limit_gb)}):t('(sınırsız)')}))+' · '+esc(t('{n} istek',{n:uiFmtCount(uiNum(tr.month_requests))}))+'</small></div>';
 const statsLink=pid?`<button type="button" class="linkish" data-sub-tool="stats" data-sub-tool-domain="${esc(pid)}">${icon('chart')} ${esc(t('Diğer istatistikleri görüntüleyin'))}</button>`:'';
 const statusCtl=uiStatusPill(status)+(admin?` <button type="button" class="linkish" data-sub-action="suspend">[${status==='suspended'?esc(t('Etkinleştir')):esc(t('Askıya al'))}]</button>`:'');
 const hosting=`<section class="panel cu-card sub-side-card"><h2>${esc(t('Barındırma'))}</h2>${kv(t('IP adresi'),esc(host.public_ip||'—')+(host.public_ip?' <small class="muted">'+esc(t('(paylaşılan)'))+'</small>':''))}${kv(t('Sistem kullanıcısı'),host.system_user?'<code>'+esc(host.system_user)+'</code>':'—')}${kv(t('Abonelik durumu'),statusCtl)}`+'<div class="sub-stats">'+diskBlock+uiSubSizePools(s)+trafficInfo+'</div>'+diskDetail+`<div class="sub-card-links">${statsLink}</div></section>`;
 const res=(label,used,limit)=>'<div class="sub-res"><span>'+esc(label)+'</span><span><strong>'+esc(cnt(used))+'</strong> / '+esc(limit?cnt(limit):'∞')+'</span></div>';
 const account=`<section class="panel cu-card sub-side-card"><h2>${esc(t('Hesap'))}</h2>${kv(t('Abone'),me.role!=='customer'&&s.owner_user_id?`<button type="button" class="linkish" data-sub-owner="${esc(s.owner_user_id)}">${esc(owner)}</button> <button type="button" class="linkish" data-sub-impersonate="${esc(s.owner_user_id)}" data-name="${esc(uiSubOwner(s))}">${esc(t('[Müşteri olarak oturum aç]'))}</button>`:esc(owner))}${kv(t('Servis planı'),esc(uiSubPlanName(s))+(admin?' <button type="button" class="linkish" data-sub-action="sync">'+esc(t('[Planı eşitle]'))+'</button>':''))}${kv(t('Barındırma türü'),esc(UI_HOSTING_KINDS[s.hosting_kind]||uiText(s.hosting_kind,t('Standart'))))}`+'<div class="sub-res-list">'+res(t('Alan adı'),uiSubDomains(s),l.domains)+res(t('Posta kutusu'),uiNum(u.mailboxes),l.mailboxes)+res(t('Veritabanı'),uiNum(u.databases),l.databases)+'</div>'+`${kv(t('Oluşturulma tarihi'),esc(date(s.created_at)))}<div class="sub-card-links"><button type="button" class="linkish" data-sub-tab-go="account">${esc(t('Tüm kaynakları görüntüle'))}</button></div></section>`;
 const danger=admin?'<section class="panel cu-card cu-danger"><button type="button" class="danger" data-sub-action="delete">'+esc(t('Aboneliği kaldır'))+'</button><small class="muted">'+esc(t('Bütün alan adları, siteler, veritabanları, posta ve DNS kalıcı olarak silinir.'))+'</small></section>':'';
 return `<div class="cu-side">${quickLinks}${hosting}${account}${danger}</div>`;
}
/* 3e: Plesk İstatistikler (disk + traffic pies) and Hesap (resources). */
const UI_PIE_TONES=['p1','p2','p3','p4','p5','p6','p7','p8'];
function uiPie(parts,label){
 const total=parts.reduce((a,p)=>a+Math.max(0,uiNum(p.value)),0);
 let offset=25;const segs=[];
 if(total>0)parts.forEach((p,i)=>{const v=Math.max(0,uiNum(p.value));if(!v)return;const pct=v/total*100;segs.push(`<circle class="pie-seg ${UI_PIE_TONES[i%8]}" r="15.9155" cx="21" cy="21" fill="none" stroke-width="8" stroke-dasharray="${pct.toFixed(3)} ${(100-pct).toFixed(3)}" stroke-dashoffset="${offset.toFixed(3)}"></circle>`);offset=(offset-pct+100)%100});
 const svg=`<svg class="sub-pie" viewBox="0 0 42 42" role="img" aria-label="${esc(label)}"><circle class="pie-bg" r="15.9155" cx="21" cy="21" fill="none" stroke-width="8"></circle>${segs.join('')}</svg>`;
 const legend=`<ul class="sub-pie-legend">${parts.map((p,i)=>`<li><span class="pie-dot ${UI_PIE_TONES[i%8]}"></span><strong>${esc(p.label)}</strong> ${esc(p.text!==undefined?p.text:uiSubFmtBytes(uiNum(p.value)))}</li>`).join('')}</ul>`;
 return `<div class="sub-pie-wrap">${svg}${legend}</div>`;
}
/* Hard disk pool (ext4 project quota): the plan's disk value is one pool shared
   by all sites of the subscription. 100% = plan value; the kernel stops writes
   at plan x 1.05. Databases and mail are not part of it. */
function uiSubQuotaState(p){return p.error?uiPill(t('Kota uygulanamadı'),'bad'):p.active?uiPill(t('Sert kota etkin')):uiPill(t('Sert kota kapalı'),'warn')}
function uiSubQuotaNote(p){
 const limit=uiNum(p.limit_mb),pct=p.percent===null||p.percent===undefined?null:uiNum(p.percent);
 const parts=[];
 if(pct!==null)parts.push('%'+pct.toFixed(1).replace('.',','));
 parts.push(limit>0?t('Sınır {sinir} (planın %5 üzerinde) · veritabanı ve posta bu havuza dahil değil',{sinir:uiBytes(Math.ceil(limit*1.05))}):t('Plan sınırsız: dosya sistemi sınırı yok, kullanım yine sayılır'));
 if(!p.active)parts.push(t('Bu sunucuda dosya sistemi kotası kapalı; değer eski site ölçümünden gelir ve yazma engellenmez.'));
 return parts.join(' · ');
}
function uiSubQuotaAlert(p){
 const pct=p.percent===null||p.percent===undefined?0:uiNum(p.percent);
 return pct>=100?t('Disk havuzu doldu: yeni dosya yazılamaz.'):pct>=90?t('Disk havuzunun %90 üzerinde.'):pct>=80?t('Disk havuzunun %80 üzerinde.'):'';
}
function uiSubQuota(s,compact){
 const p=s.disk_pool;if(!p)return '';
 const used=Math.round(uiNum(p.used_bytes)/1048576),limit=uiNum(p.limit_mb);
 const pct=p.percent===null||p.percent===undefined?0:uiNum(p.percent);
 const tone=pct>=100?'bad':pct>=80?'warn':'';
 const alertText=uiSubQuotaAlert(p);
 const amount=uiBytes(used)+' / '+(limit>0?uiBytes(limit):t('Sınırsız'));
 return `<div class="sub-meter sub-quota"><div><small>${esc(t('Disk havuzu (tüm siteler)'))} · ${esc(amount)}</small><small>${uiSubQuotaState(p)}</small></div>${uiBar(used,limit,tone)}${compact?'':`<small class="muted">${esc(uiSubQuotaNote(p))}</small>`}${alertText?`<small class="${pct>=100?'form-error':'muted'}">${esc(alertText)}</small>`:''}${p.error?`<small class="form-error">${esc(p.error)}</small>`:''}</div>`;
}
function uiSubDiskMeter(s,fallback,compact){return s.disk_pool?uiSubQuota(s,compact):fallback}
/* Database / mail size pools (max_db_mb / max_mail_mb, 2026-12-16): measured
   every 5 minutes. Databases lock writes above plan x 1.05; mail pool = sum of
   mailbox quotas. Empty/0 limit = unlimited. */
function uiSubSizePool(s,kind){
 const p=(s.size_pools||{})[kind];if(!p)return '';
 const label=kind==='db'?t('Veritabanı'):t('Posta');
 const used=Math.round(uiNum(p.used_bytes)/1048576),limit=uiNum(p.limit_mb);
 const pct=p.percent===null||p.percent===undefined?0:uiNum(p.percent);
 const tone=pct>=100?'bad':pct>=80?'warn':'';
 const amount=uiFmtCount(used)+' / '+(limit>0?uiFmtCount(limit)+' MB':t('Sınırsız'));
 const notes=[];
 if(!p.measured)notes.push(t('Henüz ölçülmedi'));
 if(kind==='db'&&limit>0)notes.push(t('Yazma {sinir} MB üzerinde kapanır (planın %5 üzerinde)',{sinir:uiFmtCount(Math.ceil(limit*1.05))}));
 if(kind==='mail'&&limit>0)notes.push(t('Kutulara ayrılan {ayrilan} MB · kalan {kalan} MB',{ayrilan:uiFmtCount(uiNum(p.allocated_mb)),kalan:uiFmtCount(uiNum(p.remaining_mb))})+(uiNum(p.unlimited_boxes)?' · '+t('{n} kutu sınırsız',{n:uiFmtCount(p.unlimited_boxes)}):''));
 const alert=kind==='db'&&p.write_locked?t('Veritabanı alanı doldu: yazma kapalı (okuma ve silme açık). Tablo silerek veya boşaltarak yer açın.'):pct>=100?t('{etiket} alanı doldu.',{etiket:label}):pct>=80?t('{etiket} alanının %{yuzde} kullanımda.',{etiket:label,yuzde:Math.floor(pct)}):'';
 return `<div class="sub-meter sub-size-pool" data-size-pool="${esc(kind)}"><div><small>${esc(label)}: ${esc(amount)}</small>${kind==='db'&&p.write_locked?uiPill(t('Yazma kapalı'),'bad'):''}</div>${limit>0?uiBar(used,limit,tone):''}${notes.length?`<small class="muted">${esc(notes.join(' · '))}</small>`:''}${alert?`<small class="${pct>=100||p.write_locked?'form-error':'muted'}">${esc(alert)}</small>`:''}</div>`;
}
function uiSubSizePools(s){return s.size_pools?uiSubSizePool(s,'db')+uiSubSizePool(s,'mail'):''}
function uiSubStatsTab(s){
 const dk=s.disk||{},tr=s.traffic||{};const disk=uiSubDisk(s);
 const usedB=uiNum((s.usage||{}).disk_bytes),limB=disk[1]*1048576;
 const pct=limB>0?Math.min(100,Math.round(usedB/limB*100)):0;
 const domains=subDomainsFor===subDetail&&subDomains||[];
 const diskCard=`<section class="sub-stat-card"><header><span>${icon('server')}</span><h3>${esc(t('Disk alanı'))}</h3><strong>${esc(disk[1]?uiBytes(disk[1]):t('Sınırsız'))}</strong></header>${uiSubDiskMeter(s,uiBar(disk[0],disk[1]),false)}<div class="sub-stat-line"><span>${esc(uiSubFmtBytes(usedB))} · %${esc(String(pct))}</span><span>${disk[1]?t('{miktar} boş',{miktar:esc(uiSubFmtBytes(Math.max(0,limB-usedB)))}):''}</span></div><h4>${esc(t('Servislere göre kullanım:'))}</h4>${uiPie([{label:'Web',value:dk.web},{label:t('Günlükler'),value:dk.logs},{label:t('Posta'),value:dk.mail},{label:t('Veritabanları'),value:dk.databases},{label:t('Yedekler'),value:dk.backups}],t('Disk kullanımı dağılımı'))}<p class="footnote">${dk.measured_at?t('Ölçüm: {tarih}',{tarih:esc(date(dk.measured_at))}):esc(t('Henüz ölçülmedi'))}${esc(dk.truncated?' · '+t('ölçüm sınıra takıldı, değer eksik olabilir'):'')}</p></section>`;
 const byDomain=domains.filter(d=>uiNum(d.traffic_month_bytes)>0||d.kind!=='alias').map(d=>({label:d.hostname,value:d.traffic_month_bytes}));
 const trafficCard=`<section class="sub-stat-card"><header><span>${icon('chart')}</span><h3>${esc(t('Trafik (bu ay)'))}</h3><strong>${tr.limit_gb?esc(t('{n} GB/ay',{n:uiFmtCount(tr.limit_gb)})):esc(t('Kota yok'))}</strong></header>${tr.limit_gb?uiBar(Math.round(uiNum(tr.month_bytes)/1048576),tr.limit_gb*1024,tr.over?'bad':''):''}<div class="sub-stat-line"><span>${esc(uiSubFmtBytes(uiNum(tr.month_bytes)))} · ${esc(t('{n} istek',{n:uiFmtCount(uiNum(tr.month_requests))}))}</span><span>${esc(t('Geçen ay {miktar}',{miktar:uiSubFmtBytes(uiNum(tr.previous_month_bytes))}))}</span></div><h4>${esc(t('Servislere göre kullanım:'))}</h4>${uiPie([{label:'HTTP',value:tr.http_bytes},{label:t('SMTP (gelen)'),value:tr.smtp_in_bytes},{label:t('SMTP (giden)'),value:tr.smtp_out_bytes},{label:'IMAP/POP3',value:tr.imap_bytes}],t('Servislere göre trafik'))}<h4>${esc(t('Alan adlarına göre (HTTP):'))}</h4>${byDomain.length?uiPie(byDomain,t('Trafik dağılımı')):'<p class="muted">'+esc(t('Alan adı listesi yükleniyor…'))+'</p>'}<p class="footnote">${esc(t('HTTP trafiği nginx, posta trafiği Postfix/Dovecot günlüklerinden 5 dakikada bir toplanır.'))}</p></section>`;
 const links=domains.filter(d=>d.site_id&&d.kind!=='alias').map(d=>`<button type="button" class="sub-tool" data-sub-tool="stats" data-sub-tool-domain="${esc(d.id)}"><span class="sub-tool-icon">${icon('chart')}</span><span><strong>${esc(d.hostname)}</strong><small>${esc(t('Ziyaretçi, sayfa, durum kodu, gecikme'))}</small></span></button>`).join('');
 return `<p class="muted">${esc(t('Bu aboneliğin kaynak kullanımı. Disk ölçümü 6 saatte bir kendiliğinden yenilenir.'))}</p><button type="button" class="quiet" data-sub-disk>${icon('refresh')} ${esc(t('Kullanım istatistiklerini yenile'))}</button>${me.role==='superadmin'?` <button type="button" class="quiet" data-quota-reconcile>${icon('refresh')} ${esc(t('Kotaları yeniden uygula'))}</button>`:''}<div class="sub-stat-grid">${diskCard}${s.size_pools?`<section class="sub-stat-card"><header><span>${icon('database')}</span><h3>${esc(t('Veritabanı ve posta alanı'))}</h3></header>${uiSubSizePools(s)}<p class="footnote">${esc(t('Disk havuzundan ayrı sınırlar; 5 dakikada bir ölçülür (MariaDB tablo boyutu, Dovecot kutu kullanımı).'))}</p></section>`:''}${trafficCard}</div>${links?`<h3 class="sub-mail-h">${esc(t('Web istatistikleri'))}</h3><div class="sub-tool-grid">${links}</div>`:''}`;
}
function uiSubAccountTab(s){
 const l=uiPlanLimits(s),u=s.usage||{},disk=uiSubDisk(s),raw=uiSubLimits(s);
 const status=uiSubStatus(s);
 const kv=(k,v)=>`<div class="sub-acc-kv"><span>${esc(k)}</span><span>${v}</span></div>`;
 const head=`<div class="sub-acc-head">${kv(t('Plan adı'),esc(uiSubPlanName(s)))}${kv(t('Kurulum tarihi'),esc(date(s.created_at)))}${kv(t('Durum'),uiStatusPill(status))}</div>`;
 const tabs=`<div class="sub-row-tabs sub-mail-tabs" role="tablist">${[['resources',t('Kaynaklar')],['hosting',t('Barındırma Seçenekleri')]].map(([k,lb])=>`<button type="button" role="tab" aria-selected="${k===subAccTab?'true':'false'}" class="${k===subAccTab?'active':''}" data-sub-acctab="${esc(k)}">${esc(lb)}</button>`).join('')}</div>`;
 if(subAccTab==='hosting'){
  const sites=(subDomainsFor===subDetail&&subDomains||[]).filter(d=>d.site_id&&d.kind!=='alias');
  const kinds=(raw.hosting_kinds||[]).map(k=>UI_HOSTING_KINDS[k]||k).join(', ')||'—';
  return head+tabs+`<div class="sub-acc-cols"><div>${kv(t('Barındırma türü'),esc(UI_HOSTING_KINDS[s.hosting_kind]||uiText(s.hosting_kind,t('Standart'))))}${kv(t('Plana izinli türler'),esc(kinds))}${kv(t('Bellek (site başına)'),l.ram_mb?esc(uiFmtCount(l.ram_mb))+' MB':t('Profil varsayılanı'))}${kv(t('CPU (site başına)'),l.cpu_millis?t('{n} çekirdek',{n:esc((l.cpu_millis/1000).toFixed(2))}):t('Profil varsayılanı'))}${kv('SSL/TLS',"Let's Encrypt, otomatik yenileme")}${kv(t('Güvenlik duvarı (WAF)'),'ModSecurity + OWASP CRS')}</div></div><div class="tablewrap"><table><thead><tr><th>${esc(t('Site'))}</th><th>${esc(t('Çalışma ortamı'))}</th><th>PHP</th><th>${esc(t('Web sitesi konumu'))}</th></tr></thead><tbody>${sites.map(d=>`<tr><td>${esc(d.hostname)}</td><td>${esc(UI_RUNTIME_LABEL[d.runtime]||d.runtime||'—')}</td><td>${esc(d.php_version||'—')}</td><td><code>${esc(d.docroot||'—')}</code></td></tr>`).join('')||'<tr><td colspan="4" class="muted">'+esc(t('Yükleniyor…'))+'</td></tr>'}</tbody></table></div>`;
 }
 const res=(label,used,limit,fmt,bar)=>`<div class="sub-acc-res"><span>${esc(label)}</span><div>${bar?uiBar(used,limit):''}<span>${esc(t('{kullanilan} kullanılan {sinir}',{kullanilan:fmt(used),sinir:limit?fmt(limit):t('Sınırsız')}))}</span></div></div>`;
 const cnt=v=>uiFmtCount(v);
 const left=[res(t('Disk alanı'),disk[0],disk[1],v=>uiBytes(v),true),(()=>{const tr=s.traffic||{};const edit=me.role==='superadmin'?`<form class="sub-limit-form inline" data-traffic-form><input type="number" name="gb" min="0" max="1000000" value="${esc(String(tr.limit_gb||0))}" aria-label="${esc(t('Aylık trafik kotası (GB, 0 sınırsız)'))}"><span class="muted">${esc(t('GB/ay (0 = sınırsız)'))}</span><select name="policy" aria-label="${esc(t('Kota aşımında'))}"><option value="allow" ${s.traffic_policy!=='suspend'?'selected':''}>${esc(t('Aşımda: yalnız uyar'))}</option><option value="suspend" ${s.traffic_policy==='suspend'?'selected':''}>${esc(t('Aşımda: askıya al'))}</option></select><button type="submit" class="quiet">${esc(t('Kaydet'))}</button></form>`:'';return `<div class="sub-acc-res"><span>${esc(t('Trafik'))}</span><div>${tr.limit_gb?uiBar(Math.round(uiNum(tr.month_bytes)/1048576),tr.limit_gb*1024,tr.over?'bad':''):''}<span>${esc(tr.limit_gb?t('{kullanilan}/ay kullanılan {sinir}',{kullanilan:uiSubFmtBytes(uiNum(tr.month_bytes)),sinir:t('{n} GB/ay',{n:uiFmtCount(tr.limit_gb)})}):t('{kullanilan}/ay kullanılan · kota yok',{kullanilan:uiSubFmtBytes(uiNum(tr.month_bytes))}))}${tr.over?' · <strong class="warn-text">'+esc(t('kota aşıldı'))+'</strong>':''}</span>${edit}</div></div>`})(),res(t('Alan adları (toplam)'),uiSubDomains(s),l.domains,cnt),res(t('Ek alan adları'),uiNum(u.addon),l.addon,cnt),res(t('Alt alan adları'),uiNum(u.subdomains),l.subdomains,cnt),res(t('Takma alan adları'),uiNum(u.aliases),l.aliases,cnt)].join('');
 const right=[res(t('Siteler / çalışma ortamı'),uiNum(u.sites),l.sites,cnt),res(t('Posta kutuları'),uiNum(u.mailboxes),l.mailboxes,cnt),res(t('MariaDB veritabanları'),uiNum(u.databases),l.databases,cnt),(()=>{const sl=s.limits||{};const edit=me.role==='superadmin'?`<form class="sub-limit-form inline" data-size-form><label>${esc(t('Veritabanı toplamı'))} <input type="number" name="max_db_mb" min="0" max="1000000" value="${esc(String(sl.max_db_mb||0))}" aria-label="${esc(t('Veritabanı toplamı (MB, 0 sınırsız)'))}"></label><label>${esc(t('Posta toplamı'))} <input type="number" name="max_mail_mb" min="0" max="1000000" value="${esc(String(sl.max_mail_mb||0))}" aria-label="${esc(t('Posta toplamı (MB, 0 sınırsız)'))}"></label><span class="muted">${esc(t('MB (0 = sınırsız)'))}</span><button type="submit" class="quiet">${esc(t('Kaydet'))}</button></form>`:'';return `<div class="sub-acc-res"><span>${esc(t('Veritabanı / posta alanı'))}</span><div>${uiSubSizePools(s)}${edit}</div></div>`})(),...[[t('Zamanlanmış görevler'),'cron','max_cron'],[t('FTP/SFTP hesapları'),'ftp_users','max_ftp_users'],[t('Uygulamalar (Node/Python/.NET)'),'apps','max_apps'],[t('Docker uygulamaları'),'containers','max_containers']].map(([label,uk,lk])=>{const lim=(s.limits||{})[lk];const used=uiNum(u[uk]);return `<div class="sub-acc-res" data-count-limit="${esc(lk)}"><span>${esc(label)}</span><div>${lim===null||lim===undefined?'':`<div class="usage"><div class="usage-track"><span class="usage-fill ${used>=uiNum(lim)?'bad':used>=uiNum(lim)*0.8?'warn':''}" data-pct="${esc(String(uiNum(lim)>0?Math.min(100,Math.round(used/uiNum(lim)*100)):used>0?100:0))}"></span></div></div>`}<span>${esc(t('{kullanilan} kullanılan {sinir}',{kullanilan:uiFmtCount(used),sinir:uiCountLimit(lim)}))}</span></div></div>`}),`<div class="sub-acc-res"><span>${esc(t('Site başına veritabanı'))}</span><div><span>${esc(t('en çok 3'))}</span></div></div>`,`<div class="sub-acc-res"><span>${esc(t('Giden posta'))}</span><div><span>${esc(t('site 100/saat'))} · ${esc(t('hesap 200/saat'))}</span></div></div>`].join('');
 return head+tabs+`<p class="muted">${esc(t('Bu abonelik için kaynak kullanımı özeti.'))}</p><div class="sub-acc-cols"><div>${left}</div><div>${right}</div></div><div id="sub-addons-host"></div><p class="footnote">${esc(t('Gösterilen sınırlar etkin sınırlardır (plan + abonelik ayarı + ek paketler). Limitler abonelik anlık görüntüsüdür; plan değişikliği mevcut aboneliği kendiliğinden değiştirmez. “Planı eşitle” ile farkı uygulayın.'))}</p>`;
}
/* 3c: Plesk "Posta" tab with sub-tabs, fed by GET /subscriptions/{id}/mail. */
const UI_SUB_MAIL_TABS=[['addresses',N_('E-posta Adresleri')],['settings',N_('Posta Ayarları')],['outgoing',N_('Giden Posta Kontrolü')]];
async function uiLoadSubMail(id){
 if(subMailLoading===id)return;subMailLoading=id;
 const r=await uiGetCurrent('/subscriptions/'+encodeURIComponent(id)+'/mail',()=>subDetail===id);
 if(subMailLoading===id)subMailLoading='';
 if(!r)return;
 subMail=r.error?null:r.data;subMailError=r.error||'';subMailFor=id;
 if(subTab==='mail')uiPaintSubDetail();
}
function uiSubMailTab(){
 if(subMailFor!==subDetail){if(subMailLoading!==subDetail)setTimeout(()=>uiLoadSubMail(subDetail),0);return uiSkeleton(3,4)}
 if(subMailError)return `<div class="notice danger"><strong>${esc(t('Posta bilgisi yüklenemedi.'))}</strong><p>${esc(subMailError)}</p></div>`;
 const m=subMail||{domains:[]};
 const bar=`<div class="sub-row-tabs sub-mail-tabs" role="tablist">${UI_SUB_MAIL_TABS.map(([k,l])=>`<button type="button" role="tab" aria-selected="${k===subMailTab?'true':'false'}" class="${k===subMailTab?'active':''}" data-sub-mailtab="${esc(k)}">${esc(t(l))}</button>`).join('')}</div>`;
 let body;
 if(subMailTab==='settings')body=uiSubMailSettings(m);
 else if(subMailTab==='outgoing')body=uiSubMailOutgoing(m);
 else body=uiSubMailAddresses(m);
 return bar+body;
}
function uiSubMailAddresses(m){
 const manage=m.permissions&&m.permissions.manage;
 const mailDomains=m.domains.filter(d=>d.mail_state==='on');
 const rows=[];
 m.domains.forEach(d=>(d.mailboxes||[]).forEach(b=>rows.push([d,b])));
 const add=manage&&mailDomains.length?`<button type="button" class="primary" data-sub-tool="mail" data-sub-tool-domain="${esc(mailDomains[0].id)}">${icon('plus')} ${esc(t('E-posta Adresi Oluşturun'))}</button>`:'';
 const intro='<p class="muted sub-mail-intro">'+esc(t('Bu abonelikteki alan adlarının e-posta hesapları. Her hesap için posta kutusu, yönlendirme, otomatik yanıt ve spam ayarları alan adının Posta sekmesinden yönetilir.'))+'</p>';
 if(!rows.length)return intro+uiEmpty(t('E-posta adresi yok'),mailDomains.length?t('Henüz posta kutusu oluşturulmamış.'):t('Bu abonelikte posta açık alan adı yok; Posta Ayarları sekmesinden açabilirsiniz.'),add);
 const table=KatmanTable.html({id:'sub-mailboxes-'+subDetail,rows,caption:N_('E-posta adresleri'),search:{placeholder:N_('E-posta adresi ara')},
  onPaint:el=>uiBindSubTools(el),
  columns:[
   {key:'email',label:N_('E-posta adresi'),value:([d,b])=>b.email,render:([d,b])=>'<button type="button" class="linkish" data-sub-tool="mail" data-sub-tool-domain="'+esc(d.id)+'">'+esc(b.email)+'</button>'+(b.active?'':' '+uiPill(t('Kapalı'),'warn'))+(b.forwards_to||[]).map(x=>'<div class="sub-mail-fw">'+icon('arrow')+' '+esc(x)+'</div>').join('')},
   {key:'used',label:N_('Kullanım'),type:'number',searchable:false,className:'cell-usage',value:([d,b])=>b.used_mb,render:([d,b])=>'<div class="sub-mail-use"><small>'+uiRich(t('{kullanilan} kullanılan {sinir}'),{kullanilan:b.used_mb===null||b.used_mb===undefined?'—':esc(uiBytes(b.used_mb)),sinir:esc(uiBytes(b.quota_mb))})+'</small>'+uiBar(uiNum(b.used_mb),b.quota_mb)+'</div>'},
   {key:'last_login_at',label:N_('Son giriş'),type:'date',searchable:false,value:([d,b])=>b.last_login_at,render:([d,b])=>esc(b.last_login_at?date(b.last_login_at):'—')},
   {key:'',label:'',className:'sub-mail-actions',mobileLabel:N_('İşlemler'),render:([d,b])=>'<button type="button" class="linkish" data-sub-mail-client="'+esc(b.email)+'">'+esc(t('Posta istemci kurulumu'))+'</button>'+(d.webmail?'<a class="linkish" href="'+esc(d.webmail.url)+'" target="_blank" rel="noopener noreferrer">Webmail</a>':'')+'<button type="button" class="linkish" data-sub-tool="mail" data-sub-tool-domain="'+esc(d.id)+'">'+esc(t('Yönet'))+'</button>'}
  ]});
 return `${intro}<div class="cu-tab-head"><p class="muted">${esc(t('Toplam {n} öğe',{n:uiFmtCount(rows.length)}))}</p>${add}</div>${table}`;
}
function uiSubMailSettings(m){
 const manage=m.permissions&&m.permissions.manage;
 const state={on:[t('Açık'),''],off:[t('Kapalı'),'warn'],none:[t('Yapılandırılmamış'),'muted'],alias:[t('Takma ad (posta yok)'),'muted']};
 const tr=m.domains.map(d=>{
  const st=state[d.mail_state]||state.none;
  const toggle=manage&&d.kind!=='alias'?(d.mail_state==='on'?`<button type="button" class="quiet" data-sub-mail-toggle="disable" data-domain="${esc(d.id)}" data-host="${esc(d.hostname)}">${esc(t('Kapat'))}</button>`:`<button type="button" class="quiet" data-sub-mail-toggle="enable" data-domain="${esc(d.id)}" data-host="${esc(d.hostname)}">${esc(t('Aç'))}</button>`):'';
  const web=d.webmail?`<a class="linkish" href="${esc(d.webmail.url)}" target="_blank" rel="noopener noreferrer">${esc(d.webmail.engine==='snappymail'?'SnappyMail':'Roundcube')}</a>`:t('Hiçbiri');
  return `<tr><td>${d.kind!=='alias'?`<button type="button" class="linkish" data-sub-tool="mail" data-sub-tool-domain="${esc(d.id)}">${esc(d.hostname)}</button>`:esc(d.hostname)}</td><td>${uiPill(st[0],st[1])}</td><td>${web}</td><td>${d.mail_state==='on'?esc(t('Reddet')):'—'}</td><td class="sub-mail-actions">${toggle}</td></tr>`;
 }).join('');
 return `<p class="muted sub-mail-intro">${esc(t('Alan adlarının posta servisi ayarları. Kapatılan alan adı yeni posta kabul etmez; posta kutuları silinmez.'))}</p><div class="tablewrap"><table><thead><tr><th>${esc(t('Alan adı'))}</th><th>${esc(t('Posta servisi'))}</th><th>Webmail</th><th>${esc(t('Varolmayan kullanıcılara gelen posta'))}</th><th></th></tr></thead><tbody>${tr}</tbody></table></div><p class="footnote">${esc(t('Varolmayan adreslere gelen posta her zaman SMTP aşamasında reddedilir (geri dönen ileti üretilmez, sunucu itibarını korur). Tümünü yakala (catch-all) bilerek sunulmuyor.'))}</p>`;
}
function uiSubMailOutgoing(m){
 const o=m.outgoing||{};
 if(!o.available)return uiEmpty(t('Giden posta bilgisi yok'),t('Giden posta sınırlayıcısının durumu okunamadı.'),'');
 const admin=me.role==='superadmin',staff=me.role!=='customer';
 const q=o.quarantine||{};const held=Object.keys(q);
 const kv=(k,v)=>`<div class="detail-item"><small>${esc(k)}</small><strong>${v}</strong></div>`;
 const fmt=v=>v===null||v===undefined?'—':esc(uiFmtCount(v));
 const own=o.subscription_per_hour;
 const siteRate=own?uiRich(t('{n} / saat'),{n:fmt(own)})+' <small class="muted">'+esc(t('(bu aboneliğe özel)'))+'</small>':uiRich(t('{n} / saat'),{n:fmt(o.per_hour)})+' <small class="muted">'+esc(t('(sunucu varsayılanı)'))+'</small>';
 const edit=admin?`<form class="sub-limit-form" data-mail-limit-form><label>${esc(t('Bu aboneliğin siteleri için saatlik sınır'))} <input type="number" name="per_hour" min="1" max="100000" value="${esc(own?String(own):'')}" placeholder="${esc(t('{n} (varsayılan)',{n:String(o.per_hour||100)}))}"></label><button type="submit" class="quiet">${esc(t('Kaydet'))}</button>${own?'<button type="button" class="linkish" data-mail-limit-reset>'+esc(t('Varsayılana dön'))+'</button>':''}</form>`:'';
 const qrows=held.length?`<div class="notice danger"><strong>${esc(t('Karantinada ileti var.'))}</strong><p>${esc(t('Sınırı aşan iletiler gönderilmedi ve bekletiliyor.'))}${esc(staff?' '+t('İnceleyip serbest bırakabilir (yeniden sınırdan geçerek gönderilir) ya da silebilirsiniz.'):' '+t('Hizmet sağlayıcınız inceleyecek.'))}</p></div><div class="tablewrap"><table><thead><tr><th>${esc(t('Site kullanıcısı'))}</th><th>${esc(t('İleti'))}</th><th>${esc(t('En eski'))}</th><th></th></tr></thead><tbody>${held.map(u=>`<tr><td><code>${esc(u)}</code></td><td>${esc(uiFmtCount(q[u].count))}</td><td>${esc(q[u].oldest?date(new Date(q[u].oldest*1000).toISOString()):'—')}</td><td class="km-cell">${staff?KatmanMenu.trigger(t('{ad} işlemleri',{ad:u}),` data-mail-qmenu="${esc(u)}"`):''}</td></tr>`).join('')}</tbody></table></div>`:'<p class="muted">'+esc(t('Bu aboneliğin sitelerinden karantinaya alınmış ileti yok.'))+'</p>';
 return `<p class="muted sub-mail-intro">${esc(t('Ele geçirilmiş bir site genellikle önce spam gönderir ve sunucunun IP itibarını yakar. Bu yüzden her sitenin ve her posta hesabının saatlik gönderimi sınırlıdır; sınırı aşan ileti kaybolmaz, karantinada bekler.'))}</p><div class="detail-grid">${kv(t('Durum'),o.enabled?uiPill(t('Etkin'),''):uiPill(t('Kapalı'),'warn'))}${kv(t('Site betikleri (PHP mail())'),siteRate)}${kv(t('Ani gönderim payı'),fmt(own||o.burst))}${kv(t('Posta hesapları (SMTP girişli)'),t('{n} / saat',{n:fmt(o.sasl_per_hour)}))}</div>${edit}<h3 class="sub-mail-h">${esc(t('Karantina'))}</h3>${qrows}<p class="footnote">${esc(t('Posta hesabı (SMTP) sınırı sunucu genelidir.'))}</p>`;
}
function uiSubMailClient(email){
 const c=(subMail&&subMail.client)||{};
 const name=email.slice(email.lastIndexOf('@')+1),dom=(subMail&&subMail.domains||[]).find(d=>d.hostname===name)||{};
 const host=dom.client_host||c.host||'—',auto=(dom.own_names||[]).some(n=>n.startsWith('autoconfig.'));
 const profile='/mail-setup/apple?email='+encodeURIComponent(email);
 const row=(k,v)=>`<div class="detail-item"><small>${esc(k)}</small><strong>${v}</strong></div>`;
 uiOpenModal({eyebrow:t('POSTA İSTEMCİ KURULUMU'),title:email,body:`<p class="muted">${esc(t('Outlook, Thunderbird, Apple Mail veya telefon posta uygulamasında bu ayarları kullanın. Şifre, posta kutusunun şifresidir.'))}</p><div class="detail-grid">${row(t('Kullanıcı adı'),'<code>'+esc(email)+'</code>')}${row(t('Gelen posta (IMAP)'),'<code>'+esc(host)+'</code> · port '+esc(String(c.imap_port||993))+' · SSL/TLS')}${row(t('Gelen posta (POP3)'),'<code>'+esc(host)+'</code> · port '+esc(String(c.pop3_port||995))+' · SSL/TLS'+' <small class="muted">'+esc(t('veya {port} · STARTTLS',{port:String(c.pop3_starttls_port||110)}))+'</small>')}${row(t('Giden posta (SMTP)'),'<code>'+esc(host)+'</code> · port '+esc(String(c.smtp_port||587))+' · STARTTLS')}${row(t('Alternatif SMTP'),'port '+esc(String(c.smtps_port||465))+' · SSL/TLS')}${row(t('Kimlik doğrulama'),t('Normal şifre (giden sunucu da kimlik ister)'))}</div>${auto?'<p class="muted">'+esc(t('Outlook ve Thunderbird bu ayarları kendiliğinden bulur; adresi ve şifreyi yazmak yeter.'))+'</p>':''}<p class="muted">${uiRich(t('iPhone, iPad ve Mac için {baglanti}: dosyayı o cihazda açın, yalnız şifre sorulur.'),{baglanti:'<a href="'+esc(profile)+'" download>'+esc(t('hazır kurulum dosyası'))+'</a>'})}</p><p class="footnote">${esc(t('IMAP önerilir: klasörler ve okundu bilgisi tüm cihazlarda eşitlenir. POP3 iletileri tek cihaza indirir.'))}</p>`,footer:'<button type="button" class="primary" data-modal-action="close">'+esc(t('Tamam'))+'</button>',onAction:()=>uiCloseModal()});
}
/* 3d: Plesk-style database rows, fed by GET /subscriptions/{id}/databases.
   Stats load when a row opens; secrets appear once, in a modal, never in state. */
async function uiLoadSubDbs(id){
 if(subDbsLoading===id)return;subDbsLoading=id;
 const r=await uiGetCurrent('/subscriptions/'+encodeURIComponent(id)+'/databases',()=>subDetail===id);
 if(subDbsLoading===id)subDbsLoading='';
 if(!r)return;
 subDbs=r.error?null:r.data;subDbsError=r.error||'';subDbsFor=id;
 if(subTab==='databases')uiPaintSubDetail();
}
function uiSubDbRow(d){
 return (subDbs&&subDbs.databases||[]).find(x=>x.id===d)||null;
}
async function uiSubDbLoadStats(d){
 const row=uiSubDbRow(d);if(!row||row.status!=='ready')return;
 subDbStats[d]={loading:true};
 try{subDbStats[d]={data:await api('/sites/'+encodeURIComponent(row.site_id)+'/databases/'+encodeURIComponent(d)+'/stats')}}catch(e){subDbStats[d]={error:e.message}}
 if(tab==='subscriptions'&&subTab==='databases')uiPaintSubDetail();
}
/* Zamanlanmış Görevler: GET /subscriptions/{id}/cron (cron_api.py). */
const UI_CRON_PRESETS=[['*/5 * * * *',N_('Her 5 dakikada')],['*/15 * * * *',N_('Her 15 dakikada')],['@hourly',N_('Saatte bir')],['0 3 * * *',N_('Her gün 03:00')],['0 4 * * 0',N_('Her pazar 04:00')],['@monthly',N_('Ayda bir')],['custom',N_('Özel (cron ifadesi)')]];
function uiCronHuman(x){const p=UI_CRON_PRESETS.find(p=>p[0]===x);return p?t(p[1]):x}
async function uiLoadSubCron(id){
 if(subCronLoading===id)return;subCronLoading=id;
 const r=await uiGetCurrent('/subscriptions/'+encodeURIComponent(id)+'/cron',()=>subDetail===id);
 if(subCronLoading===id)subCronLoading='';
 if(!r)return;
 subCron=r.error?null:r.data;subCronError=r.error||'';subCronFor=id;
 if(subTab==='cron')uiPaintSubDetail();
}
function uiBindCronMenu(root){KatmanMenu.bind(root,'[data-cron-menu]',b=>[{label:t('Şimdi çalıştır'),onSelect:()=>uiCronAction('run',b.dataset.cronMenu)},{label:b.dataset.on==='1'?t('Kapat'):t('Aç'),onSelect:()=>uiCronAction('toggle',b.dataset.cronMenu)},{separator:true},{label:t('Sil'),danger:true,onSelect:()=>uiCronAction('delete',b.dataset.cronMenu)}])}
function uiSubCronTab(){
 if(subCronFor!==subDetail){if(subCronLoading!==subDetail)setTimeout(()=>uiLoadSubCron(subDetail),0);return uiSkeleton(3,4)}
 if(subCronError)return `<div class="notice danger"><strong>${esc(t('Görevler yüklenemedi.'))}</strong><p>${esc(subCronError)}</p></div>`;
 const jobs=subCron.jobs||[],sites=subCron.sites||[];
 const host=id=>{const st=sites.find(x=>x.site_id===id);return st&&st.hosts[0]||'—'};
 const add=sites.some(x=>x.hosts.length)?`<button type="button" class="primary" data-cron-new>${icon('plus')} ${esc(t('Görev Ekle'))}</button>`:'';
 const intro=`<p class="muted sub-mail-intro">${uiRich(t('PHP sitelerinde görev ya sitenizin bir adresini (ör. {yol}) çağırır ya da docroot\'taki bir PHP betiğini site kullanıcısıyla ve sitenin PHP kısıtlarıyla çalıştırır. Node.js, Python ve .NET sitelerinde komut proje klasöründe çalışır. Sunucuda serbest kabuk komutu çalıştırılmaz.'),{yol:`<code>/wp-cron.php</code>`})}</p>`;
 const head=`<div class="cu-tab-head"><p class="muted">${esc(t('Toplam {n} görev',{n:uiFmtCount(jobs.length)}))}</p>${add}</div>`;
 if(!jobs.length)return intro+head+uiEmpty(t('Görev yok'),t('Henüz zamanlanmış görev eklenmemiş.'),'');
 const tone={ok:'',failed:'bad',timeout:'bad',skipped:'muted',running:'warn'};
 const label={ok:t('Başarılı'),failed:t('Başarısız'),timeout:t('Zaman aşımı'),skipped:t('Atlandı'),running:t('Çalışıyor')};
 const what=j=>j.description||({url:t('URL çağır'),php:t('PHP betiği'),command:t('Komut')}[j.kind]||j.kind);
 const table=KatmanTable.html({id:'cron-'+subDetail,rows:jobs,caption:N_('Zamanlanmış görevler'),search:{placeholder:N_('Görev, hedef veya site ara')},
  searchText:j=>[j.kind==='url'?'https://'+j.host+j.target:j.target,host(j.site_id)].join(' '),
  onPaint:el=>uiBindCronMenu(el),
  columns:[
   {key:'description',label:N_('Görev'),value:what,render:j=>'<strong>'+esc(what(j))+'</strong><br><code class="cron-target">'+esc(j.kind==='url'?'https://'+j.host+j.target:j.kind==='php'?'php '+j.host+'/'+j.target:j.target)+'</code>'},
   {key:'schedule',label:N_('Zamanlama'),render:j=>esc(uiCronHuman(j.schedule))+'<br><small class="muted"><code>'+esc(j.schedule)+'</code></small>'},
   {key:'site',label:N_('Site'),value:j=>host(j.site_id)},
   {key:'last_run_at',label:N_('Son çalışma'),type:'date',searchable:false,render:j=>(j.last_status?uiPill(label[j.last_status]||j.last_status,tone[j.last_status]||''):'<span class="muted">'+esc(t('Hiç çalışmadı'))+'</span>')+(j.last_run_at?'<br><small class="muted">'+esc(date(j.last_run_at))+(j.last_duration_ms!=null?' · '+esc(uiFmtCount(j.last_duration_ms))+' ms':'')+'</small>':'')+(j.last_output?'<details class="cron-out"><summary>'+esc(t('Çıktı'))+'</summary><pre>'+esc(j.last_output)+'</pre></details>':'')},
   {key:'enabled',label:N_('Durum'),searchable:false,value:j=>j.enabled?1:0,type:'number',render:j=>j.enabled?uiPill(t('Açık'),''):uiPill(t('Kapalı'),'muted')},
   {key:'',label:'',className:'km-cell',mobileLabel:N_('İşlemler'),render:j=>KatmanMenu.trigger(t('Cron işlemleri'),' data-cron-menu="'+esc(j.id)+'" data-on="'+(j.enabled?'1':'0')+'"')}
  ]});
 return intro+head+`${table}<p class="footnote">${esc(t('URL görevleri en çok 5 dakika, komutlar en çok 1 saat çalışır. Aynı görev üst üste binmez.'))}</p>`;
}
function uiCronNew(){
 const sites=(subCron&&subCron.sites||[]).filter(x=>x.hosts.length);if(!sites.length)return;
 const siteOpts=sites.map(x=>[x.site_id,x.hosts[0]+' · '+(UI_RUNTIME_LABEL[x.kind]||x.kind)]);
 const render=(st)=>{
  const site=sites.find(x=>x.site_id===st.site_id)||sites[0];
  const kinds=site.commands?uiField(t('Görev türü'),uiSelect('kind',[['url',t('URL çağır')],['command',t('Komut')]],st.kind,'')):site.php_cli?uiField(t('Görev türü'),uiSelect('kind',[['url',t('URL çağır')],['php',t('PHP betiği (komut satırı)')]],st.kind,'')):'';
  const target=st.kind==='php'&&site.php_cli?uiField(t('Alan adı'),uiSelect('host',site.hosts.map(h=>[h,h]),st.host||site.hosts[0],''))+uiField(t('Betik'),'<input name="target" maxlength="300" placeholder="'+esc(t('wp-cron.php veya artisan-schedule.php'))+'" value="'+esc(st.target||'')+'" autocomplete="off" spellcheck="false">',t("Docroot'a göre yol. Site kullanıcısıyla, sitenin PHP kısıtlarıyla (open_basedir, disable_functions) en çok 5 dakika çalışır.")):st.kind==='command'&&site.commands?uiField(t('Komut'),'<input name="target" maxlength="1000" placeholder="node scripts/temizlik.js" value="'+esc(st.target||'')+'" autocomplete="off" spellcheck="false">',t('Proje klasöründe, sitenin kendi kullanıcısı ve uygulamanın ortam değişkenleriyle çalışır.')):uiField(t('Alan adı'),uiSelect('host',site.hosts.map(h=>[h,h]),st.host||site.hosts[0],''))+uiField(t('Yol'),'<input name="target" maxlength="500" placeholder="/wp-cron.php?doing_wp_cron" value="'+esc(st.target||'')+'" autocomplete="off" spellcheck="false">',t("'/' ile başlar; site bu adresi ziyaretçi gibi çağırır."));
  const preset=UI_CRON_PRESETS.some(p=>p[0]===st.schedule)?st.schedule:'custom';
  return `<form data-modal-form class="wizard-grid">${uiField(t('Site'),uiSelect('site_id',siteOpts,site.site_id,''))}${kinds}${target}${uiField(t('Zamanlama'),uiSelect('preset',UI_CRON_PRESETS.map(p=>[p[0],t(p[1])]),preset,''))}${preset==='custom'?uiField(t('Cron ifadesi'),'<input name="schedule" maxlength="100" placeholder="*/10 * * * *" value="'+esc(st.schedule==='custom'?'':st.schedule)+'" spellcheck="false">',t('dakika saat gün ay haftanın-günü')):''}${uiField(t('Açıklama'),'<input name="description" maxlength="200" value="'+esc(st.description||'')+'" placeholder="'+esc(t('İsteğe bağlı'))+'">')}</form><p class="form-error" role="alert" hidden></p>`;
 };
 let st={site_id:sites[0].site_id,kind:'url',schedule:'*/15 * * * *'};
 const read=host=>{const f=n=>host.querySelector('[name="'+n+'"]');const out=Object.assign({},st);['site_id','kind','host','target','description'].forEach(n=>{if(f(n))out[n]=f(n).value.trim()});const p=f('preset');if(p)out.schedule=p.value==='custom'?(f('schedule')?f('schedule').value.trim():'custom'):p.value;return out};
 const open=()=>{uiOpenModal({eyebrow:t('ZAMANLANMIŞ GÖREV'),title:t('Görev ekle'),body:render(st),footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="save">'+esc(t('Kaydet'))+'</button>',onAction:async(action,host,btn)=>{
   if(action==='cancel'){uiCloseModal();return}
   st=read(host);
   if(!st.target){uiFormError(host,st.kind==='command'?t('Komut girin.'):t('Yol girin.'));return}
   btn.disabled=true;
   try{await api('/sites/'+encodeURIComponent(st.site_id)+'/cron','POST',{kind:st.kind,schedule:st.schedule,host:st.kind!=='command'?st.host:null,target:st.target,description:st.description||null});uiCloseModal();tell(t('Görev eklendi.'));subCronFor=null;uiPaintSubDetail()}catch(e){uiFormError(host,e.message);btn.disabled=false}
  }});
  const root=document.querySelector('#modal-root');
  root.querySelectorAll('select[name="site_id"],select[name="kind"],select[name="preset"]').forEach(el=>el.onchange=()=>{st=read(root);if(el.name==='site_id'){st.kind='url';st.host=null;st.target=''}if(el.name==='kind')st.target='';if(el.name==='preset'&&el.value==='custom')st.schedule='custom';open()});
 };
 open();
}
async function uiCronAction(act,id){
 const j=(subCron&&subCron.jobs||[]).find(x=>x.id===id);if(!j)return;
 try{
  if(act==='run'){await api('/cron/'+encodeURIComponent(id)+'/run','POST');tell(t('Görev başlatıldı; sonuç birkaç saniye içinde görünür.'));setTimeout(()=>{if(tab==='subscriptions'&&subTab==='cron'){subCronFor=null;uiPaintSubDetail()}},5000)}
  else if(act==='toggle'){await api('/cron/'+encodeURIComponent(id),'PATCH',{enabled:!j.enabled});tell(j.enabled?t('Görev kapatıldı.'):t('Görev açıldı.'))}
  else if(act==='delete'){if(!await uiConfirm({body:N_('Görev silinsin mi?'),danger:true}))return;await api('/cron/'+encodeURIComponent(id),'DELETE');tell(t('Görev silindi.'))}
 }catch(e){tell(e.message,true)}
 subCronFor=null;uiPaintSubDetail();
}
function uiSubDatabasesTab(s){
 if(subDbsFor!==subDetail){if(subDbsLoading!==subDetail)setTimeout(()=>uiLoadSubDbs(subDetail),0);return uiSkeleton(3,4)}
 if(subDbsError)return `<div class="notice danger"><strong>${esc(t('Veritabanları yüklenemedi.'))}</strong><p>${esc(subDbsError)}</p></div>`;
 const list=subDbs.databases||[],sites=(subDbs.sites||[]).filter(x=>x.capable);
 const free=sites.filter(x=>x.used<x.limit);
 const add=free.length?`<button type="button" class="primary" data-sub-db-new>${icon('plus')} ${esc(t('Veritabanı Ekle'))}</button>`:'';
 const head=`<div class="cu-tab-head"><p class="muted">${esc(t('Toplam {n} öğe',{n:uiFmtCount(list.length)}))} · ${esc(t('plan limiti {n} veritabanı (abonelik toplamı)',{n:uiFmtCount(sites[0]?sites[0].limit:3)}))}</p>${add}</div>`;
 if(!list.length)return head+uiEmpty(t('Veritabanı yok'),t('Bu aboneliğin sitelerinde henüz veritabanı yok.'),'');
 const rows=list.map(d=>{
  const open=Boolean(subDbOpen[d.id]);
  const st=subDbStats[d.id]||{};
  const ready=d.status==='ready';
  const statusPill=ready?'':' '+uiPill({provisioning:t('Oluşturuluyor'),deleting:t('Siliniyor'),rotating:t('Şifre yenileniyor'),failed:t('Hata')}[d.status]||d.status,d.status==='failed'?'bad':'warn');
  let body='';
  if(open){
   const tool=(act,ic,label,hint)=>`<button type="button" class="sub-tool" data-sub-db-act="${esc(act)}" data-db="${esc(d.id)}" ${ready?'':'disabled'}><span class="sub-tool-icon">${icon(ic)}</span><span><strong>${esc(label)}</strong>${hint?`<small>${esc(hint)}</small>`:''}</span></button>`;
   const chk=subDbCheck[d.id];
   const chkHtml=chk?(chk.loading?'<p class="muted">'+esc(t('Denetleniyor…'))+'</p>':chk.error?`<div class="notice danger"><p>${esc(chk.error)}</p></div>`:`<div class="notice ${chk.data.issues.length?'danger':''}"><strong>${esc(t('Denetim: {n} / {toplam} tablo sağlam.',{n:uiFmtCount(chk.data.ok),toplam:uiFmtCount(chk.data.tables)}))}</strong>${chk.data.issues.length?'<ul>'+chk.data.issues.map(i=>`<li><code>${esc(i.table)}</code> ${esc(i.detail)}</li>`).join('')+'</ul>':'<p>'+esc(t('Sorun bulunmadı; gerekiyorsa onarım otomatik denendi.'))+'</p>'}</div>`):'';
   const stats=st.loading?'…':st.error?'—':st.data?null:'…';
   body=`<div class="sub-dom-body"><div class="sub-tool-grid">${tool('web','database','phpMyAdmin',t('Web arayüzü · 2 saatlik oturum'))}${tool('info','server',t('Bağlantı bilgisi'),t('Host, kullanıcı, port'))}${tool('remote','link',t('Uzaktan erişim'),d.remote?t('Açık · {n} izinli adres',{n:uiFmtCount(d.remote_hosts)}):t('Kapalı · DBeaver, HeidiSQL'))}${tool('export','backups',t('Dökümü dışarı aktar'),t('.sql.gz indir'))}${tool('import','cloud',t('Dökümü içeri aktar'),t('.sql / .sql.gz yükle'))}${tool('check','waf',t('Denetle ve onar'),'mariadb-check')}${tool('rotate','lock',t('Şifreyi yenile'),t('Yeni şifre bir kez gösterilir'))}${tool('delete','close',t('Veritabanını sil'),t('Geri alınamaz'))}</div>${chkHtml}<div class="sub-foot"><span>${uiRich(t('Host {host} ({motor})'),{host:`<strong>${esc(d.host)}:${esc(String(d.port))}</strong>`,motor:esc(d.engine)})}</span><span>${uiRich(t('Kullanıcı {kullanici}'),{kullanici:`<code>${esc(d.username)}</code>`})}</span><span>${uiRich(t('Tablolar {n}'),{n:`<strong>${esc(stats===null?uiFmtCount(st.data.tables):stats)}</strong>`})}</span><span>${uiRich(t('Boyut {miktar}'),{miktar:`<strong>${esc(stats===null?uiSubFmtBytes(st.data.size_bytes):stats)}</strong>`})}</span></div>${d.last_error?`<p class="form-error">${esc(d.last_error)}</p>`:''}</div>`;
  }
  return `<div class="sub-dom ${open?'open':''}"><div class="sub-db-row" data-sub-db-row="${esc(d.id)}"><button type="button" class="sub-chev" aria-expanded="${open?'true':'false'}" aria-label="${esc(open?t('{ad} araçlarını gizle',{ad:d.name}):t('{ad} araçlarını göster',{ad:d.name}))}">${icon('chevron')}</button><div class="sub-dom-name"><strong>${icon('database')} ${esc(d.name)}</strong><small>${esc(d.engine)}</small></div><div class="muted">${esc(t('{host} ile ilgili',{host:d.hostname||'—'}))}${statusPill}</div><div class="sub-dom-quick"><button type="button" class="sub-quick" data-sub-db-act="web" data-db="${esc(d.id)}" title="phpMyAdmin" aria-label="${esc(t('{ad} phpMyAdmin\'de aç',{ad:d.name}))}" ${ready?'':'disabled'}>${icon('database')}</button><button type="button" class="sub-quick" data-sub-db-act="export" data-db="${esc(d.id)}" title="${esc(t('Dökümü dışarı aktar'))}" aria-label="${esc(t('{ad} dökümünü indir',{ad:d.name}))}" ${ready?'':'disabled'}>${icon('backups')}</button><button type="button" class="sub-quick" data-sub-db-act="delete" data-db="${esc(d.id)}" title="${esc(t('Sil'))}" aria-label="${esc(t('{ad} sil',{ad:d.name}))}">${icon('close')}</button></div></div>${body}</div>`;
 }).join('');
 return `${head}<div class="sub-db-head"><span></span><span>${esc(t('Veritabanı'))}</span><span>${esc(t('İlişkili'))}</span><span></span></div>${rows}`;
}
function uiSubDbSecret(title,info,password){
 uiOpenModal({eyebrow:t('VERİTABANI'),title,body:`<div class="notice"><strong>${esc(t('Şifre yalnızca şimdi gösteriliyor.'))}</strong><p>${esc(t('Kopyalayıp güvenli bir yere kaydedin; panel bu şifreyi saklamaz. Gerekirse sonra “Şifreyi yenile” ile yenisi oluşturulur.'))}</p></div><div class="detail-grid">${info}<div class="detail-item"><small>${esc(t('Şifre'))}</small><strong><code class="sub-db-secret">${esc(password)}</code></strong></div></div>`,footer:'<button type="button" class="quiet" data-modal-action="copy">'+esc(t('Şifreyi kopyala'))+'</button><button type="button" class="primary" data-modal-action="close">'+esc(t('Kaydettim, kapat'))+'</button>',onAction:async(action)=>{if(action==='copy'){try{await navigator.clipboard.writeText(password);tell(t('Şifre panoya kopyalandı.'))}catch(e){tell(t('Kopyalanamadı; elle seçip kopyalayın.'),true)}return}uiCloseModal()}});
}
async function uiSubDbAction(act,id,btn){
 const d=uiSubDbRow(id);if(!d)return;
 const base='/sites/'+encodeURIComponent(d.site_id)+'/databases/'+encodeURIComponent(id);
 const kv=(k,v)=>`<div class="detail-item"><small>${esc(k)}</small><strong>${v}</strong></div>`;
 if(act==='info'){
  uiOpenModal({eyebrow:t('BAĞLANTI BİLGİSİ'),title:d.name,body:`<div class="detail-grid">${kv(t('Sunucu (host)'),'<code>'+esc(d.host)+'</code>')}${kv('Port',esc(String(d.port)))}${kv(t('Veritabanı'),'<code>'+esc(d.name)+'</code>')}${kv(t('Kullanıcı'),'<code>'+esc(d.username)+'</code>')}${kv(t('Motor'),esc(d.engine))}${kv(t('Bağlantı'),esc(d.connection))}</div><p class="footnote">${esc(t('Şifre panelde saklanmaz; bilmiyorsanız “Şifreyi yenile” kullanın.'))} ${esc(['node','python','dotnet'].includes(d.kind)?t('Uygulamada adres olarak 127.0.0.1 yazın. Bilgileri uygulamanın Ortam değişkenleri bölümüne ekleyin.'):t('PHP uygulaması için host olarak localhost yazın.'))}</p>`,footer:'<button type="button" class="primary" data-modal-action="close">'+esc(t('Tamam'))+'</button>',onAction:()=>uiCloseModal()});
  return;
 }
 if(act==='remote'){KatmanDbRemote.open(d,r=>{d.remote=r.enabled;d.remote_hosts=r.hosts.length;uiPaintSubDetail()});return}
 if(act==='import'){
  uiOpenModal({eyebrow:t('DÖKÜMÜ İÇERİ AKTAR'),title:d.name,body:`<form data-modal-form class="wizard-grid">${uiField(t('Döküm dosyası'),'<input type="file" name="dump" accept=".sql,.gz,application/sql,application/gzip" required>',t('.sql veya .sql.gz, en çok 256 MB (açılmış hali en çok 2 GB).'))}</form><ul class="imp-list"><li>${esc(t('Aynı adlı tablolar dökümdeki haliyle değiştirilir; önce “Dökümü dışarı aktar” ile yedek almanız önerilir.'))}</li><li>${esc(t('Döküm yalnız bu veritabanına yetkili geçici bir hesapla yüklenir; CREATE DATABASE, USE ve DEFINER satırları atlanır.'))}</li></ul><p class="form-error" role="alert" hidden></p>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="go">'+esc(t('İçe aktar'))+'</button>',onAction:async(action,host,b2)=>{
   if(action!=='go'){uiCloseModal();return}
   const f=host.querySelector('[name="dump"]').files[0];
   if(!f){uiFormError(host,t('Bir dosya seçin.'));return}
   if(f.size>256*1024*1024){uiFormError(host,t('Dosya en çok 256 MB olabilir; .sql.gz deneyin.'));return}
   b2.disabled=true;b2.textContent=t('Yükleniyor…');
   try{const fd=new FormData();fd.append('file',f,f.name);const r=await fetch(base+'/import',{method:'POST',credentials:'same-origin',headers:{'X-CSRF-Token':csrf},body:fd});const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(typeof j.detail==='string'?j.detail:dbMessage(j.detail,r.status));uiCloseModal();tell(t('{ad}: içe aktarıldı ({n} tablo, {boyut}).',{ad:d.name,n:uiFmtCount(j.tables),boyut:uiSubFmtBytes(j.size_bytes)}));delete subDbStats[id];uiSubDbLoadStats(id)}catch(e){uiFormError(host,e.message);b2.disabled=false;b2.textContent=t('İçe aktar')}
  }});
  return;
 }
 if(act==='web'){
  // Open the tab inside the click (popup blockers), then point it at the
  // one-time phpMyAdmin sign-on link (/dbadmin/ on the panel's own address).
  const w=window.open('about:blank','_blank');
  if(btn)btn.disabled=true;
  try{
   const r=await api(base+'/web-session','POST');
   if(w){w.opener=null;w.location.href=new URL(r.url,location.origin).href}else tell(t('Tarayıcı yeni sekmeyi engelledi; bu site için açılır pencerelere izin verin.'),true);
  }catch(e){if(w)w.close();tell(e.message,true)}
  if(btn)btn.disabled=false;return;
 }
 if(act==='check'){
  subDbCheck[id]={loading:true};uiPaintSubDetail();
  try{subDbCheck[id]={data:await api(base+'/check','POST')}}catch(e){subDbCheck[id]={error:e.message}}
  uiPaintSubDetail();return;
 }
 if(act==='export'){
  if(btn)btn.disabled=true;tell(t('{ad} dökümü hazırlanıyor…',{ad:d.name}));
  try{
   const r=await fetch(base+'/export',{credentials:'same-origin'});
   if(!r.ok){const j=await r.json().catch(()=>({}));throw Error(dbMessage(j.detail,r.status))}
   const blob=await r.blob();
   const cd=r.headers.get('content-disposition')||'';const m=/filename="?([^";]+)"?/.exec(cd);
   const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.setAttribute('download',m?m[1]:d.name+'.sql.gz');document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},2000);
   tell(t('{ad} dökümü indirildi ({boyut}).',{ad:d.name,boyut:uiSubFmtBytes(blob.size)}));
  }catch(e){tell(e.message,true)}
  if(btn)btn.disabled=false;return;
 }
 if(act==='rotate'){
  if(!await uiConfirm({title:N_('Şifre yenilensin mi?'),body:t('{ad} için yeni şifre oluşturulsun mu? Eski şifre hemen geçersiz olur; uygulamanın ayarını güncellemeniz gerekir.',{ad:d.name}),confirmLabel:N_('Şifreyi yenile'),danger:true}))return;
  try{const r=await api(base+'/rotate','POST',{request_id:crypto.randomUUID()});uiSubDbSecret(t('Yeni şifre · {ad}',{ad:d.name}),kv(t('Kullanıcı'),'<code>'+esc(d.username)+'</code>'),r.password)}catch(e){tell(e.message,true)}
  subDbsFor=null;setTimeout(()=>{if(tab==='subscriptions'&&subTab==='databases'){subDbsFor=null;uiPaintSubDetail()}},4000);return;
 }
 if(act==='delete'){
  if(!await uiConfirm({title:N_('Veritabanı silinsin mi?'),body:t('{ad} kalıcı olarak silinecek (tablolar ve kullanıcı).',{ad:d.name}),requireText:d.name,requireLabel:N_('Onay için veritabanı adını yazın:'),danger:true}))return;
  const typed=d.name;
  if(typed.trim()!==d.name){tell(t('Ad eşleşmedi; silinmedi.'),true);return}
  try{await fetch(base,{method:'DELETE',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({confirm:d.name,request_id:crypto.randomUUID()})}).then(async r=>{if(!r.ok){const j=await r.json().catch(()=>({}));throw Error(dbMessage(j.detail,r.status))}});tell(t('{ad} siliniyor.',{ad:d.name}))}catch(e){tell(e.message,true)}
  subDbsFor=null;uiPaintSubDetail();setTimeout(()=>{if(tab==='subscriptions'&&subTab==='databases'){subDbsFor=null;uiPaintSubDetail()}},4000);return;
 }
}
function uiSubDbNew(){
 const sites=(subDbs&&subDbs.sites||[]).filter(x=>x.capable&&x.used<x.limit);
 if(!sites.length)return;
 uiOpenModal({eyebrow:t('VERİTABANI EKLE'),title:t('Yeni MariaDB veritabanı'),body:`<form data-modal-form class="wizard-grid">${uiField(t('Site'),uiSelect('site_id',sites.map(x=>[x.site_id,(x.hostname||x.site_id)+' · '+(UI_RUNTIME_LABEL[x.kind]||x.kind)+' ('+x.used+'/'+x.limit+')']),sites[0].site_id,'required'),t('Veritabanı bu siteye bağlanır.'))}</form><p class="muted">${esc(t('Ad ve kullanıcı adı otomatik verilir (db-…, cp-…). Şifre bir kez gösterilir.'))}</p><p class="form-error" role="alert" hidden></p>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="create">'+esc(t('Oluştur'))+'</button>',onAction:async(action,host,btn)=>{
  if(action==='cancel'){uiCloseModal();return}
  const sid=host.querySelector('[name="site_id"]').value;btn.disabled=true;
  try{const r=await api('/sites/'+encodeURIComponent(sid)+'/databases','POST',{request_id:crypto.randomUUID()});uiCloseModal();const kv=(k,v)=>`<div class="detail-item"><small>${esc(k)}</small><strong>${v}</strong></div>`;uiSubDbSecret(t('Veritabanı oluşturuldu'),kv(t('Veritabanı'),'<code>'+esc(r.name)+'</code>')+kv(t('Kullanıcı'),'<code>'+esc(r.username)+'</code>'),r.password)}catch(e){uiFormError(host,e.message);btn.disabled=false;return}
  subDbsFor=null;uiPaintSubDetail();setTimeout(()=>{if(tab==='subscriptions'&&subTab==='databases'){subDbsFor=null;uiPaintSubDetail()}},4000);
 }});
}
function uiSubBackupsTab(){
 const last=uiLastBackup();
 const sites=uiArr(subDomains||(domList||[]).filter(d=>String(d.subscription_id)===String(subDetail)),'domains').filter(d=>d.site_id&&d.kind!=='alias');
 return `${last?`<div class="detail-grid"><div class="detail-item"><small>${esc(t('Son yedek'))}</small><strong>${esc(last.at)}</strong></div><div class="detail-item"><small>${esc(t('Durum'))}</small>${uiStatusPill(last.status)}</div></div>`:''}<p class="footnote">${esc(sites.length?t('Yedek alma, indirme ve geri yükleme site bazında yapılır. Bir site seçin:'):t('Bu abonelikte yedeklenecek site yok.'))}</p><div class="row sub-backup-sites">${sites.map(d=>`<button type="button" class="quiet" data-sub-tool="backups" data-sub-tool-domain="${esc(d.id)}">${icon('backups')} ${esc(d.hostname)}</button>`).join('')}</div>`;
}
function uiSubDetailHtml(){
 const crumbs='<nav class="crumbs"><a href="#subscriptions" data-sub-back>'+esc(t('Abonelikler'))+'</a> ›</nav>';
 if(subDetailError)return `${crumbs}${uiPageHead(t('ABONELİK'),t('Abonelik'),'','')}<div class="notice danger"><strong>${esc(t('Abonelik yüklenemedi.'))}</strong><p>${esc(subDetailError)}</p></div>`;
 if(!subDetailData)return `${crumbs}${uiPageHead(t('ABONELİK'),t('Abonelik'),t('Yükleniyor…'),'')}<section class="panel">${uiSkeleton(5,3)}</section>`;
 const s=subDetailData;const status=uiSubStatus(s);
 if(subTab==='general')subTab='domains';
 if(subTab==='limits')subTab='account';
 if(subDomainsFor!==subDetail&&subDomainsLoading!==subDetail)setTimeout(()=>uiLoadSubDomains(subDetail),0);
 let body=uiSubDomainsTab();
 if(subTab==='mail')body=uiSubMailTab();
 else if(subTab==='databases')body=uiSubDatabasesTab(s);
 else if(subTab==='backups')body=uiSubBackupsTab();
 else if(subTab==='stats')body=uiSubStatsTab(s);
 else if(subTab==='cron')body=uiSubCronTab();
 else if(subTab==='account')body=uiSubAccountTab(s);
 else if(subTab==='docker')body='<div id="sub-docker-host"></div>';
 else if(subTab==='billing')body='<div id="sub-billing-host"><p class="empty">'+esc(t('Ödemeler yükleniyor…'))+'</p></div>';
 return `${crumbs}<div class="pagehead cu-head"><div><h1>${esc(uiSubDomain(s))} ${uiStatusPill(status)}</h1><p class="muted">${esc(uiSubOwner(s)+' · '+uiSubPlanName(s))}</p></div></div>${status==='suspended'?`<div class="notice danger"><strong>${esc(t('Abonelik askıda.'))}</strong><p>${esc(t('{neden} Ziyaretçiler “askıya alındı” sayfasını görür; posta geçici olarak reddedilir (gönderen sunucular yeniden dener).',{neden:s.suspend_reason||t('Yönetici tarafından askıya alındı.')}))}</p></div>`:''}${s.traffic&&s.traffic.over&&status!=='suspended'?`<div class="notice danger"><strong>${esc(t('Aylık trafik kotası aşıldı.'))}</strong><p>${esc(t('Bu ay {miktar} trafik kullanıldı; kota {gb} GB.',{miktar:uiSubFmtBytes(uiNum(s.traffic.month_bytes)),gb:uiFmtCount(s.traffic.limit_gb)}))} ${esc(s.traffic_policy==='suspend'?t('Politika gereği abonelik kısa süre içinde askıya alınacak.'):t('Siteler kapatılmaz; planı yükseltmeyi düşünün.'))}</p></div>`:''}<div class="cu-layout"><section class="panel cu-main">${uiTabBar(UI_TABS_SUB.map(x=>[x[0],t(x[1])]),subTab,'data-sub-tab')}<div class="tab-panel" role="tabpanel">${body}</div></section>${uiSubSide(s)}</div>`;
}
function uiPaintSubDetail(){const c=document.querySelector('#content');if(!c||tab!=='subscriptions'||!subDetail)return;const dock=c.querySelector('#sub-docker-host');c.innerHTML=uiSubDetailHtml();
 // Docker bölümü kendini yeniler; sayfa yeniden çizilirken yazılan dosya ve açık günlük yerinde kalır.
 const place=c.querySelector('#sub-docker-host');if(dock&&place&&dock.dataset.sub===subDetail)place.replaceWith(dock);
 uiBindSubDetail();KatmanSiteType.mountAll(c)}
/* Araç/posta istemcisi düğmeleri; posta tablosu (KatmanTable) yeniden çizilince de çağrılır. */
function uiBindSubTools(root){
 root.querySelectorAll('[data-sub-tool]').forEach(b=>b.onclick=e=>{e.stopPropagation();const key=b.dataset.subTool;if(key==='databases'){subTab='databases';uiPaintSubDetail();window.scrollTo(0,0);return}domFrom={sub:subDetail,row:b.dataset.subToolDomain};domDetail=b.dataset.subToolDomain;domDetailData=null;domDetailError='';domTab=key;uiGo('domains',{keepDetail:true})});
 root.querySelectorAll('[data-sub-mail-client]').forEach(b=>b.onclick=()=>uiSubMailClient(b.dataset.subMailClient));
}
function uiBindSubDetail(){
 document.querySelector('[data-sub-back]')?.addEventListener('click',e=>{e.preventDefault();uiSubsBackToList=true;subDetail=null;subDetailData=null;subOpenRows={};uiPaintSubs()});
 document.querySelectorAll('[data-sub-row]').forEach(row=>row.onclick=e=>{if(e.target.closest('a,[data-domain-open],[data-sub-tool]'))return;const id=row.dataset.subRow;if(subOpenRows[id])delete subOpenRows[id];else subOpenRows[id]=true;uiPaintSubDetail()});
 uiBindSubTools(document);
 document.querySelectorAll('[data-sub-tab-go]').forEach(b=>b.onclick=()=>{subTab=b.dataset.subTabGo;uiPaintSubDetail()});
 document.querySelectorAll('[data-quota-reconcile]').forEach(el=>el.addEventListener('click',async e=>{const btn=e.currentTarget;btn.disabled=true;const old=btn.textContent;btn.textContent=t('Uygulanıyor…');const id=subDetail;try{const r=await api('/admin/quota/reconcile','POST');tell(r.active===false?t('Bu sunucuda dosya sistemi kotası kapalı; uygulanacak bir şey yok.'):r.failed?t('Kotalar yeniden uygulandı: {n} başarılı, {hatali} hatalı.',{n:r.ok,hatali:r.failed}):t('Kotalar yeniden uygulandı: {n} başarılı.',{n:r.ok}),!!r.failed)}catch(err){tell(err.message,true);btn.textContent=old;btn.disabled=false;return}subDomainsFor=null;subDetailData=null;await uiLoadSubDetail(id)}));
 document.querySelectorAll('[data-sub-disk]').forEach(el=>el.addEventListener('click',async e=>{const btn=e.currentTarget;btn.disabled=true;btn.textContent=t('Ölçülüyor…');const id=subDetail;try{await api('/subscriptions/'+encodeURIComponent(id)+'/disk/measure','POST');tell(t('Disk kullanımı güncellendi.'))}catch(err){tell(err.message,true)}subDomainsFor=null;subDetailData=null;await uiLoadSubDetail(id)}));
 if(subDetailData&&subDetailData.disk&&subDetailData.disk.refreshing&&!uiSubDiskTimer){const id=subDetail;uiSubDiskTimer=setTimeout(()=>{uiSubDiskTimer=null;if(tab==='subscriptions'&&subDetail===id&&!uiEditing()){subDomainsFor=null;subDetailData=null;uiLoadSubDetail(id)}},8000)}
 document.querySelectorAll('[data-sub-tab]').forEach(b=>b.onclick=()=>{subTab=b.dataset.tabKey;uiPaintSubDetail()});
 document.querySelectorAll('[data-domain-open]').forEach(b=>b.onclick=()=>{domDetail=b.dataset.domainOpen;domDetailData=null;domTab='general';uiGo('domains',{keepDetail:true})});
 document.querySelectorAll('[data-domain-new]').forEach(b=>b.onclick=()=>uiOpenDomainWizard({kind:b.dataset.domainNew||'',subscription_id:subDetail}));
 document.querySelectorAll('[data-sub-db-row]').forEach(row=>row.onclick=e=>{if(e.target.closest('[data-sub-db-act]'))return;const id=row.dataset.subDbRow;if(subDbOpen[id])delete subDbOpen[id];else{subDbOpen[id]=true;if(!subDbStats[id])uiSubDbLoadStats(id)}uiPaintSubDetail()});
 document.querySelectorAll('[data-sub-db-act]').forEach(b=>b.onclick=e=>{e.stopPropagation();uiSubDbAction(b.dataset.subDbAct,b.dataset.db,b)});
 document.querySelectorAll('[data-sub-db-new]').forEach(b=>b.onclick=()=>uiSubDbNew());
 document.querySelectorAll('[data-dom-status]').forEach(b=>b.onclick=e=>{e.stopPropagation();uiDomStatusDialog(b.dataset.domStatus,b.dataset.host,b.dataset.state)});
 document.querySelectorAll('[data-shot-src]').forEach(a=>{if(a.firstChild)return;const im=document.createElement('img');im.src=a.dataset.shotSrc;im.alt=a.dataset.shotAlt||'';im.width=320;im.height=200;im.loading='lazy';a.appendChild(im)});
 document.querySelectorAll('[data-sub-shot]').forEach(b=>b.onclick=async e=>{e.stopPropagation();const id=b.dataset.subShot;b.disabled=true;b.textContent=t('Görüntü alınıyor…');try{const r=await api('/domains/'+encodeURIComponent(id)+'/preview/shot','POST');if(r.status==='failed')tell(t('Ekran görüntüsü alınamadı.'),true);else if(r.status==='skipped')tell(r.reason||t('Atlandı.'))}catch(err){tell(err.message,true)}uiSubLoadPreview(id,true)});
 document.querySelectorAll('[data-sub-preview-refresh]').forEach(b=>b.onclick=e=>{e.stopPropagation();uiSubLoadPreview(b.dataset.subPreviewRefresh,true)});
 document.querySelectorAll('[data-sub-impersonate]').forEach(b=>b.onclick=()=>uiImpersonate(b.dataset.subImpersonate,b.dataset.name));
 document.querySelectorAll('[data-cron-new]').forEach(b=>b.onclick=()=>uiCronNew());
 uiBindCronMenu(document);
 document.querySelector('[data-size-form]')?.addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget;const db=Number(f.querySelector('[name="max_db_mb"]').value||0),ml=Number(f.querySelector('[name="max_mail_mb"]').value||0);if(!Number.isInteger(db)||!Number.isInteger(ml)||db<0||ml<0){tell(t('Sınırlar sıfır veya pozitif tam sayı olmalı.'),true);return}try{await api('/subscriptions/'+encodeURIComponent(subDetail),'PATCH',{limits_override:{max_db_mb:db,max_mail_mb:ml}});tell(t('Veritabanı ve posta alanı sınırları kaydedildi.'))}catch(err){tell(err.message,true)}subDetailData=null;uiLoadSubDetail(subDetail)});
 document.querySelector('[data-traffic-form]')?.addEventListener('submit',async e=>{e.preventDefault();const v=Number(e.currentTarget.querySelector('[name="gb"]').value||0);const pol=e.currentTarget.querySelector('[name="policy"]').value;try{await api('/subscriptions/'+encodeURIComponent(subDetail),'PATCH',{limits_override:{max_traffic_gb:v},traffic_policy:pol});tell(v?t('Trafik kotası {n} GB/ay olarak kaydedildi.',{n:v}):t('Trafik kotası kaldırıldı.'))}catch(err){tell(err.message,true)}subDetailData=null;uiLoadSubDetail(subDetail)});
 document.querySelectorAll('[data-sub-acctab]').forEach(b=>b.onclick=()=>{subAccTab=b.dataset.subAcctab;uiPaintSubDetail()});
 const addonHost=document.querySelector('#sub-addons-host');if(addonHost&&window.KatmanAddons)window.KatmanAddons.mountSubscription(addonHost,subDetail,me,()=>{subDetailData=null;uiLoadSubDetail(subDetail)});
 const dockHost=document.querySelector('#sub-docker-host');if(dockHost&&window.KatmanDockerApps&&dockHost.dataset.sub!==subDetail){dockHost.dataset.sub=subDetail;window.KatmanDockerApps.mountSubscription(dockHost,subDetail)}
 const billHost=document.querySelector('#sub-billing-host');if(billHost&&window.KatmanBilling)window.KatmanBilling.mountSubscription(billHost,subDetail,me);
 document.querySelectorAll('[data-sub-mailtab]').forEach(b=>b.onclick=()=>{subMailTab=b.dataset.subMailtab;uiPaintSubDetail()});
 document.querySelector('[data-mail-limit-form]')?.addEventListener('submit',async e=>{e.preventDefault();const v=e.currentTarget.querySelector('[name="per_hour"]').value.trim();try{const r=await api('/subscriptions/'+encodeURIComponent(subDetail)+'/mail/limit','PUT',{per_hour:v?Number(v):null});tell(r.applied?t('Giden posta sınırı uygulandı.'):t('Kaydedildi; posta sunucusu güncellenemedi.'),!r.applied)}catch(err){tell(err.message,true)}subMailFor=null;uiPaintSubDetail()});
 document.querySelector('[data-mail-limit-reset]')?.addEventListener('click',async()=>{try{await api('/subscriptions/'+encodeURIComponent(subDetail)+'/mail/limit','PUT',{per_hour:null});tell(t('Sunucu varsayılanına dönüldü.'))}catch(err){tell(err.message,true)}subMailFor=null;uiPaintSubDetail()});
 const mailQuarantineAct=async(act,u)=>{if(act==='purge'&&!await uiConfirm({body:t('{ad} için karantinadaki iletiler kalıcı olarak silinsin mi?',{ad:u}),danger:true}))return;try{const r=await api('/subscriptions/'+encodeURIComponent(subDetail)+'/mail/quarantine/'+encodeURIComponent(u)+'/'+act,'POST');tell(act==='release'?t('Serbest bırakıldı: {n} ileti.',{n:r.count}):t('Silindi: {n} ileti.',{n:r.count}))}catch(err){tell(err.message,true)}subMailFor=null;uiPaintSubDetail()};KatmanMenu.bind(document,'[data-mail-qmenu]',b=>[{label:t('Serbest bırak'),onSelect:()=>mailQuarantineAct('release',b.dataset.mailQmenu)},{separator:true},{label:t('Sil'),danger:true,onSelect:()=>mailQuarantineAct('purge',b.dataset.mailQmenu)}]);
 document.querySelectorAll('[data-sub-mail-toggle]').forEach(b=>b.onclick=async()=>{const on=b.dataset.subMailToggle==='enable';if(!on&&!await uiConfirm({body:t('{host} için posta servisi kapatılsın mı? Yeni posta kabul edilmez; posta kutuları silinmez.',{host:b.dataset.host}),confirmLabel:N_('Postayı kapat'),danger:true}))return;b.disabled=true;try{await api('/domains/'+encodeURIComponent(b.dataset.domain)+'/mail/'+(on?'enable':'disable'),'POST');tell(on?t('{host}: posta açıldı.',{host:b.dataset.host}):t('{host}: posta kapatıldı.',{host:b.dataset.host}))}catch(err){tell(err.message,true)}subMailFor=null;subDomainsFor=null;uiPaintSubDetail()});
 document.querySelectorAll('[data-sub-rowtab]').forEach(b=>b.onclick=e=>{e.stopPropagation();subRowTab[b.dataset.subRowtabDomain]=b.dataset.subRowtab;uiPaintSubDetail()});
 const sq=document.querySelector('[data-sub-dom-search]');
 if(sq)sq.oninput=()=>{subDomQuery=sq.value;clearTimeout(sq._t);sq._t=setTimeout(()=>{const pos=sq.selectionStart;uiPaintSubDetail();const n=document.querySelector('[data-sub-dom-search]');if(n){n.focus();try{n.setSelectionRange(pos,pos)}catch(_){}}},200)};
 document.querySelectorAll('[data-sub-action]').forEach(b=>b.onclick=()=>uiSubAction(b.dataset.subAction,b));
 document.querySelectorAll('[data-sub-owner]').forEach(b=>b.onclick=()=>{window.KatmanCustomerOpen=b.dataset.subOwner;uiGo('customers')});
}
async function uiSubAction(action,btn){
 const s=subDetailData;if(!s)return;
 if(action==='suspend'){
  const next=uiSubStatus(s)==='suspended'?'resume':'suspend';
  if(!await uiConfirm({body:next==='suspend'?N_('Abonelik askıya alınsın mı? Siteleri geçici olarak durur.'):N_('Abonelik yeniden etkinleştirilsin mi?'),confirmLabel:next==='suspend'?N_('Askıya al'):N_('Etkinleştir'),danger:next==='suspend'}))return;
  btn.disabled=true;
  try{await api('/subscriptions/'+encodeURIComponent(s.id)+'/'+next,'POST');tell(next==='suspend'?t('Abonelik askıya alındı.'):t('Abonelik yeniden etkinleştirildi.'));domLoaded=false;subDomainsFor=null;await uiLoadSubDetail(s.id);subLoaded=false;await uiLoadSubs(true)}catch(e){tell(e.message,true);btn.disabled=false}
  return;
 }
 if(action==='sync'){uiLoadPlans().then(()=>uiOpenSyncPlan(s));return}
 if(action==='delete'){uiOpenDeleteSub(s)}
}
const UI_SYNC_LABELS=uiLazyT({max_sites:N_('Site'),max_domains:N_('Alan adı'),max_addon:N_('Addon'),max_subdomains:N_('Alt alan adı'),max_aliases:N_('Takma ad'),max_disk_mb:N_('Disk (MB)'),max_db_mb:N_('Veritabanı toplamı'),max_mail_mb:N_('Posta toplamı'),max_docker_ram_mb:N_('Docker RAM havuzu'),max_containers:N_('Docker uygulaması'),max_mailboxes:N_('Posta kutusu'),max_databases:N_('Veritabanı'),hosting_kinds:N_('Barındırma türleri')});
function uiSyncValue(key,value){
 if(value===undefined||value===null)return '—';
 if(Array.isArray(value))return value.join(', ');
 if(key==='max_disk_mb')return uiBytes(value);
 if(key==='max_db_mb'||key==='max_mail_mb')return uiNum(value)?uiBytes(value):t('Sınırsız');
 return uiFmtCount(value);
}
async function uiOpenSyncPlan(s){
 const name=uiSubDomain(s);
 uiOpenModal({eyebrow:t('PLAN EŞİTLEME'),title:t('Plan farkını uygula'),body:'<p class="empty">'+esc(t('Plan farkı hesaplanıyor…'))+'</p>',footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button>'});
 let data=null,error='';
 try{data=await api('/subscriptions/'+encodeURIComponent(s.id)+'/sync-plan','POST',{dry_run:true})}catch(e){error=e.message}
 if(!uiModal)return;
 if(error||!data){
  uiOpenModal({eyebrow:t('PLAN EŞİTLEME'),title:t('Plan farkını uygula'),body:`<div class="notice"><strong>${esc(t('Fark hesaplanamadı.'))}</strong><p>${esc(error||t('Sunucu yanıt vermedi.'))}</p></div>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Kapat'))+'</button>',onAction:()=>uiCloseModal()});
  return;
 }
 const diff=data.diff||{};
 const keys=Object.keys(diff);
 const violations=data.violations||[];
 const pdiff=(data.profile&&data.profile.diff)||{},pkeys=Object.keys(pdiff);
 const changed=keys.length>0||pkeys.length>0;
 const force=Boolean(data.force_required)||violations.length>0;
 const rows=keys.map(k=>`<tr><td>${esc(UI_SYNC_LABELS[k]||k)}</td><td>${esc(uiSyncValue(k,diff[k].from))}</td><td class="diff">${esc(uiSyncValue(k,diff[k].to))}</td></tr>`).join('')+pkeys.map(k=>`<tr><td>${esc(t('Site kaynağı · {ad}',{ad:uiProfileLabel(k)}))}</td><td>${esc(uiFmtCount(pdiff[k].from))}</td><td class="diff">${esc(uiFmtCount(pdiff[k].to))}</td></tr>`).join('');
 const vrows=violations.map(v=>`<tr><td>${esc(UI_SYNC_LABELS[v.limit]||v.limit)}</td><td>${esc(uiFmtCount(v.current))}</td><td>${esc(uiFmtCount(v.max))}</td></tr>`).join('');
 const table=changed?`<div class="tablewrap"><table><thead><tr><th>${esc(t('Limit'))}</th><th>${esc(t('Mevcut'))}</th><th>${esc(t('Plan'))}</th></tr></thead><tbody>${rows}</tbody></table></div>`:uiEmpty(t('Fark yok'),t('Aboneliğin limit anlık görüntüsü planla aynı.'),'');
 const warn=force?`<div class="notice danger"><strong>${esc(t('Kullanım yeni limiti aşıyor.'))}</strong><p>${esc(t('Uygulamak için zorlama ve birincil alan adı onayı gerekir.'))}</p><div class="tablewrap"><table><thead><tr><th>${esc(t('Limit'))}</th><th>${esc(t('Kullanım'))}</th><th>${esc(t('Yeni üst sınır'))}</th></tr></thead><tbody>${vrows}</tbody></table></div><label class="field"><span>${uiRich(t('Onaylamak için birincil alan adını yazın: {ad}'),{ad:`<code>${esc(name)}</code>`})}</span><input name="confirm" autocomplete="off" spellcheck="false" maxlength="253"></label></div>`:'';
 const body=`<p class="muted">${esc(t('Aboneliğin limit anlık görüntüsü plana göre güncellenir; plan düzenlemesi mevcut aboneliği kendiliğinden değiştirmez.'))}</p>${table}${warn}<p class="form-error" role="alert" hidden></p>`;
 const footer='<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button>'+(changed?`<button type="button" class="primary" data-modal-action="apply">${esc(force?t('Zorla uygula'):t('Farkı uygula'))}</button>`:'<button type="button" class="primary" data-modal-action="apply" disabled>'+esc(t('Fark yok'))+'</button>');
 uiOpenModal({eyebrow:t('PLAN EŞİTLEME'),title:t('Plan farkını uygula'),body,footer,onAction:async(action,host)=>{
  if(action==='cancel'){uiCloseModal();return}
  const payload={};
  if(force){
   const input=host.querySelector('input[name="confirm"]');
   if(!input||input.value.trim().toLowerCase()!==name.toLowerCase()){uiFormError(host,t('Onay metni birincil alan adıyla birebir eşleşmeli.'));return}
   payload.force=true;payload.confirm=input.value.trim();
  }
  const btn=host.querySelector('[data-modal-action="apply"]');if(btn)btn.disabled=true;
  try{await api('/subscriptions/'+encodeURIComponent(s.id)+'/sync-plan','POST',payload);tell(t('Plan farkı uygulandı.'));uiCloseModal();await uiLoadSubDetail(s.id);subLoaded=false}catch(e){uiFormError(host,e.message);if(btn)btn.disabled=false}
 }});
}
function uiOpenDeleteSub(s){
 const name=uiSubDomain(s);
 uiOpenModal({eyebrow:t('ABONELİK SİLME'),title:t('Aboneliği sil'),body:`<div class="notice danger"><strong>${esc(t('Bu işlem geri alınamaz.'))}</strong><p>${esc(t('{ad} aboneliği ve bağlı tüm alan adları sunucudan kalıcı olarak silinir: site dosyaları, veritabanları, konteynerler, mail kutuları, DNS bölgeleri ve webmail adresleri. Arşiv tutulmaz; silinen geri getirilemez.',{ad:name}))}</p></div><label class="field"><span>${uiRich(t('Onaylamak için birincil alan adını yazın: {ad}'),{ad:`<code>${esc(name)}</code>`})}</span><input name="confirm" autocomplete="off" spellcheck="false" maxlength="253"></label><p class="form-error" role="alert" hidden></p>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="danger" data-modal-action="apply">'+esc(t('Aboneliği sil'))+'</button>',onAction:async(action,host)=>{
  if(action==='cancel'){uiCloseModal();return}
  const input=host.querySelector('input[name="confirm"]');
  if(!input||input.value.trim()!==name){uiFormError(host,t('Onay metni birincil alan adıyla birebir eşleşmeli.'));return}
  const apply=host.querySelector('[data-modal-action="apply"]');if(apply)apply.disabled=true;
  try{await api('/subscriptions/'+encodeURIComponent(s.id)+'?confirm='+encodeURIComponent(input.value.trim()),'DELETE');tell(t('Abonelik silindi.'));uiCloseModal();subDetail=null;subLoaded=false;subList=null;domLoaded=false;await uiLoadSubs(true);uiGo('subscriptions')}catch(e){uiFormError(host,e.message);if(apply)apply.disabled=false}
 }});
}
function uiLoadPlans(){
 if(svcPlansLoaded)return Promise.resolve();
 return api('/service-plans').then(d=>{
  svcPlans=uiArr(d,'plans');svcCapacity=d&&d.capacity||null;svcPlansLoaded=true;
  uiProfileTemplates=d&&d.profile_templates||UI_PROFILE_TEMPLATES;uiProfileBounds=d&&d.profile_bounds||UI_PROFILE_BOUNDS;
  if(uiCounts){uiCounts.plans=svcPlans.length;const badge=document.querySelector('[data-badge="plans"]');if(badge){badge.textContent=uiFmtCount(svcPlans.length);badge.hidden=!svcPlans.length}}
 }).catch(e=>{svcPlansError=e.message;svcPlansLoaded=true});
}
function uiNameById(id){const u=(users||[]).find(x=>String(x.id)===String(id));return u?u.username:uiText(id,'—')}
/* What a plan assigns, shown while it is being chosen: subscription quotas
   plus the ceilings every site of the plan runs under (not reservations). */
function uiSubPlanPreview(plan){
 if(!plan)return '<p class="muted">'+esc(t('Bir plan seçtiğinizde atanacak kotalar ve site başına kaynaklar burada görünür.'))+'</p>';
 const l=uiPlanLimits(plan),r=plan.runtime||{},php=r.php||{},cont=r.container||{};
 const cnt=v=>v?uiFmtCount(v):t('Yok');
 const mb=v=>v>=1024?(v/1024).toLocaleString('tr-TR')+' GB':uiFmtCount(v)+' MB';
 const core=v=>t('{n} çekirdek',{n:(v/1000).toLocaleString('tr-TR')});
 const kinds=((plan.limits||{}).hosting_kinds||[]).map(k=>UI_HOSTING_KINDS[k]||k).join(', ')||'—';
 const item=(k,v,hint)=>`<div class="pp-item"><small>${esc(k)}</small><strong>${esc(v)}</strong>${hint?`<span>${esc(hint)}</span>`:''}</div>`;
 const quotas=[item(t('Site'),cnt(l.sites),t('addon ve alt alan dahil')),item(t('Alan adı (toplam)'),cnt(l.domains),t('addon {addon} · alt {alt} · takma {takma}',{addon:l.addon,alt:l.subdomains,takma:l.aliases})),item(t('Disk'),l.disk_mb?mb(l.disk_mb):t('Yok')),item(t('Veritabanı toplamı'),(plan.limits||{}).max_db_mb?mb((plan.limits||{}).max_db_mb):t('Sınırsız'),t('tüm veritabanları, diskten ayrı')),item(t('Posta toplamı'),(plan.limits||{}).max_mail_mb?mb((plan.limits||{}).max_mail_mb):t('Sınırsız'),t('tüm posta kutuları, diskten ayrı')),item(t('Posta kutusu'),cnt(l.mailboxes)),item(t('Veritabanı'),cnt(l.databases)),item(t('Zamanlanmış görev'),uiCountLimit((plan.limits||{}).max_cron)),item(t('FTP/SFTP hesabı'),uiCountLimit((plan.limits||{}).max_ftp_users)),item(t('Uygulama (Node/Python/.NET)'),uiCountLimit((plan.limits||{}).max_apps),t('PHP siteleri sayılmaz')),item(t('Barındırma türleri'),kinds)].join('');
 const site=r.profile?[item(t('RAM tavanı'),mb(php.memory_max_mb),'Node/Python/.NET: '+mb(cont.ram_mb)),item(t('CPU tavanı'),core(php.cpu_millis),'Node/Python/.NET: '+core(cont.cpu_millis)),item(t('PHP işçisi'),uiFmtCount(php.max_children),t('aynı anda işlenen istek')),item(t('PHP memory_limit'),mb(php.memory_limit_mb),t('tek istek başına')),item(t('Yükleme / POST'),php.upload_max_filesize_mb+' / '+php.post_max_size_mb+' MB'),item(t('İstek süresi'),t('{n} sn',{n:php.max_execution_time}),t('FPM {n} sn\'de keser',{n:uiFmtCount(php.request_terminate_timeout||php.max_execution_time+5)})),item(t('Süreç sayısı'),uiFmtCount(php.tasks_max),t('site başına TasksMax'))].join(''):'';
 const warn=l.sites<=1&&(l.addon+l.subdomains)>0?'<p class="pp-warn">'+esc(t('Site hakkı 1: birincil site bunu kullanır. Addon ve alt alan ayrı site açtığı için bu planda eklenemez, yalnız takma ad eklenebilir.'))+'</p>':'';
 const cap=svcCapacity;
 const capLine=cap&&r.reserve_ram_mb?`<p class="pp-cap">${uiRich(t('Bu planın her sitesi kapasite hesabına {pay} düşer (gerçekten ayrılmaz). Sunucuda şu an {dolu} / {toplam} dolu; bu plandan yaklaşık {n} site daha açılabilir.'),{pay:`<strong>${esc(mb(r.reserve_ram_mb))}</strong>`,dolu:esc(mb(cap.ram_mb)),toplam:esc(mb(cap.ram_limit_mb)),n:`<strong>${esc(uiFmtCount(Math.max(0,Math.floor((cap.ram_limit_mb-cap.ram_mb)/r.reserve_ram_mb))))}</strong>`})}</p>`:'';
 return `<div class="plan-preview"><h3>${esc(t('Aboneliğe atanacak kotalar'))}</h3><div class="pp-grid">${quotas}</div>${warn}${site?`<h3>${esc(t('Her site için kaynak tavanı'))} <small class="muted">${esc(t('(profil: {ad})',{ad:r.template==='custom'?t('Özel'):r.template==='small'?'Small':r.template==='micro'?'Micro':uiText(r.profile,'—')}))}</small></h3><div class="pp-grid">${site}</div><p class="pp-note">${esc(t('Bunlar tavandır, ayrılmış kaynak değildir. Boştaki site RAM ve CPU kullanmaz; tüm siteler sunucunun ortak belleğini paylaşır, tavan tek bir sitenin hepsini yemesini engeller.'))}</p>${capLine}`:''}</div>`;
}
function uiRenderSubWizard(step,data){
 if(!uiWizardOpen)return;
 const w=data||{hostname:'',plan_id:'',owner_id:'',kind:'standard',runtime:'php',version:'',mail:true,dns:true};
 const plans=(svcPlans||[]).map(p=>[String(p.key||p.id||p.name),uiText(p.name,p.key||p.id)]);
 if(!w.plan_id){const def=(svcPlans||[]).find(p=>p.is_default);if(def)w.plan_id=String(def.key||def.id||def.name)}
 const owners=users.filter(u=>u.role==='customer'&&u.enabled).map(u=>[u.id,u.username+(u.reseller_id?'':' · '+t('doğrudan'))]);
 const NEW_OWNER='__new__';
 const plan=(svcPlans||[]).find(p=>String(p.key||p.id)===String(w.plan_id))||null;
 const steps=`<div class="wizard-steps"><span class="${step>=1?'done':''}">1 · ${esc(t('Alan adı ve plan'))}</span><span class="${step>=2?'done':''}">2 · ${esc(t('Sahip ve barındırma'))}</span><span class="${step>=3?'done':''}">3 · ${esc(t('Limit önizleme'))}</span></div>`;
 let body='',footer='';
 if(step===1){
  const planControl=plans.length?uiSelect('plan_id',plans,w.plan_id,'required data-plan'):'<input name="plan_id" required maxlength="64" placeholder="'+esc(t('plan anahtarı'))+'" autocomplete="off" spellcheck="false">';
  body=`${steps}<div class="wizard-grid">${uiField(t('Birincil alan adı'),'<input name="hostname" required maxlength="253" placeholder="ornek.com" autocomplete="off" spellcheck="false" value="'+esc(w.hostname)+'">',t('URL, port ve yol kullanmayın; yalnızca alan adı girin.'))}${uiField(t('Servis planı'),planControl,plans.length?'':t('Plan listesi yüklenemedi; plan anahtarını elle girin.'))}</div><div data-plan-preview>${uiSubPlanPreview(plan)}</div><p class="form-error" role="alert" hidden></p>`;
  footer='<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="next">'+esc(t('Devam'))+'</button>';
 }else if(step===2){
  /* Plesk-style: pick an existing customer or create one in place. */
  const ownerValue=w.owner_id||(owners.length?'':NEW_OWNER);
  const ownerControl=uiSelect('owner_id',[...owners,[NEW_OWNER,t('+ Yeni müşteri oluştur')]],ownerValue,'required');
  const fields='<div class="wizard-grid">'+uiField(t('Yeni müşteri · kullanıcı adı'),'<input name="new_username" maxlength="64" pattern="(?:[A-Za-z0-9._]|-)+" autocomplete="off" spellcheck="false" value="'+esc(w.new_username||'')+'">',t('Yalnızca “+ Yeni müşteri oluştur” seçiliyken kullanılır.'))+uiField(t('Yeni müşteri · ilk parola'),'<input type="password" name="new_password" minlength="12" maxlength="256" autocomplete="new-password" value="'+esc(w.new_password||'')+'">',t('En az 12 karakter.'))+'</div>';
  const kindControl=uiSelect('kind',[['standard',t('Web sitesi')],['mail_only',t('Yalnızca mail')],['dns_only',t('Yalnızca DNS')]],w.kind,'');
  body=`${steps}<div class="wizard-grid">${uiField(t('Abonelik sahibi'),ownerControl,me.role==='superadmin'?t('Müşteri bir bayiye veya doğrudan size bağlı olabilir.'):t('Müşteri sizin bayi hesabınıza bağlanır.'))}${uiField(t('Barındırma türü'),kindControl,t('Yalnızca mail ve yalnızca DNS site hakkı kullanmaz.'))}<label class="check-field"><input type="checkbox" name="mail" ${w.mail?'checked':''}> ${esc(t('Mail barındırma etkin'))}</label><label class="check-field"><input type="checkbox" name="dns" ${w.dns?'checked':''}> ${esc(t('DNS bölgesi oluştur'))}</label></div>${KatmanSiteType.slot()}${fields}<p class="form-error" role="alert" hidden></p>`;
  footer='<button type="button" class="quiet" data-modal-action="back">'+esc(t('Geri'))+'</button><button type="button" class="primary" data-modal-action="next">'+esc(t('Devam'))+'</button>';
 }else{
  body=`${steps}<div class="wizard-summary"><div class="detail-item"><small>${esc(t('Alan adı'))}</small><strong>${esc(w.hostname)}</strong></div><div class="detail-item"><small>${esc(t('Plan'))}</small><strong>${esc(plan?uiText(plan.name,plan.key):uiText(w.plan_id,'—'))}</strong></div><div class="detail-item"><small>${esc(t('Sahip'))}</small><strong>${esc(w.owner_id===NEW_OWNER?t('{ad} (yeni müşteri)',{ad:w.new_username||''}):uiNameById(w.owner_id))}</strong></div><div class="detail-item"><small>${esc(t('Barındırma'))}</small><strong>${esc(w.kind==='standard'?KatmanSiteType.label(w):w.kind==='mail_only'?t('Yalnızca mail'):t('Yalnızca DNS'))}</strong></div><div class="detail-item"><small>${esc(t('Mail'))}</small><strong>${esc(w.mail?t('Açık'):t('Kapalı'))}</strong></div><div class="detail-item"><small>DNS</small><strong>${esc(w.dns?t('Açık'):t('Kapalı'))}</strong></div></div>${uiSubPlanPreview(plan)}<p class="form-error" role="alert" hidden></p>`;
  footer='<button type="button" class="quiet" data-modal-action="back">'+esc(t('Geri'))+'</button><button type="button" class="primary" data-modal-action="create">'+esc(t('Aboneliği oluştur'))+'</button>';
 }
 const hostAction=async(action,host)=>{
  const form=host.querySelector('.modal-body');
  const read=()=>{const out=Object.assign({},w);form.querySelectorAll('input,select').forEach(f=>{if(!f.name)return;if(f.type==='checkbox')out[f.name]=f.checked;else out[f.name]=f.value.trim()});return out};
  if(action==='cancel'){uiCloseModal();return}
  if(action==='back'){uiRenderSubWizard(step-1,Object.assign({},w,read()));return}
  if(action==='next'){
   const next=Object.assign({},w,read());
   if(step===1){
    if(!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(next.hostname)){uiFormError(host,t('Geçerli bir alan adı girin (örn. ornek.com).'));return}
    if(!next.plan_id){uiFormError(host,t('Bir servis planı seçin.'));return}
   }
   if(step===2&&next.kind==='standard'){const wrong=KatmanSiteType.problem(next);if(wrong){uiFormError(host,wrong);return}}
   if(step===2&&!next.owner_id){uiFormError(host,t('Bir abonelik sahibi seçin.'));return}
   if(step===2&&next.owner_id===NEW_OWNER){
    if(!/^(?:[A-Za-z0-9._]|-)+$/.test(next.new_username||'')){uiFormError(host,t('Yeni müşteri için geçerli bir kullanıcı adı girin.'));return}
    if(String(next.new_password||'').length<12){uiFormError(host,t('Yeni müşterinin parolası en az 12 karakter olmalı.'));return}
   }
   uiRenderSubWizard(step+1,next);return;
  }
  if(action==='create'){
   const payload=read();
   const btn=host.querySelector('[data-modal-action="create"]');if(btn)btn.disabled=true;
   try{
    if(payload.owner_id===NEW_OWNER){
     const created=await api('/users','POST',{username:payload.new_username,password:payload.new_password,role:'customer',reseller_id:me.role==='reseller'?me.id:null});
     /* keep the new id so a retried subscription does not create a second customer */
     w.owner_id=payload.owner_id=created.id;w.new_password='';users=[...users,created];
    }
    const made=await api('/subscriptions','POST',{hostname:payload.hostname,plan_key:payload.plan_id,owner_user_id:payload.owner_id,hosting_kind:payload.kind,mail_enabled:Boolean(payload.mail),dns_enabled:Boolean(payload.dns),...(payload.kind==='standard'?KatmanSiteType.payload(payload):{})});tell(t('Abonelik oluşturuldu. DNS kayıtları ve mail arka planda hazırlanıyor.'));uiCloseModal();subLoaded=false;subList=null;if(made.app&&made.primary_domain_id)KatmanOpenDomainTab(made.primary_domain_id,'dash');else uiGo('subscriptions')}catch(e){uiFormError(host,e.message);if(btn)btn.disabled=false}
  }
 };
 uiOpenModal({eyebrow:t('YENİ ABONELİK'),title:t('Abonelik oluştur'),size:'wide',wizard:true,body:body,footer:footer,onAction:hostAction});
 const typeBox=document.querySelector('#modal-root [data-site-type]'),kindSel=document.querySelector('#modal-root [name="kind"]');
 if(typeBox){KatmanSiteType.mount(typeBox,{plan_key:w.plan_id},w);const show=()=>{typeBox.hidden=Boolean(kindSel)&&kindSel.value!=='standard'};if(kindSel)kindSel.addEventListener('change',show);show()}
 const planSel=document.querySelector('#modal-root [data-plan]'),planBox=document.querySelector('#modal-root [data-plan-preview]');
 if(planSel&&planBox)planSel.addEventListener('change',()=>{planBox.innerHTML=uiSubPlanPreview((svcPlans||[]).find(p=>String(p.key||p.id)===planSel.value)||null)});
}
function uiOpenSubWizard(){
 if(me.role==='customer'){tell(t('Abonelik oluşturmak için yönetici veya bayi yetkisi gerekir.'),true);return}
 uiWizardOpen=true;
 const initial={hostname:'',plan_id:'',owner_id:'',kind:'standard',mail:true,dns:true};
 uiRenderSubWizard(1,initial);
 uiLoadPlans().then(()=>{if(uiWizardOpen)uiRenderSubWizard(1,initial)});
}

let domListSeq=0;
function uiLoadDomains(force){
 if(!force&&(domLoading||domLoaded))return;
 /* A forced reload follows a change: an answer asked for earlier is dropped. */
 const seq=++domListSeq;
 domLoading=true;domLoaded=false;domError='';
 if(tab==='domains'&&!domDetail)uiPaintDomains();
 uiFetchDomains().then(async list=>{
  if(seq!==domListSeq)return;
  domList=list;domLoaded=true;domLoading=false;setTimeout(uiDomPoll,0);
  if(!subList){try{subList=uiNormalizeSubs(await api('/subscriptions?page_size=100'));subLoaded=true}catch(e){}}
  if(uiCounts&&list.length)uiCounts.domains=list.length;
  if(tab==='domains'&&!domDetail){uiPaintDomains();uiRefreshChrome()}
 }).catch(e=>{
  if(seq!==domListSeq)return;
  domLoading=false;
  if(e.name==='AbortError'){if(me&&tab==='domains'&&!domDetail)uiLoadDomains();return}
  domError=e.message;domLoaded=true;
  uiPaintDomains();
 });
}
function uiDomFiltered(){
 let list=(domList||[]).slice();
 if(domFilter.kind)list=list.filter(d=>uiText(d.kind)===uiText(domFilter.kind));
 if(domFilter.status)list=list.filter(d=>uiText(d.status||d.state)===uiText(domFilter.status));
 return uiDomGroupSort(list);
}
// Group by subscription: main (primary) domain first, then its addons, subdomains and aliases A-Z; groups sorted by main hostname.
function uiDomGroupKey(d){
 const sid=uiText(d.subscription_id);
 if(!sid)return uiText(d.hostname||d.domain).toLocaleLowerCase('tr');
 const main=(domList||[]).find(x=>uiText(x.subscription_id)===sid&&uiText(x.kind)==='primary');
 return uiText((main||d).hostname||(main||d).domain).toLocaleLowerCase('tr')+'\u0000'+sid;
}
function uiDomGroupSort(list){
 const keyed=list.map(d=>({d,g:uiDomGroupKey(d),main:uiText(d.kind)==='primary'?0:1,h:uiText(d.hostname||d.domain).toLocaleLowerCase('tr')}));
 keyed.sort((a,b)=>a.g.localeCompare(b.g,'tr')||a.main-b.main||a.h.localeCompare(b.h,'tr'));
 return keyed.map(k=>k.d);
}
function uiDomMenuBtn(d){
 const host=uiText(d.hostname||d.domain);
 return KatmanMenu.trigger(t('{host} işlemleri',{host}),` data-dom-menu="${esc(d.id)}" data-host="${esc(host)}" data-state="${esc(uiText(d.status||d.state,'active'))}"`);
}
function uiDomIcons(d){
 const sslIcon=d.ssl_enabled?'<span class="dom-ico ok" title="'+esc(t('SSL etkin'))+'">'+icon('lock')+'</span>':'<span class="dom-ico off" title="'+esc(t('SSL kapalı'))+'">'+icon('lock')+'</span>';
 const mail=d.mail_enabled?'<span class="dom-ico" title="'+esc(t('Posta açık'))+'">'+icon('mail')+'</span>':'';
 return `<span class="dom-icons">${sslIcon}${mail}</span>`;
}
function uiDomNameCell(d){
 const host=uiText(d.hostname||d.domain),kind=uiText(d.kind,'primary'),child=kind!=='primary';
 const rt=d.docker_app||d.docker_mode?uiDomainRuntime(d):d.runtime?uiText(UI_RUNTIME_LABEL[d.runtime],d.runtime):'';
 const subline=uiText(UI_DOMAIN_KINDS[kind]||kind,kind)+(rt?' · '+rt:'');
 return '<div class="dom-name">'+(child?'<span class="dom-guide" aria-hidden="true">&#9492;</span>':'')+'<div><strong class="dom-host">'+esc(host)+'</strong><br><small class="muted">'+esc(subline)+'</small></div></div>';
}
/* Alan adı listesi: varsayılan sıra abonelik grubu (uiDomGroupSort); başlığa
 * tıklanınca KatmanTable sütuna göre sıralar. */
function uiDomainsTable(list){
 return KatmanTable.html({id:'domains',rows:list,caption:N_('Alan adları'),search:{placeholder:N_('Hostname veya abonelik ara')},
  searchText:d=>[uiText(d.subscription_name||d.subscription),uiText(d.runtime)].join(' '),
  toolbar:uiSelect('dom-kind',[['',t('Tüm türler')],['primary',t('Birincil')],['addon',t('Addon')],['subdomain',t('Alt alan adı')],['alias',t('Takma ad')]],domFilter.kind,'data-dom-kind aria-label="'+esc(t('Türe göre filtrele'))+'"')+uiSelect('dom-status',[['',t('Tüm durumlar')],['active',t('Aktif')],['suspended',t('Askıda')],['failed',t('Hata')]],domFilter.status,'data-dom-status aria-label="'+esc(t('Duruma göre filtrele'))+'"'),
  onPaint:el=>KatmanMenu.bind(el,'[data-dom-menu]',uiDomMenuItems),
  rowAttrs:d=>'class="row-link '+(uiText(d.kind,'primary')!=='primary'?'dom-child':'dom-main')+'" data-dom-open="'+esc(d.id)+'"',
  empty:uiEmpty(t('Alan adı bulunamadı'),t('Filtreleri değiştirin veya yeni bir alan adı ekleyin.'),me.role!=='customer'?'<button type="button" class="primary" data-domain-wizard>'+esc(t('Alan Adı Ekle'))+'</button>':''),
  columns:[
   {key:'hostname',label:N_('Alan adı'),value:d=>uiText(d.hostname||d.domain),render:uiDomNameCell},
   {key:'owner',label:N_('Abone'),value:d=>uiText(d.owner_username,''),render:d=>d.owner_username?esc(d.owner_username):'<span class="muted">—</span>'},
   {key:'disk',label:N_('Disk Kullanımı'),type:'number',searchable:false,value:d=>d.disk_bytes===null||d.disk_bytes===undefined?null:uiNum(d.disk_bytes),render:d=>esc(d.disk_bytes===null||d.disk_bytes===undefined?'—':uiSubFmtBytes(uiNum(d.disk_bytes)))},
   {key:'traffic',label:N_('Trafik'),type:'number',searchable:false,value:d=>uiNum(d.traffic_month_bytes),render:d=>esc(uiSubFmtBytes(uiNum(d.traffic_month_bytes)))+' <small class="muted">'+esc(t('/ ay'))+'</small>'},
   {key:'status',label:N_('Durum'),searchable:false,value:d=>uiText(d.status||d.state,'active'),render:d=>uiStatusPill(uiText(d.status||d.state,'active'))},
   {key:'',label:'',srLabel:N_('Özellikler'),mobileLabel:N_('Özellikler'),render:uiDomIcons},
   {key:'',label:'',className:'dom-menu-cell',mobileLabel:N_('İşlemler'),render:uiDomMenuBtn}
  ]});
}
function uiDomainsListHtml(){
 const list=uiDomFiltered();
 const table=domLoading&&!domList?uiSkeleton(6,7):uiDomainsTable(list);
 const actions=(me.role!=='customer'?'<button type="button" class="primary" data-domain-wizard>'+esc(t('Alan Adı Ekle'))+'</button>':'')+'<button type="button" class="quiet" data-dom-refresh>'+icon('refresh')+' '+esc(t('Yenile'))+'</button>';
 return `${uiPageHead(t('ALAN ADLARI'),t('Alan Adları'),t('Hostname, abonelik, runtime, SSL ve mail durumu.'),actions)}${domError?`<div class="notice danger"><strong>${esc(t('Alan adları yüklenemedi.'))}</strong><p>${esc(domError)}</p></div>`:''}${uiStripDomains()}<section class="panel">${table}</section>`;
}
function uiPaintDomains(){const c=document.querySelector('#content');if(!c||tab!=='domains'||domDetail)return;c.innerHTML=uiDomainsListHtml();uiBindDomains()}
function uiBindDomains(){
 document.querySelectorAll('[data-domain-wizard]').forEach(b=>b.addEventListener('click',uiOpenDomainWizard));
 document.querySelector('[data-dom-refresh]')?.addEventListener('click',()=>{domLoaded=false;domList=null;uiLoadDomains(true)});
 document.querySelector('[data-dom-kind]')?.addEventListener('change',e=>{domFilter.kind=e.target.value;uiPaintDomains()});
 document.querySelector('[data-dom-status]')?.addEventListener('change',e=>{domFilter.status=e.target.value;uiPaintDomains()});
 const box=document.querySelector('[data-kt="domains"]');
 if(box)box.onclick=e=>{const row=e.target.closest('[data-dom-open]');if(!row||e.target.closest('button,a,input,select'))return;uiOpenDomain(row.dataset.domOpen)};
 KatmanMenu.bind(document,'[data-dom-menu]',uiDomMenuItems);
}
function uiDomMenuItems(btn){
 const id=btn.dataset.domMenu,host=btn.dataset.host||'',state=btn.dataset.state||'active';
 const go=tabKey=>()=>{domDetail=id;domDetailData=null;domDetailError='';domTab=tabKey;uiGo('domains',{keepDetail:true})};
 return [
  {label:t('Ayrıntıları aç'),onSelect:go('general')},
  {label:t('Siteyi aç ↗'),onSelect:()=>window.open('https://'+host,'_blank','noopener,noreferrer')},
  {label:t('Dosyalar'),onSelect:go('files')},
  {label:'DNS',onSelect:go('dns')},
  {label:'SSL',onSelect:go('ssl')},
  {label:t('Mail'),onSelect:go('mail')},
  ...(me.role!=='customer'?[{separator:true},
  {label:state==='suspended'?t('Etkinleştir'):t('Askıya al'),danger:state!=='suspended',onSelect:()=>uiDomStatusDialog(id,host,state)}]:[])
 ];
}
/* Plesk-style domain screen: lands on the domain's Pano (same component as
   the expanded row inside its subscription) with a subscription summary on
   the right; each tool opens in place with a "← Pano" way back. */
let domSubData=null,domRow=null,domFrom=null,domDetailSeq=0;
async function uiOpenDomain(id,keepTab){
 domDetail=id;domDetailData=null;domDetailError='';domSubData=null;domRow=null;if(!keepTab){domTab='dash';domFrom=null}
 uiPaintDomDetail();
 const seq=++domDetailSeq,current=()=>seq===domDetailSeq&&domDetail===id;domDetailLoading=id;
 const r=await uiGetCurrent('/domains/'+encodeURIComponent(id),current);
 const d=r&&!r.error?r.data.domain||r.data:null,sid=d&&d.subscription_id;
 const side=sid?await Promise.all([uiGetCurrent('/subscriptions/'+encodeURIComponent(sid),current),uiGetCurrent('/subscriptions/'+encodeURIComponent(sid)+'/domains',current)]):[];
 if(seq===domDetailSeq)domDetailLoading='';
 if(!r||!me||!current())return;
 domDetailData=d;domDetailError=r.error||'';
 const sub=side[0]&&side[0].data,rows=side[1]&&side[1].data;
 domSubData=sub?sub.subscription||sub:null;domRow=(rows&&rows.domains||[]).find(x=>x.id===id)||null;
 /* A tool of another type (old link, type changed meanwhile) has no page here. */
 if(d&&!KatmanSiteType.has(Object.assign({},d,domRow),domTab))domTab='dash';
 if(tab==='domains'){uiPaintDomDetail();uiRefreshChrome()}
 uiDomPoll();
}
function uiDomainDetailHtml(){
 if(domDetailError)return `${uiPageHead(t('ALAN ADI'),t('Alan adı'),'','<button type="button" class="quiet" data-dom-back>'+esc(t('Geri'))+'</button>')}<div class="notice danger"><strong>${esc(t('Alan adı yüklenemedi.'))}</strong><p>${esc(domDetailError)}</p><button type="button" class="quiet" data-dom-reload>${esc(t('Yeniden dene'))}</button></div>`;
 if(!domDetailData)return `${uiPageHead(t('ALAN ADI'),t('Alan adı'),t('Yükleniyor…'),'<button type="button" class="quiet" data-dom-back>'+esc(t('Geri'))+'</button>')}<section class="panel">${uiSkeleton(5,3)}</section>`;
 const d=domDetailData;
 const host=uiText(d.hostname||d.domain,domDetail);
 const kind=uiText(d.kind,'primary');
 const ssl=uiDomainSsl(d);
 const subName=uiText(d.subscription_name,uiSubNameById(d.subscription_id));
 const runtime=uiDomainRuntime(d);
 const promote=me.role==='superadmin'&&kind==='addon'&&d.site_id?'<button type="button" data-dom-action="promote">'+esc(t('Birincile yükselt'))+'</button>':'';
 const remove=me.role!=='customer'&&kind!=='primary'?'<button type="button" class="danger" data-dom-action="delete">'+esc(t('Sil'))+'</button>':'';
 let body='';
 const tabSpec=window.KatmanDomainTabs&&typeof window.KatmanDomainTabs.has==='function'?window.KatmanDomainTabs.has(domTab):(domTab==='dns'||domTab==='ssl'||domTab==='mail'||domTab==='files');
 if(tabSpec){
  body='<div class="domain-tab-host" data-domain-tab-host><p class="empty">'+esc(t('Sekme yükleniyor…'))+'</p></div>';
 }else{
  body=`${uiDomainStateBanner(d)}<div class="detail-grid"><div class="detail-item"><small>${esc(t('Hostname'))}</small><strong>${esc(host)}</strong></div><div class="detail-item"><small>${esc(t('Tür'))}</small><strong>${esc(uiText(UI_DOMAIN_KINDS[kind]||kind,kind))}</strong></div><div class="detail-item"><small>${esc(t('Abonelik'))}</small><strong>${esc(subName)}</strong></div><div class="detail-item"><small>${esc(t('Runtime'))}</small><strong>${esc(runtime)}</strong></div><div class="detail-item"><small>SSL</small>${uiPill(ssl.label,ssl.tone)}</div><div class="detail-item"><small>${esc(t('Oluşturma'))}</small><strong>${esc(date(d.created_at))}</strong></div>${d.parent?`<div class="detail-item"><small>${esc(t('Üst alan adı'))}</small><strong>${esc(uiText(d.parent.hostname,'—'))}</strong></div>`:''}${d.docroot?`<div class="detail-item wide"><small>${esc(t('Docroot'))}</small><strong>${esc(d.docroot)}</strong></div>`:''}</div>`;
 }
const actions=`<button type="button" class="quiet" data-dom-back>${esc(t('Geri'))}</button>${promote}${remove}`;
 const head=uiPageHead(t('ALAN ADI'),host,uiText(UI_DOMAIN_KINDS[kind]||kind,kind)+' · '+subName,actions);
 if(domTab==='dash')return head+uiDomPanoHtml(d);
 return `${head}<section class="panel dom-tool"><div class="dom-tool-head">${domFrom?`<button type="button" class="quiet dom-tool-back" data-dom-origin>${icon('arrow')} ${esc(t('Aboneliğe dön'))}</button>`:`<button type="button" class="quiet dom-tool-back" data-dom-tab data-tab-key="dash">${icon('arrow')} ${esc(t('Pano'))}</button>`}<h2>${esc(uiDomToolTitle(domTab))}</h2><span class="muted">${esc(host)}</span></div><div class="tab-panel">${body}</div></section>`;
}
function uiDomToolTitle(key){
 const extra={dash:t('Pano'),general:t('Barındırma'),php:t('PHP Ayarları'),deploy:t('Dağıtım'),logs:t('Günlükler'),stats:t('İstatistikler'),docker:t('Konteyner'),wordpress:'WordPress',git:'Git',backups:t('Yedekler')};
 const tb=uiDomainTabs().find(x=>x[0]===key);
 return tb?tb[1]:(extra[key]||key);
}
function uiDomPanoHtml(d){
 const row=domRow?Object.assign({},d,domRow):d;
 const banner=uiDomainStateBanner(d);
 const showBanner=!/>(Hazır|Aktif)</.test(banner);
 const s=domSubData;
 return (showBanner?banner:'')+'<div class="dom-pano"><section class="panel dom-pano-main">'+uiSubRowBody(row,s&&s.hosting)+'</section>'+uiDomSubSide(s,row)+'</div>';
}
/* Erişilebilirlik card placeholder; views/uptime.js fills it after paint. */
function uiDomUptime(d){return d.site_id&&d.kind!=='alias'?`<section class="panel cu-card sub-side-card uptime-card" aria-label="${esc(t('Erişilebilirlik'))}" data-uptime-site="${esc(d.site_id)}"></section>`:''}
function uiDomSubSide(s,d){
 const ql=(ic,label,attrs)=>`<button type="button" class="sub-ql" ${attrs}><span class="sub-ql-icon">${icon(ic)}</span>${esc(label)}</button>`;
 const site=Boolean(d.site_id)&&d.kind!=='alias';
 const wp=KatmanSiteType.has(d,'wordpress')?ql('sites','WordPress','data-sub-tool="wordpress" data-sub-tool-domain="'+esc(d.id)+'"'):'';
 const logs=site?ql('jobs',t('Günlükler'),'data-sub-tool="logs" data-sub-tool-domain="'+esc(d.id)+'"'):'';
 const links='<section class="panel cu-card sub-ql-card sub-side-card" aria-label="'+esc(t('Hızlı erişim'))+'"><h2>'+esc(t('Hızlı Erişim'))+'</h2>'+ql('backups',t('Yedekle ve Geri Yükle'),'data-dom-subtab="backups"')+ql('database',t('Veritabanları'),'data-dom-subtab="databases"')+ql('clock',t('Zamanlanmış Görevler'),'data-dom-subtab="cron"')+ql('mail',t('Posta'),'data-dom-subtab="mail"')+wp+logs+'</section>';
 if(!s)return `<aside class="dom-pano-side">${links}${uiDomUptime(d)}<section class="panel cu-card"><h2>${esc(t('Abonelik Bilgileri'))}</h2><p class="muted">${esc(uiText(d.subscription_name,uiSubNameById(d.subscription_id)))}</p></section></aside>`;
 const kv=(k,v)=>`<div class="cu-kv"><small>${esc(k)}</small><span>${v}</span></div>`;
 const disk=uiSubDisk(s),tr=s.traffic||{};
 const diskMeter=`<div class="sub-meter"><div><small>${esc(t('Disk alanı'))}</small><small>${esc(uiBytes(disk[0]))} / ${esc(disk[1]?uiBytes(disk[1]):t('sınırsız'))}</small></div>${uiBar(disk[0],disk[1])}</div>`;
 const trText=uiSubFmtBytes(uiNum(tr.month_bytes))+(tr.limit_gb?' / '+uiFmtCount(tr.limit_gb)+' GB':' · '+t('sınırsız'));
 const trMeter='<div class="sub-meter"><div><small>'+esc(t('Trafik (bu ay)'))+'</small><small>'+esc(trText)+'</small></div>'+(tr.limit_gb?uiBar(Math.round(uiNum(tr.month_bytes)/1048576),tr.limit_gb*1024,tr.over?'bad':''):'')+'</div>';
 const info=`<section class="panel cu-card dom-sub-info"><h2>${esc(t('Abonelik Bilgileri'))}</h2>${kv(t('Abonelik'),`<button type="button" class="linkish" data-dom-sub-open>${esc(uiSubDomain(s))}</button>`)}${kv(t('Abonelik durumu'),uiStatusPill(uiSubStatus(s)))}${kv(t('Abone'),esc(uiSubOwner(s)))}${kv(t('Servis planı'),esc(uiSubPlanName(s)))}`+'<div class="sub-meters">'+diskMeter+trMeter+'</div>'+`<button type="button" class="linkish" data-dom-sub-open>${icon('chart')} ${esc(t('Aboneliğe git'))}</button></section>`;
 return `<aside class="dom-pano-side">${links}${uiDomUptime(d)}${info}</aside>`;
}
let domTabInstance=null;
function uiDestroyDomainTab(){const inst=domTabInstance;domTabInstance=null;if(inst&&typeof inst.destroy==='function'){try{inst.destroy()}catch(e){}}}
function uiPaintDomDetail(){const c=document.querySelector('#content');if(!c||tab!=='domains'||!domDetail)return;uiDestroyDomainTab();c.innerHTML=uiDomainDetailHtml();uiBindDomDetail();if(window.KatmanUptime)window.KatmanUptime.mountAll(c);KatmanSiteType.mountAll(c);const cr=document.querySelector('#breadcrumb');if(cr)cr.innerHTML=uiBreadcrumb()}
async function uiDomReturn(){const o=domFrom;domFrom=null;if(!o||!o.sub)return;uiDestroyDomainTab();domDetail=null;uiGo('subscriptions');await uiOpenSub(o.sub);if(o.row){subOpenRows={};subOpenRows[o.row]=true;uiPaintSubDetail()}}
async function uiDomGoSub(t){const sid=domDetailData&&domDetailData.subscription_id;if(!sid)return;uiGo('subscriptions');await uiOpenSub(sid);if(t){subTab=t;uiPaintSubDetail()}}
function uiDomainTabCtx(d){return{domainId:d.id,id:d.id,hostname:uiText(d.hostname||d.domain),role:me?me.role:'customer',storage:true,
 api:{request:(method,path,body)=>api(path,method,body)},request:(method,path,body)=>api(path,method,body)}}
function uiDomainTabError(host,message){host.replaceChildren();const box=document.createElement('div');box.className='notice';const strong=document.createElement('strong');strong.textContent=t('Sekme yüklenemedi.');const p=document.createElement('p');p.textContent=message;const retry=document.createElement('button');retry.type='button';retry.className='quiet';retry.setAttribute('data-dom-tab-retry','');retry.textContent=t('Yeniden dene');box.append(strong,p,retry);host.append(box);retry.onclick=()=>uiMountDomainTab()}
function uiMountDomainTab(){
 const host=document.querySelector('[data-domain-tab-host]');if(!host)return;
 const d=domDetailData;if(!d)return;
 const key=domTab,registry=window.KatmanDomainTabs,spec=registry&&typeof registry.get==='function'?registry.get(key):null;
 if(!spec){uiDomainTabError(host,t('Bu sekmenin modülü yüklenemedi. Sayfayı yenileyin.'));return}
 try{
  const ctx=uiDomainTabCtx(d);
  if(typeof spec.render==='function')domTabInstance=spec.render(host,ctx)||null;
  else if(typeof spec.mount==='function')domTabInstance=spec.mount(host,ctx)||null;
  else throw Error(t('Sekme modülü geçersiz.'));
 }catch(e){uiDomainTabError(host,e&&e.message?e.message:t('Bilinmeyen hata.'));if(window.console)console.error(e)}
}
const UI_DOMAIN_STATES={ready:[N_('Hazır'),''],active:[N_('Aktif'),''],failed:[N_('Kurulum başarısız'),'bad'],pending:[N_('Kuruluyor'),'warn'],provisioning:[N_('Kuruluyor'),'warn'],suspended:[N_('Askıda'),'warn'],disabled:[N_('Kapalı'),'warn']};
function uiDomainStateBanner(d){
 const site=d.site_id?sites.find(s=>s.id===d.site_id):null;
 const state=site&&site.kind?site.state:d.status;
 let [label,tone]=UI_DOMAIN_STATES[state]||[uiText(state,'—'),''];label=t(label);
 const failed=state==='failed';
 const reason=failed&&site?siteFailure(site):'';
const canRetry=failed&&site&&me.role!=='customer';
 return `<div class="domain-state"><div><small class="muted">${esc(t('Durum'))}</small> ${uiPill(label,tone)}</div>${canRetry?'<button type="button" class="primary" data-dom-action="retry">'+esc(t('Kurulumu yeniden dene'))+'</button>':''}</div>${failed?`<div class="notice danger"><strong>${esc(t('Site kurulamadı.'))}</strong><p>${esc(reason||t('Kurulum tamamlanamadı.'))}</p></div>`:''}`;
}
function uiBindDomDetail(){
 document.querySelector('[data-dom-back]')?.addEventListener('click',()=>{if(domFrom){uiDomReturn();return}uiDestroyDomainTab();domDetail=null;domDetailData=null;uiLoadDomains(true)});
 document.querySelector('[data-dom-origin]')?.addEventListener('click',uiDomReturn);
 document.querySelector('[data-dom-reload]')?.addEventListener('click',()=>{if(domDetail)uiOpenDomain(domDetail)});
 document.querySelectorAll('[data-dom-goto]').forEach(b=>b.onclick=()=>{domTab=b.dataset.domGoto;uiPaintDomDetail()});
 document.querySelectorAll('[data-dom-tab]').forEach(b=>b.onclick=()=>{domTab=b.dataset.tabKey;uiPaintDomDetail()});
 document.querySelectorAll('[data-dom-action]').forEach(b=>b.onclick=()=>uiDomainAction(b.dataset.domAction,b));
 const c=document.querySelector('#content');
 if(c&&domTab==='dash'){
  c.querySelectorAll('[data-sub-rowtab]').forEach(b=>b.onclick=e=>{e.stopPropagation();subRowTab[b.dataset.subRowtabDomain]=b.dataset.subRowtab;uiPaintDomDetail()});
  c.querySelectorAll('[data-sub-tool]').forEach(b=>b.onclick=e=>{e.stopPropagation();const key=b.dataset.subTool;if(key==='databases'){uiDomGoSub('databases');return}domTab=key;uiPaintDomDetail();document.querySelector('.workspace-main')?.scrollTo(0,0)});
  c.querySelectorAll('[data-shot-src]').forEach(a=>{if(a.firstChild)return;const im=document.createElement('img');im.src=a.dataset.shotSrc;im.alt=a.dataset.shotAlt||'';im.width=320;im.height=200;im.loading='lazy';a.appendChild(im)});
  c.querySelectorAll('[data-sub-shot]').forEach(b=>b.onclick=async e=>{e.stopPropagation();const id=b.dataset.subShot;b.disabled=true;b.textContent=t('Görüntü alınıyor…');try{const r=await api('/domains/'+encodeURIComponent(id)+'/preview/shot','POST');if(r.status==='failed')tell(t('Ekran görüntüsü alınamadı.'),true);else if(r.status==='skipped')tell(r.reason||t('Atlandı.'))}catch(err){tell(err.message,true)}uiSubLoadPreview(id,true)});
  c.querySelectorAll('[data-sub-preview-refresh]').forEach(b=>b.onclick=e=>{e.stopPropagation();uiSubLoadPreview(b.dataset.subPreviewRefresh,true)});
  c.querySelectorAll('[data-dom-subtab]').forEach(b=>b.onclick=()=>uiDomGoSub(b.dataset.domSubtab));
  c.querySelectorAll('[data-dom-sub-open]').forEach(b=>b.onclick=()=>uiDomGoSub(''));
 }
 uiMountDomainTab();
}
async function uiDomainAction(action,btn){
 const d=domDetailData;if(!d)return;
 if(action==='retry'){
  btn.disabled=true;
  try{await api('/sites/'+encodeURIComponent(d.site_id)+'/retry','POST');tell(t('Kurulum yeniden başlatıldı; birkaç saniye sürer.'));const reopen=async(n)=>{try{await load({poll:true})}catch(e){}const site=sites.find(s=>s.id===d.site_id);if(site&&['pending','provisioning'].includes(site.state)&&n<40){setTimeout(()=>reopen(n+1),3000);return}if(domDetail===d.id)await uiOpenDomain(d.id)};setTimeout(()=>reopen(0),3000)}catch(e){tell(e.message,true);btn.disabled=false}
  return;
 }
 if(action==='promote'){
  if(!await uiConfirm({body:N_('Bu addon alan adı birincil alan adı yapılsın mı? Mevcut birincil addon olur.'),confirmLabel:N_('Birincil yap')}))return;
  btn.disabled=true;
  try{await api('/domains/'+encodeURIComponent(d.id)+'/promote','POST');tell(t('Alan adı birincile yükseltildi.'));domLoaded=false;domList=null;if(domDetail===d.id)await uiOpenDomain(d.id);await uiLoadDomains(true)}catch(e){tell(e.message,true);btn.disabled=false}
  return;
 }
 if(action==='delete'){
  const name=uiText(d.hostname||d.domain);
  uiOpenModal({eyebrow:t('ALAN ADI SİLME'),title:t('Alan adını sil'),body:`<div class="notice danger"><strong>${esc(t('Bu işlem geri alınamaz.'))}</strong><p>${esc(t('{ad} alan adı ve ona ait her şey sunucudan kalıcı olarak silinir: site dosyaları, veritabanları, konteyner, mail kutuları, DNS kayıtları ve altındaki alt alan adları. Arşiv tutulmaz; silinen geri getirilemez.',{ad:name}))}</p></div><label class="field"><span>${uiRich(t('Onaylamak için alan adını yazın: {ad}'),{ad:`<code>${esc(name)}</code>`})}</span><input name="confirm" autocomplete="off" spellcheck="false" maxlength="253"></label><p class="form-error" role="alert" hidden></p>`,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="danger" data-modal-action="apply">'+esc(t('Sil'))+'</button>',onAction:async(act,host)=>{
   if(act==='cancel'){uiCloseModal();return}
   const input=host.querySelector('input[name="confirm"]');
   if(!input||input.value.trim()!==name){uiFormError(host,t('Onay metni alan adıyla birebir eşleşmeli.'));return}
   const apply=host.querySelector('[data-modal-action="apply"]');if(apply)apply.disabled=true;
   try{await api('/domains/'+encodeURIComponent(d.id)+'?confirm='+encodeURIComponent(input.value.trim()),'DELETE');tell(t('Alan adı silindi.'));uiCloseModal();domDetail=null;domLoaded=false;domList=null;uiGo('domains')}catch(e){uiFormError(host,e.message);if(apply)apply.disabled=false}
  }});
 }
}
function uiJoinDomain(label,parent){const l=uiText(label).trim().toLowerCase(),p=uiText(parent).trim().toLowerCase();return l&&p?l+'.'+p:l}

async function uiFetchSubDomains(id){
 try{const data=await api('/subscriptions/'+encodeURIComponent(id)+'/domains');return uiArr(data,'domains')}catch(e){return []}
}
async function uiOpenDomainWizard(opts){
 opts=opts&&typeof opts==='object'?opts:{};
 if(me.role==='customer'){tell(t('Alan adı eklemek için yönetici veya bayi yetkisi gerekir.'),true);return}
 if(!subLoaded)await uiLoadSubs(true);
 const subs=subList||[];
 uiWizardOpen=true;
 const preset=opts.subscription_id&&subs.some(x=>String(x.id)===String(opts.subscription_id))?String(opts.subscription_id):'';
 const startKind=['addon','subdomain','alias'].includes(opts.kind)?opts.kind:'';
 const state={step:startKind?1:0,kind:startKind||'addon',hostname:'',label:'',parent_id:'',subscription_id:preset||(subs[0]?String(subs[0].id):''),mail:true,runtime:'php',version:'',domains:[]};
 if(state.subscription_id)state.domains=await uiFetchSubDomains(state.subscription_id);
 const kinds=[['addon',t('Addon alan adı'),t('Aboneliğe ikinci bir alan adı ekler; kendi runtime ve maili olur.')],['subdomain',t('Alt alan adı'),t('Mevcut bir alan adının altında yeni runtime açar (örn. blog.ornek.com).')],['alias',t('Takma ad'),t('Var olan siteye ek hostname bağlar; docroot ve mailbox oluşturmaz.')]];
 const limitKey={addon:'max_addon',subdomain:'max_subdomains',alias:'max_aliases'};
 const usageKey={addon:'addon',subdomain:'subdomains',alias:'aliases'};
 const render=async(step,s)=>{
  const chosen=subs.find(x=>String(x.id)===String(s.subscription_id))||null;
  const limits=chosen?uiSubLimits(chosen):{};
  const usage=chosen?(chosen.usage||{}):{};
  const totalLimit=uiNum(limits.max_domains),totalUsed=uiNum(usage.domains);
  const kindLimit=uiNum(limits[limitKey[s.kind]]),kindUsed=uiNum(usage[usageKey[s.kind]]);
  const over=(totalLimit>0&&totalUsed>=totalLimit)||(kindLimit>0&&kindUsed>=kindLimit);
  const cap=step>=1&&chosen?await uiWizardCapacity(chosen.id):null;
  let warn='';
  if(cap)warn=uiWizardCapNotice(cap,s.kind);
  else if(over)warn=`<div class="notice danger"><strong>${esc(t('Limit dolu.'))}</strong><p>${esc(t('{ad} için alan adı kullanımı {kullanilan}/{sinir}. Yeni kayıt reddedilebilir.',{ad:chosen?uiSubDomain(chosen):t('Abonelik'),kullanilan:uiFmtCount(totalUsed),sinir:totalLimit?uiFmtCount(totalLimit):'—'}))}</p></div>`;
  let body='';
  if(step===0){
   body=`<div class="wizard-steps"><span class="done">1 · ${esc(t('Niyet'))}</span><span>2 · ${esc(t('Alan adı'))}</span><span>3 · ${esc(t('Özet'))}</span></div><div class="intent-grid">${kinds.map(k=>`<button type="button" class="intent-card ${k[0]===s.kind?'selected':''}" data-intent="${esc(k[0])}"><strong>${esc(k[1])}</strong><small>${esc(k[2])}</small></button>`).join('')}</div><p class="form-error" role="alert" hidden></p>`;
  }else if(step===1){
   const subOptions=subs.length?subs.map(x=>[String(x.id),uiSubDomain(x)+' · '+uiSubOwner(x)]):[['',t('Abonelik bulunamadı')]];
   const runtimeTargets=(s.domains||[]).filter(d=>d.site_id&&d.kind!=='alias');
   const parentCandidates=(s.domains||[]).filter(d=>d.site_id&&(d.kind==='primary'||d.kind==='addon'));
   let fields='';
   if(s.kind==='subdomain'){
    const parents=parentCandidates.length?uiSelect('parent_id',parentCandidates.map(d=>[d.id,d.hostname]),s.parent_id,'required'):'<select name="parent_id" required disabled><option value="">'+esc(t('Uygun üst alan adı yok'))+'</option></select>';
    fields=uiField(t('Alt alan adı etiketi'),'<input name="label" required maxlength="63" placeholder="blog" autocomplete="off" spellcheck="false" value="'+esc(s.label)+'">',t('Yalnızca ilk etiket; tam ad üst alan adıyla birleştirilir.'))+uiField(t('Üst alan adı'),parents);
   }else if(s.kind==='alias'){
    const targets=runtimeTargets.length?uiSelect('parent_id',runtimeTargets.map(d=>[d.id,d.hostname]),s.parent_id,'required'):'<select name="parent_id" required disabled><option value="">'+esc(t('Uygun hedef site yok'))+'</option></select>';
    fields=uiField(t('Takma ad (hostname)'),'<input name="hostname" required maxlength="253" placeholder="www.ornek.com" autocomplete="off" spellcheck="false" value="'+esc(s.hostname)+'">',t('Tam nitelikli alan adını girin; port veya yol kullanmayın.'))+uiField(t('Hedef site'),targets);
   }else{
    fields=uiField(t('Tam alan adı'),'<input name="hostname" required maxlength="253" placeholder="ikinci.com" autocomplete="off" spellcheck="false" value="'+esc(s.hostname)+'">',t('Tam nitelikli alan adını girin; port veya yol kullanmayın.'));
   }
   const mail=s.kind==='alias'?'<p class="footnote">'+esc(t('Takma adlar mail kutusu barındırmaz.'))+'</p>':s.kind==='subdomain'?'':`<label class="check-field"><input type="checkbox" name="mail" ${s.mail?'checked':''}> ${esc(t('Mail barındırma etkin'))}</label>`;
   body=`<div class="wizard-steps"><span class="done">1 · ${esc(t('Niyet'))}</span><span class="done">2 · ${esc(t('Alan adı'))}</span><span>3 · ${esc(t('Özet'))}</span></div><div class="wizard-grid">${uiField(t('Abonelik'),uiSelect('subscription_id',subOptions,s.subscription_id,'required'),subs.length?'':t('Önce bir abonelik oluşturun.'))}${fields}</div>${s.kind==='alias'?'':KatmanSiteType.slot()}${mail}${warn}<p class="form-error" role="alert" hidden></p>`;
  }else{
   const parent=(s.domains||[]).find(d=>String(d.id)===String(s.parent_id))||null;
   const full=s.kind==='subdomain'?uiJoinDomain(s.label,parent?parent.hostname:''):s.hostname;
   body=`<div class="wizard-steps"><span class="done">1 · ${esc(t('Niyet'))}</span><span class="done">2 · ${esc(t('Alan adı'))}</span><span class="done">3 · ${esc(t('Özet'))}</span></div>${warn}<div class="wizard-summary"><div class="detail-item"><small>${esc(t('Tür'))}</small><strong>${esc(uiText(UI_DOMAIN_KINDS[s.kind],s.kind))}</strong></div><div class="detail-item"><small>${esc(t('Hostname'))}</small><strong>${esc(full)}</strong></div><div class="detail-item"><small>${esc(t('Abonelik'))}</small><strong>${esc(chosen?uiSubDomain(chosen):'—')}</strong></div>${s.kind!=='alias'?`<div class="detail-item"><small>${esc(t('Site türü'))}</small><strong>${esc(KatmanSiteType.label(s))}</strong></div>`:''}${s.kind!=='addon'?`<div class="detail-item"><small>${esc(s.kind==='alias'?t('Hedef site'):t('Üst alan adı'))}</small><strong>${esc(parent?parent.hostname:'—')}</strong></div>`:''}</div><p class="form-error" role="alert" hidden></p>`;
  }
  const footer=step===0?'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="next">'+esc(t('Devam'))+'</button>':step===1?'<button type="button" class="quiet" data-modal-action="back">'+esc(t('Geri'))+'</button><button type="button" class="primary" data-modal-action="next">'+esc(t('Devam'))+'</button>':'<button type="button" class="quiet" data-modal-action="back">'+esc(t('Geri'))+'</button><button type="button" class="primary" data-modal-action="create">'+esc(t('Alan adını ekle'))+'</button>';
  uiOpenModal({eyebrow:t('ALAN ADI EKLE'),title:t('Alan adı ekle'),size:'wide',wizard:true,body,footer,onAction:async(action,host)=>{
   const read=()=>{const out=Object.assign({},s);host.querySelectorAll('.modal-body input,.modal-body select').forEach(f=>{if(!f.name)return;out[f.name]=f.type==='checkbox'?f.checked:f.value.trim()});return out};
   if(action==='cancel'){uiCloseModal();return}
   if(action==='back'){render(step-1,Object.assign({},s,read()));return}
   if(action==='next'){
    const next=Object.assign({},s,read());
    if(step===1){
     if(next.kind==='subdomain'){
      if(!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(next.label)){uiFormError(host,t('Geçerli bir alt alan adı etiketi girin.'));return}
      if(!next.parent_id){uiFormError(host,t('Bir üst alan adı seçin.'));return}
     }else if(!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(next.hostname)){uiFormError(host,t('Geçerli bir alan adı girin.'));return}
     if(next.kind!=='addon'&&!next.parent_id){uiFormError(host,next.kind==='alias'?t('Bir hedef site seçin.'):t('Bir üst alan adı seçin.'));return}
     if(!next.subscription_id){uiFormError(host,t('Bir abonelik seçin.'));return}
     const wrong=next.kind==='alias'?'':KatmanSiteType.problem(next);if(wrong){uiFormError(host,wrong);return}
    }
    render(step+1,next);return;
   }
   if(action==='create'){
    const data=Object.assign({},s,read());
    const parent=(s.domains||[]).find(d=>String(d.id)===String(data.parent_id))||null;
    const full=data.kind==='subdomain'?uiJoinDomain(data.label,parent?parent.hostname:''):data.hostname;
    if(data.kind==='subdomain'&&parent&&!full.endsWith('.'+parent.hostname)){uiFormError(host,t('Alt alan adı üst alan adının altında olmalı.'));return}
    const btn=host.querySelector('[data-modal-action="create"]');if(btn)btn.disabled=true;
    try{const made=await api('/subscriptions/'+encodeURIComponent(data.subscription_id)+'/domains','POST',{hostname:full,kind:data.kind,parent_id:data.kind==='addon'?null:(data.parent_id||null),mail_enabled:data.kind==='addon'?Boolean(data.mail):false,...(data.kind==='alias'?{}:KatmanSiteType.payload(data))});tell(t('Alan adı eklendi. DNS kayıtları ve mail arka planda hazırlanıyor.'));uiCapCache={};uiCloseModal();domLoaded=false;domList=null;subDomains=null;subDomainsFor=null;subLoaded=false;if(made.app)KatmanOpenDomainTab(made.id,'dash');else if(tab==='subscriptions'&&subDetail&&String(subDetail)===String(data.subscription_id)){subDetailData=null;uiLoadSubDetail(subDetail)}else uiGo('domains')}catch(e){uiFormError(host,e.message);if(btn)btn.disabled=false}
   }
  }});
  document.querySelectorAll('#modal-root [data-intent]').forEach(b=>b.onclick=()=>{
   state.kind=b.dataset.intent;
   render(state.step,Object.assign({},state,{parent_id:'',label:'',hostname:''}));
  });
  KatmanSiteType.mount(document.querySelector('#modal-root [data-site-type]'),{subscription_id:s.subscription_id},s);
  const subSelect=document.querySelector('#modal-root [name="subscription_id"]');
  if(subSelect)subSelect.onchange=async()=>{
   const next=Object.assign({},s,{subscription_id:subSelect.value,parent_id:'',domains:[]});
   next.domains=await uiFetchSubDomains(next.subscription_id);
   render(1,next);
  };
 };
 render(state.step,state);
}
/* Servis planları: KatmanTable (arama/sıralama/sayfalama). Boş limit = Sınırsız. */
function uiPlansHtml(){
 const plans=svcPlans||[];
 const lim=(v,fmt)=>v?fmt(v):t('Sınırsız');
 const active=p=>uiText(p.status||'active')==='active';
 const table=KatmanTable.html({id:'plans',rows:plans,caption:N_('Servis planları'),search:{placeholder:N_('Plan adı veya açıklama ara')},
  onPaint:el=>el.querySelectorAll('[data-plan-edit]').forEach(b=>b.onclick=()=>uiPlanEditor((svcPlans||[]).find(p=>p.key===b.dataset.planEdit))),
  empty:uiEmpty(t('Plan bulunamadı'),t('Servis planı listesi boş. Planlar backend üzerinden tanımlandığında burada görünür.'),''),
  columns:[
   {key:'name',label:N_('Plan'),value:p=>uiText(p.name,p.key||p.id),searchable:true,render:p=>'<strong>'+esc(uiText(p.name,p.key||p.id))+'</strong>'+(p.is_default?' <small class="muted">· '+esc(t('Varsayılan plan'))+'</small>':'')+'<br><small class="muted">'+esc(uiText(p.description,t('Limit şablonu')))+'</small>'},
   {key:'status',label:N_('Durum'),searchable:false,value:p=>active(p)?t('Aktif'):t('Pasif'),render:p=>uiPill(active(p)?t('Aktif'):t('Pasif'),active(p)?'':'warn')},
   {key:'disk',className:'kt-nowrap',label:N_('Disk'),type:'number',searchable:false,value:p=>uiPlanLimits(p).disk_mb||null,render:p=>esc(lim(uiPlanLimits(p).disk_mb,uiBytes))},
   {key:'domains',className:'kt-nowrap',label:N_('Alan adı'),type:'number',searchable:false,value:p=>uiPlanLimits(p).domains||null,render:p=>esc(lim(uiPlanLimits(p).domains,uiFmtCount))},
   {key:'sites',className:'kt-nowrap',label:N_('Site'),type:'number',searchable:false,value:p=>uiPlanLimits(p).sites||null,render:p=>esc(lim(uiPlanLimits(p).sites,uiFmtCount))},
   {key:'mailboxes',className:'kt-nowrap',label:N_('Mail'),type:'number',searchable:false,value:p=>uiPlanLimits(p).mailboxes||null,render:p=>esc(lim(uiPlanLimits(p).mailboxes,uiFmtCount))},
   {key:'databases',className:'kt-nowrap',label:N_('Veritabanı'),type:'number',searchable:false,value:p=>uiPlanLimits(p).databases||null,render:p=>esc(lim(uiPlanLimits(p).databases,uiFmtCount))},
   {key:'traffic',className:'kt-nowrap',label:N_('Trafik'),type:'number',searchable:false,value:p=>(p.limits||{}).max_traffic_gb||null,render:p=>esc(lim((p.limits||{}).max_traffic_gb,v=>t('{n} GB/ay',{n:uiFmtCount(v)})))},
   {key:'',label:N_('Diğer limitler'),render:p=>'<small>'+esc([t('Veritabanı alanı: {sinir}',{sinir:lim((p.limits||{}).max_db_mb,uiBytes)}),t('Posta alanı: {sinir}',{sinir:lim((p.limits||{}).max_mail_mb,uiBytes)})].concat(UI_PLAN_COUNT_FIELDS.map(([k,label])=>t(label.replace(' (abonelik toplamı)',''))+': '+uiCountLimit((p.limits||{})[k]))).join(' · '))+'</small>'},
   {key:'',label:'',mobileLabel:N_('İşlemler'),className:'kt-nowrap',render:p=>me.role==='superadmin'?'<button type="button" class="quiet" data-plan-edit="'+esc(p.key)+'">'+esc(t('Düzenle'))+'</button>':''}
  ]});
 return `${uiPageHead(t('SERVİS PLANLARI'),t('Servis planları'),t('Plan limit şablonları; abonelikler bu limitlerin anlık görüntüsünü taşır.'),(me.role==='superadmin'?'<button type="button" class="primary" data-plan-new>'+icon('plus')+' '+esc(t('Plan Ekle'))+'</button>':'')+'<button type="button" class="quiet" data-plans-refresh>'+icon('refresh')+' '+esc(t('Yenile'))+'</button>')}${svcPlansError?`<div class="notice danger"><strong>${esc(t('Planlar yüklenemedi.'))}</strong><p>${esc(svcPlansError)}</p></div>`:''}${uiStripPlans(plans)}<section class="panel">${table}</section>`;
}
/* Count limits (migration 067): empty = unlimited, 0 = not allowed. */
const UI_PLAN_COUNT_FIELDS=[['max_cron',N_('Zamanlanmış görev (abonelik toplamı)')],['max_ftp_users',N_('FTP/SFTP hesabı')],['max_apps',N_('Node.js / Python / .NET uygulaması')],['max_containers',N_('Docker uygulaması')],['max_public_ports',N_('İnternete açık Docker portu')]];
function uiSubCountFields(l){return UI_PLAN_COUNT_FIELDS.map(([k,label])=>uiField(t(label),'<input type="number" name="'+esc(k)+'" min="0" max="1000000" placeholder="'+esc(t('Sınırsız'))+'" value="'+esc(l[k]===undefined&&(k==='max_public_ports'||k==='max_ftp_users')?'0':l[k]===null||l[k]===undefined?'':String(l[k]))+'">',t('Boş = sınırsız, 0 = izin yok.'))).join('')}
function uiCountLimit(v){return v===null||v===undefined||v===''?t('Sınırsız'):uiNum(v)?uiFmtCount(v):t('Yok')}
const UI_PLAN_FIELDS=[['max_disk_mb',N_('Disk alanı (MB)')],['max_traffic_gb',N_('Aylık trafik (GB, 0 = sınırsız)')],['max_db_mb',N_('Veritabanı toplamı (MB)')],['max_mail_mb',N_('Posta toplamı (MB)')],['max_docker_ram_mb',N_('Docker RAM havuzu (MB)')],['max_domains',N_('Alan adı (toplam)')],['max_addon',N_('Ek alan adı')],['max_subdomains',N_('Alt alan adı')],['max_aliases',N_('Takma alan adı')],['max_sites',N_('Site / çalışma ortamı')],['max_mailboxes',N_('Posta kutusu')],['max_databases',N_('Veritabanı')]];
/* Help text of the size pools (docs/service-plans.md §9). */
const UI_PLAN_HELP=uiLazyT({max_db_mb:N_('Aboneliğin tüm MariaDB veritabanlarının toplam boyutu; 0 = sınırsız. Disk havuzundan ayrıdır. Sınırın %5 üzerinde veritabanlarına yazma kapanır (okuma ve silme açık kalır), sınırın altına inince kendiliğinden açılır.'),max_docker_ram_mb:N_('Aboneliğin Docker uygulamalarına verilebilecek toplam RAM; 0 = sınırsız.'),max_mail_mb:N_('Aboneliğin posta kutularına verilebilecek toplam kota; 0 = sınırsız. Disk havuzundan ayrıdır. Yeni kutu veya kota artışı kalan alanı aşamaz; her kutuyu Dovecot ayrıca sınırlar.')});
/* Plan prices per enabled currency and period (billing_api.py); empty = no price. */
function uiPlanPriceFields(plan,data){
 if(!data)return '';
 const cur=(data.currencies||[]),prices=data.prices||[];
 if(!cur.length)return '';
 const val=(c,p)=>{const hit=plan?prices.find(x=>x.plan_key===plan.key&&x.currency===c&&x.period===p):null;return hit?hit.amount:''};
 return '<fieldset class="plan-kinds"><legend>'+esc(t('Fiyatlar (KDV hariç; boş = fiyat yok)'))+'</legend><div class="wizard-grid">'+cur.map(c=>[['monthly',t('Aylık')],['yearly',t('Yıllık')]].map(([p,pl])=>uiField(pl+' · '+c.code,'<input name="price_'+esc(c.code)+'_'+p+'" inputmode="decimal" maxlength="16" value="'+esc(val(c.code,p))+'">')).join('')).join('')+'</div></fieldset>';
}
function uiPlanPriceValues(host,data){
 const out=[];if(!data)return out;
 for(const c of (data.currencies||[]))for(const p of ['monthly','yearly']){const el=host.querySelector('[name="price_'+c.code+'_'+p+'"]');if(!el)continue;const v=el.value.trim().replace(/\s/g,'').replace(',','.');if(v&&!/^\d{1,12}(\.\d{1,2})?$/.test(v))return null;out.push({currency:c.code,period:p,amount:v||null})}
 return out;
}
/* Per-plan resource profile (migration 065): Micro/Small fill the fields,
   any hand edit makes it "Özel". Values are per-site ceilings, not reservations
   (only the two reserve_* fields feed the admission counter). */
const UI_PROFILE_FIELDS=[
 ['ram_mb',N_('RAM tavanı'),'MB',N_('Site slice MemoryMax. Tavan, rezerv değil.')],
 ['cpu_percent',N_('CPU tavanı'),'%',N_('CPUQuota; 100 = 1 çekirdek. Tavan, rezerv değil.')],
 ['tasks_max',N_('Süreç sayısı'),'adet',N_('TasksMax; en az PHP işçisi + 2.')],
 ['php_max_children',N_('PHP işçisi'),'adet',N_('Aynı anda işlenen PHP isteği (pm.max_children).')],
 ['php_memory_limit_mb',N_('PHP memory_limit'),'MB',N_('Tek istek başına; RAM tavanını aşamaz.')],
 ['upload_max_mb',N_('Yükleme sınırı'),'MB','upload_max_filesize.'],
 ['post_max_mb',N_('POST sınırı'),'MB',N_('post_max_size; yükleme sınırından küçük olamaz.')],
 ['request_timeout_s',N_('İstek süresi'),'sn',N_('max_execution_time; FPM isteği 5 sn sonra keser (60 → 65).')],
 ['container_ram_mb',N_('Uygulama belleği'),'MB',N_('Node.js, Python ya da .NET uygulamasının belleği. Tavan, rezerv değil.')],
 ['container_cpu_millis',N_('Uygulama işlemcisi'),'milliCPU',N_('1000 = 1 çekirdek. Tavan, rezerv değil.')],
 ['reserve_ram_mb',N_('Kapasite rezervi RAM'),'MB',N_('Yalnız yeni site kabul sayacına düşer; gerçekten ayrılmaz.')],
 ['reserve_cpu_millis',N_('Kapasite rezervi CPU'),'milliCPU',N_('Yalnız yeni site kabul sayacına düşer; gerçekten ayrılmaz.')]];
const UI_PROFILE_TEMPLATES={micro:{ram_mb:512,cpu_percent:25,tasks_max:32,php_max_children:4,php_memory_limit_mb:256,upload_max_mb:8,post_max_mb:10,request_timeout_s:60,container_ram_mb:128,container_cpu_millis:250,reserve_ram_mb:128,reserve_cpu_millis:250},small:{ram_mb:1024,cpu_percent:50,tasks_max:64,php_max_children:8,php_memory_limit_mb:512,upload_max_mb:16,post_max_mb:20,request_timeout_s:60,container_ram_mb:256,container_cpu_millis:500,reserve_ram_mb:256,reserve_cpu_millis:500}};
const UI_PROFILE_BOUNDS={ram_mb:[128,4096],cpu_percent:[5,100],tasks_max:[4,512],php_max_children:[1,32],php_memory_limit_mb:[64,2048],upload_max_mb:[1,512],post_max_mb:[1,1024],request_timeout_s:[5,600],container_ram_mb:[64,4096],container_cpu_millis:[100,4000],reserve_ram_mb:[16,4096],reserve_cpu_millis:[10,4000]};
let uiProfileTemplates=UI_PROFILE_TEMPLATES,uiProfileBounds=UI_PROFILE_BOUNDS;
function uiProfileLabel(k){const f=UI_PROFILE_FIELDS.find(x=>x[0]===k);return f?t(f[1])+' ('+t(f[2])+')':k}
function uiProfileTemplateOf(v){for(const name of ['micro','small']){const t=uiProfileTemplates[name]||{};if(UI_PROFILE_FIELDS.every(([k])=>Number(v[k])===Number(t[k])))return name}return 'custom'}
function uiPlanProfileSection(plan){
 const values=(plan&&plan.profile_values)||uiProfileTemplates[(plan&&plan.profile)||'micro']||UI_PROFILE_TEMPLATES.micro;
 const tpl=uiProfileTemplateOf(values);
 const fields=UI_PROFILE_FIELDS.map(([k,label,unit,help])=>{const b=uiProfileBounds[k]||[0,1000000];return uiField(t(label)+' ('+t(unit)+')','<input type="number" name="pf_'+k+'" data-profile-field="'+k+'" min="'+b[0]+'" max="'+b[1]+'" step="1" required value="'+esc(String(values[k]))+'">',t(help)+' '+t('Aralık {en_az}–{en_cok}.',{en_az:b[0],en_cok:b[1]}))}).join('');
 return '<fieldset class="plan-kinds plan-profile"><legend>'+esc(t('Kaynak profili'))+'</legend><p class="muted">'+esc(t('Bu plandaki her sitenin kaynak tavanı (tavan, rezerv değil): boştaki site RAM ve CPU kullanmaz. Micro ve Small hazır şablondur; bir değeri değiştirince profil “Özel” olur. Mevcut abonelikler “Planı eşitle” ile güncellenir; müşterinin tavan altındaki PHP ayarları korunur, tavanı aşanlar düşürülür.'))+'</p><div class="wizard-grid">'+uiField(t('Şablon'),uiSelect('profile_template',[['micro','Micro'],['small','Small'],['custom',t('Özel')]],tpl,'data-profile-template'),t('Micro / Small seçmek alanları doldurur.'))+fields+'</div></fieldset>';
}
function uiBindPlanProfile(host){
 if(!host)return;
 const sel=host.querySelector('[data-profile-template]');if(!sel)return;
 const inputs=[...host.querySelectorAll('[data-profile-field]')];
 sel.addEventListener('change',()=>{const t=uiProfileTemplates[sel.value];if(!t)return;inputs.forEach(i=>{i.value=String(t[i.dataset.profileField])})});
 inputs.forEach(i=>i.addEventListener('input',()=>{const v={};inputs.forEach(x=>{v[x.dataset.profileField]=x.value});sel.value=uiProfileTemplateOf(v)}));
}
/* {profile?, profile_values} for the API, or a Turkish validation message. */
function uiPlanProfileValues(host){
 const v={};
 for(const [k,label] of UI_PROFILE_FIELDS){
  const el=host.querySelector('[name="pf_'+k+'"]');if(!el)return {};
  const n=Number(el.value),b=uiProfileBounds[k]||[0,1000000];
  if(el.value.trim()===''||!Number.isInteger(n))return t('{etiket} tam sayı olmalı.',{etiket:t(label)});
  if(n<b[0]||n>b[1])return t('{etiket} {en_az} ile {en_cok} arasında olmalı.',{etiket:t(label),en_az:b[0],en_cok:b[1]});
  v[k]=n;
 }
 if(v.post_max_mb<v.upload_max_mb)return t('POST sınırı yükleme sınırından küçük olamaz.');
 if(v.php_memory_limit_mb>v.ram_mb)return t('PHP memory_limit RAM tavanını aşamaz.');
 if(v.tasks_max<v.php_max_children+2)return t('Süreç sayısı en az PHP işçisi + 2 olmalı.');
 if(v.reserve_ram_mb>Math.max(v.ram_mb,v.container_ram_mb))return t('Kapasite rezervi RAM tavanından büyük olamaz.');
 if(v.reserve_cpu_millis>Math.max(v.cpu_percent*10,v.container_cpu_millis))return t('Kapasite rezervi CPU tavanından büyük olamaz.');
 const tpl=uiProfileTemplateOf(v);
 return tpl==='custom'?{profile_values:v}:{profile:tpl,profile_values:v};
}
async function uiPlanEditor(plan){
 let priceData=null;
 if(me.role==='superadmin'){try{priceData=await api('/billing/plan-prices'+(plan?'?plan_key='+encodeURIComponent(plan.key):''))}catch(e){priceData=null}}
 const prices=uiPlanPriceFields(plan,priceData);
 const l=plan?(plan.limits||{}):{max_disk_mb:2048,max_traffic_gb:0,max_domains:10,max_addon:2,max_subdomains:4,max_aliases:3,max_sites:3,max_mailboxes:20,max_databases:5};
 const kinds=(l.hosting_kinds||['standard','mail_only','dns_only']);
 const body=`<form data-modal-form class="wizard-grid">${uiField(t('Plan adı'),'<input name="name" maxlength="80" required value="'+esc(plan?plan.name:'')+'">')}${UI_PLAN_FIELDS.map(([k,label])=>uiField(t(label),'<input type="number" name="'+k+'" min="0" max="1000000" required value="'+esc(String(l[k]!==undefined?l[k]:0))+'">',UI_PLAN_HELP[k]||'')).join('')}${uiSubCountFields(l)}<fieldset class="plan-kinds"><legend>${esc(t('Barındırma türleri'))}</legend>${['standard','mail_only','dns_only'].map(k=>`<label class="check-field"><input type="checkbox" name="kind_${esc(k)}" ${kinds.includes(k)?'checked':''}> ${esc(UI_HOSTING_KINDS[k])}</label>`).join('')}</fieldset><label class="check-field"><input type="checkbox" name="is_default" ${plan&&plan.is_default?'checked':''}> ${esc(t('Varsayılan plan'))}</label>${uiPlanProfileSection(plan)}${prices}</form><p class="muted">${esc(t('Alan adı toplamı; ek + alt + takma alan adı + 1 birincil alan adını karşılamalı. Mevcut abonelikler değişmez; abonelik sayfasındaki “Planı eşitle” ile uygulanır.'))}</p><p class="form-error" role="alert" hidden></p>`;
 uiOpenModal({eyebrow:t('SERVİS PLANI'),title:plan?plan.name:t('Yeni plan'),size:'wide',body,footer:'<button type="button" class="quiet" data-modal-action="cancel">'+esc(t('Vazgeç'))+'</button><button type="button" class="primary" data-modal-action="save">'+esc(t('Kaydet'))+'</button>',onAction:async(action,host,btn)=>{
  if(action==='cancel'){uiCloseModal();return}
  const f=n=>host.querySelector('[name="'+n+'"]');
  const limits={};for(const [k] of UI_PLAN_FIELDS){const v=Number(f(k).value);if(!Number.isInteger(v)||v<0){uiFormError(host,t('Limitler sıfır veya pozitif tam sayı olmalı.'));return}limits[k]=v}
  for(const [k] of UI_PLAN_COUNT_FIELDS){const raw=f(k).value.trim();if(raw===''){limits[k]=null;continue}const v=Number(raw);if(!Number.isInteger(v)||v<0){uiFormError(host,t('Sayı sınırları boş (sınırsız) ya da sıfır/pozitif tam sayı olmalı.'));return}limits[k]=v}
  limits.hosting_kinds=['standard','mail_only','dns_only'].filter(k=>f('kind_'+k).checked);
  if(!limits.hosting_kinds.length){uiFormError(host,t('En az bir barındırma türü seçin.'));return}
  if(limits.max_addon+limits.max_subdomains+limits.max_aliases+1>limits.max_domains){uiFormError(host,t('Alan adı toplamı, ek + alt + takma + 1 birincil alan adından az olamaz.'));return}
  const name=f('name').value.trim();if(!name){uiFormError(host,t('Plan adı girin.'));return}
  const priceList=uiPlanPriceValues(host,priceData);if(priceList===null){uiFormError(host,t('Fiyatlar geçerli tutar olmalı (en çok 2 ondalık).'));return}
  const prof=uiPlanProfileValues(host);if(typeof prof==='string'){uiFormError(host,prof);return}
  btn.disabled=true;
  try{let saved;if(plan)saved=await api('/service-plans/'+encodeURIComponent(plan.key),'PATCH',{name,limits,...prof,is_default:f('is_default').checked});else saved=await api('/service-plans','POST',{name,limits,...prof,is_default:f('is_default').checked});if(priceList.length&&saved&&saved.key)await api('/billing/plan-prices/'+encodeURIComponent(saved.key),'PUT',{prices:priceList});uiCloseModal();tell(plan?t('Plan güncellendi.'):t('Plan eklendi.'));svcPlansLoaded=false;await uiLoadPlans();uiPaintPlans()}catch(e){uiFormError(host,e.message);btn.disabled=false}
 }});
 uiBindPlanProfile(document.querySelector('#modal-root'));
}
function uiPaintPlans(){
 const c=document.querySelector('#content');if(!c||tab!=='plans')return;
 c.innerHTML=uiPlansHtml()+'<div id="plan-addons-host"></div>';
 const addonsHost=document.querySelector('#plan-addons-host');if(addonsHost&&window.KatmanAddons)window.KatmanAddons.mountPlans(addonsHost,me);
 document.querySelector('[data-plan-new]')?.addEventListener('click',()=>uiPlanEditor(null));
 document.querySelectorAll('[data-plan-edit]').forEach(b=>b.onclick=()=>uiPlanEditor((svcPlans||[]).find(p=>p.key===b.dataset.planEdit)));
 document.querySelector('[data-plans-refresh]')?.addEventListener('click',()=>{svcPlansLoaded=false;uiLoadPlans().then(uiPaintPlans)});
}
function uiDatabasesHtml(){
 const c=uiCounts||uiFallbackCounts();
 const table=KatmanTable.html({id:'databases',rows:sites||[],caption:N_('Site bazlı veritabanları'),search:{placeholder:N_('Site ara')},
  empty:uiEmpty(t('Site yok'),t('Veritabanı yönetmek için önce bir site oluşturun.'),''),
  columns:[
   {key:'domain',label:N_('Site'),render:s=>'<strong>'+esc(s.domain)+'</strong>'},
   {key:'kind',label:N_('Runtime'),value:s=>UI_RUNTIME_LABEL[uiText(s.kind,'php')]||s.kind},
   {key:'state',label:N_('Durum'),searchable:false,value:s=>uiText(s.state,'ready'),render:s=>uiStatusPill(uiText(s.state,'ready'))},
   {key:'',label:N_('İşlem'),render:s=>s.subscription_id?'<button type="button" class="quiet" data-open-subdb="'+esc(s.subscription_id)+'">'+esc(t('Veritabanlarını yönet'))+'</button>':'<button type="button" class="quiet" data-go="sites">'+esc(t('Site kartında yönet'))+'</button>'}
  ]});
 return `${uiPageHead(t('VERİTABANLARI'),t('Veritabanları'),t('Abonelik ve site başına veritabanı kullanımı. Site başına en fazla 3 veritabanı.'),'<button type="button" class="quiet" data-go="sites">'+esc(t('Siteleri aç'))+'</button>')}<div class="stat-grid tight">${uiStat(t('Veritabanı'),uiFmtCount(c.dbs),t('Toplam tanımlı'),'database','')}${uiStat(t('Site'),uiFmtCount((sites||[]).length),t('Veritabanı sahibi olabilir'),'sites','')}</div><section class="panel"><div class="panel-head"><h2>${esc(t('Site bazlı görünüm'))}</h2><span class="muted">${esc(t('Parola ve döküm işlemleri site kartındadır.'))}</span></div>${table}</section>`;
}
function uiPlaceholderHtml(key){
 const p=UI_PLACEHOLDER[key]||{title:N_('Bölüm'),desc:N_('Bu bölüm hazırlanıyor.'),icon:'layers'};
  return `${uiPageHead(t('BÖLÜM'),t(p.title),t(p.desc),'')}<section class="panel">${uiEmpty(t('{ad} hazırlanıyor',{ad:t(p.title)}),'','<button type="button" class="quiet" data-go="dashboard">'+esc(t('Genel duruma dön'))+'</button>')}</section>`;
}
/* One button per own domain, opening that domain's tool directly. */
function uiDomToolSites(tool,text){
 const list=(domList||[]).filter(d=>d.site_id&&d.kind!=='alias');
 if(!list.length)return uiEmpty(t('Site yok'),t('Hesabınıza atanmış site yok. Bayiniz veya yöneticinizle iletişime geçin.'),'');
 return `<p class="muted">${esc(text)}</p><div class="row sub-backup-sites">${list.map(d=>`<button type="button" class="quiet" data-tool-site="${esc(d.id)}" data-tool-key="${esc(tool)}">${icon(tool)} ${esc(d.hostname)}</button>`).join('')}</div>`;
}
function uiCustomerMailHtml(){
 const c=uiCounts||uiFallbackCounts();
 return `${uiPageHead(t('MAIL'),t('Mail'),t('Aboneliğinize bağlı posta kutuları ve mail etkin alan adları.'),'<button type="button" class="quiet" data-go="domains">'+esc(t('Alan adlarını aç'))+'</button>')}<div class="stat-grid tight">${uiStat(t('Posta kutusu'),uiFmtCount(c.mailboxes),t('Tanımlı mailbox'),'mail','')}${uiStat(t('Mail alan adı'),uiFmtCount((domList||[]).filter(d=>d.mail_enabled).length),t('Mail etkin'),'domain','')}</div><section class="panel">${uiDomToolSites('mail',t('Posta kutularını yönetmek için bir alan adı seçin:'))}</section>`;
}
function uiCustomerBackupsHtml(){
 const last=uiLastBackup();
 return `${uiPageHead(t('YEDEKLER'),t('Yedekler'),t('Sitelerinizin yedekleri.'),'')}<div class="stat-grid tight">${uiStat(t('Son yedek'),last?uiStatusLabel(last.status):t('Kayıt yok'),last?last.at:t('Henüz yedek alınmadı'),'backups',last?(uiTone(last.status)||'ok'):'warn')}</div><section class="panel">${uiDomToolSites('backups',t('Yedek alma, indirme ve geri yükleme site bazında yapılır. Bir site seçin:'))}</section>`;
}
const UI_NEW_ROUTES=['dashboard','subscriptions','domains','plans','customers','resellers','databases','extensions','profile','connections','dns-tunnel','updates','settings','api-token','notifications','cloudflare','metrics','capacity'];
function uiRenderNew(){
 if(me.role!=='superadmin'&&(tab==='mail'||tab==='backups')){
  const host=document.querySelector('#content');
  if(!host)return true;
  host.innerHTML=tab==='mail'?uiCustomerMailHtml():uiCustomerBackupsHtml();
  if(!domList)uiFetchDomains().then(list=>{domList=list;if(host.isConnected&&(tab==='mail'||tab==='backups'))uiRenderNew()}).catch(e=>{domList=domList||[];tell(e.message,true)});
  host.querySelectorAll('[data-tool-site]').forEach(b=>b.onclick=()=>window.KatmanOpenDomainTab(b.dataset.toolSite,b.dataset.toolKey));
  updateHealthBanner();
  return true;
 }
 const page=window.KatmanPages&&typeof window.KatmanPages.get==='function'?window.KatmanPages.get(tab):null;
 if(page){
  const host=document.querySelector('#content');
  if(!host)return true;
  if(uiPageKey!==tab||!uiPageInstance||uiPageHostEl!==host){
   uiDestroyPage();
   uiPageKey=tab;
   uiPageHostEl=host;
   try{uiPageInstance=page.render(host,{key:tab,me:me})||null}
   catch(e){uiPageInstance=null;uiDestroyPage();host.innerHTML=`<div class="notice danger"><strong>${esc(t('Sayfa yüklenemedi.'))}</strong><p>${esc(e&&e.message?e.message:t('Bilinmeyen hata.'))}</p><button type="button" class="quiet" data-page-retry>${esc(t('Tekrar dene'))}</button></div>`;const retry=host.querySelector('[data-page-retry]');if(retry)retry.onclick=()=>{uiPageKey='';load()}}
  }
  updateHealthBanner();
  uiPaintBars();
  return true;
 }
 if(UI_NEW_ROUTES.indexOf(tab)<0)return false;
 const c=document.querySelector('#content');
 if(!c)return true;
 if(tab==='dashboard'){c.innerHTML=uiDashboardView();uiBindDashboard()}
 else if(tab==='subscriptions'){
  if(subDetail){
   if(!subDetailData&&!subDetailError&&subDetailLoading!==subDetail)uiLoadSubDetail(subDetail);
   c.innerHTML=uiSubDetailHtml();uiBindSubDetail();
  }else{
   if(!subLoaded&&!subLoading)uiLoadSubs();
   uiPaintSubs();
  }
 }
 else if(tab==='domains'){
  if(domDetail){
   if(!domDetailData&&!domDetailError&&domDetailLoading!==domDetail)uiOpenDomain(domDetail,true);
   c.innerHTML=uiDomainDetailHtml();uiBindDomDetail();
  }else{
   if(!domLoaded&&!domLoading)uiLoadDomains();
   c.innerHTML=uiDomainsListHtml();uiBindDomains();
  }
 }
 else if(tab==='plans'){if(!svcPlansLoaded)uiLoadPlans().then(()=>{if(tab==='plans')uiPaintPlans()});uiPaintPlans()}
 else if(tab==='databases'){c.innerHTML=uiDatabasesHtml()}
 else {c.innerHTML=uiPlaceholderHtml(tab)}
 uiPaintBars();
 updateHealthBanner();
 return true;
}
function uiHoldRender(){return Boolean(uiModal)||uiWizardOpen}
Object.assign(names,{dashboard:N_('Genel durum'),subscriptions:N_('Abonelikler'),domains:N_('Alan Adları'),plans:N_('Servis Planları'),billing:N_('Ödemeler'),'email-notifications':N_('E-posta Bildirimleri'),customers:N_('Müşteriler'),resellers:N_('Bayiler'),databases:N_('Veritabanları'),extensions:N_('Uzantılar'),profile:N_('Profil ve Tercihler'),password:N_('Şifre Değiştir'),connections:N_('Ek servis bağlantıları'),'dns-tunnel':N_('DNS ve tünel'),updates:N_('Güvenlik ve Güncellemeler'),settings:N_('Araçlar ve Ayarlar'),'api-token':N_('API tokenları'),notifications:N_('Bildirimler'),cloudflare:'Cloudflare',metrics:N_('İstatistikler'),capacity:N_('Kapasite ve doluluk'),health:N_('Sağlık'),'security-overview':N_('Güvenlik Özeti'),firewall:N_('Güvenlik Duvarı'),'host-services':N_('Servisler'),wordpress:'WordPress',nodejs:'Node.js',python:'Python',dotnet:'.NET',docker:'Docker'});
/* Theme/language changes repaint what already shows text. */
if(window.KatmanTheme)window.KatmanTheme.onChange(()=>{document.querySelectorAll('.user-pop [data-theme-toggle]').forEach(b=>{b.textContent=uiThemeMenuLabel()})});
if(window.KatmanI18n)window.KatmanI18n.onChange(()=>{if(me){uiDestroyPage();if(!uiHoldRender())load()}else if(document.querySelector('#login'))loginView()});
window.KatmanPrefsUi={save:uiPrefsSave,landingOptions:uiLandingOptions,themeLabel:uiThemeLabel,languages:()=>((uiPrefOptions&&uiPrefOptions.languages)||[{code:'tr',label:t('Türkçe')}])};
try{uiMenuCollapsed=localStorage.getItem('clp_nav_collapsed')==='1'}catch(e){}
/* "Şifre Değiştir" is the profile screen focused on the password card. The
 * module registers after app.js, so the lookup happens at render time. */
if(window.KatmanPages&&typeof window.KatmanPages.register==='function'){
 window.KatmanPages.register('password',{key:'password',label:N_('Şifre Değiştir'),render:function(host,ctx){
  const page=window.KatmanPages.get('profile');
  if(!page)return null;
  const instance=page.render(host,ctx);
  window.setTimeout(function(){const form=host.querySelector('#prof-password');if(form){form.scrollIntoView({block:'center',behavior:'auto'});const input=form.querySelector('input');if(input)input.focus()}},80);
  return instance;
 }});
}
/* WordPress page rows link back to the domain card's WordPress tab. */
window.KatmanOpenSubscription=async function(id,tabKey){if(!id)return;uiGo('subscriptions');await uiOpenSub(String(id));if(tabKey){subTab=tabKey;uiPaintSubDetail()}};
window.KatmanOpenDomainTab=function(id,tabKey){if(!id)return;domDetail=id;domDetailData=null;domDetailError='';domTab=tabKey||'wordpress';uiGo('domains',{keepDetail:true})};
// UI-SHELL-END
