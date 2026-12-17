'use strict';
const $=s=>document.querySelector(s), view=$('#view'),modal=$('dialog'),notice=$('#notice');
let state={},page='boxes',domain='',timer,waiting=false;
function esc(s){return String(s??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'","&#39;")}
function field(name,title,type='text',placeholder='',value='',extra='required'){
return '<label>'+title+'<input name="'+name+'" type="'+type+'" placeholder="'+esc(placeholder)+'" value="'+esc(value)+'" '+extra+'></label>'}
const pw=()=>field('password','كلمة المرور الجديدة','password','14 حرفًا على الأقل','','required minlength="14" maxlength="100" autocomplete="new-password"');
const token=()=>field('token','مفتاح Hostinger API','password','','','required autocomplete="off"');
const user=()=>field('user','اسم الحساب قبل @','text','info','','required pattern="[a-z0-9][a-z0-9_\\-]{0,62}"');
const dn=()=>field('domain','اسم النطاق','text','example.com');
const btn=(action,title,primary=false)=>'<button data-do="'+action+'" class="'+(primary?'primary':'')+'">'+title+'</button>';
function form(a,content,title){return '<form data-task="'+a+'">'+content+'<button class="primary">'+title+'</button></form>'}
function note(s,bad=false){notice.hidden=!s;notice.textContent=s;notice.className=bad?'bad':''}
async function api(x){
 const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(x)});
 if(r.status===401){login();return null}
 if(!r.headers.get('content-type')?.includes('json'))throw Error('راجع عنوان PANEL_ORIGIN واتصال الخادم');
 const y=await r.json();if(y.error)throw Error(y.error);return y
}
function login(){clearTimeout(timer);modal.close();state={};domain='';page='boxes';$('nav').hidden=$('#out').hidden=true;note('');
 view.innerHTML='<div class="panel pad compact"><h1>دخول المسؤول</h1><p>استخدم كلمة مرور لوحة الإدارة التي حصلت عليها أثناء التثبيت.</p>'+form('login',field('password','كلمة مرور الإدارة','password','','','required autocomplete="current-password"'),'تسجيل الدخول')+'</div>'}
async function refresh(){
 clearTimeout(timer);
 try{let data=await api({action:'status'});if(!data)return;state=data;
 if(!state.domains.includes(domain))domain=state.primary;
 note(state.job.msg,state.job.error);render();
 if(state.job.busy)timer=setTimeout(refresh,3000)
 }catch(e){note(e.message,true);view.innerHTML=btn('refresh','إعادة الاتصال')}
}
function options(){return state.domains.map(d=>'<option '+(domain===d?'selected':'')+'>'+esc(d)+'</option>').join('')}
function render(){
 const s=state, ready=s.configured, host='mail.'+s.primary;
 $('#out').hidden=false;$('nav').hidden=!ready;
 document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('selected',b.dataset.page===page));
 if(!ready){
 view.innerHTML='<div class="panel pad compact"><h1>إعداد خادم البريد</h1><p>أنشئ أول حساب على النطاق المحدد في Coolify. تفعيل الاستقبال خطوة منفصلة.</p><p>'+(s.tls?'شهادة البريد جاهزة.':'في انتظار شهادة البريد. راجع نطاق webmail في Coolify.')+'</p><small>متاح الآن '+s.ram+' GiB ذاكرة و '+s.free+' GiB تخزين</small>'+
 (s.job.busy?'<p>يمكنك إبقاء الصفحة مفتوحة لمتابعة التثبيت.</p>':form('install',
 field('domain','النطاق الأساسي','text','example.com',s.primary,s.primary?'readonly':'required')+field('ip','عنوان IPv4 للخادم','text','',s.ip,'readonly')+field('user','اسم أول حساب','text','admin',s.first||'admin')+pw()+field('token','مفتاح Hostinger لإضافة سجل A (اختياري)','password','','','autocomplete="off"')+'<small>بدون مفتاح، أضف سجل A باسم mail يدويًا. لو بتعيد التثبيت، الحساب الموجود هيحتفظ بكلمة مروره.</small>','تثبيت خادم البريد'))+'</div>';return}
 if(!s.services.includes('mail')&&!s.job.busy&&!s.job.error&&!modal.open){
 note(s.tls?'جارٍ تشغيل البريد. راجع سجل mailserver لو استمر الانتظار.':'في انتظار شهادة البريد. راجع نطاق webmail وسجل certificates في Coolify.');
 clearTimeout(timer);timer=setTimeout(refresh,15000)
 }
 const picker='<select aria-label="النطاق" id="domain" dir="ltr">'+options()+'</select>';
 if(page==='boxes'){
 view.innerHTML='<div class="line"><div><h1>حسابات البريد</h1><small>عدد الحسابات '+Object.keys(s.boxes).length+' · عدد النطاقات '+s.domains.length+'</small></div>'+btn('add','＋ إنشاء حساب',true)+'</div><div class="panel"><div class="toolbar">'+picker+'<input id="search" dir="auto" type="search" placeholder="بحث بالبريد الإلكتروني" aria-label="بحث"></div><div id="rows"></div></div><div class="tools"><a target="_blank" rel="noopener" href="https://'+esc(host)+'/">فتح بريد الويب ↗</a>'+btn('refresh','تحديث')+'</div>';
 $('#search').oninput=rows;rows()
 }else if(page==='domains'){
 let test=s.tests?.[domain],checks=test?.checks||{};
 view.innerHTML='<div class="line"><h1>النطاقات وسجلات البريد</h1>'+btn('domain','＋ إضافة نطاق',true)+'</div><div class="panel pad">'+picker+
 '<div class="tiles">'+['A','PTR','MX','SPF','DKIM','DMARC','TLS','SMTP'].map(k=>'<div><b>'+k+'</b><br>'+(checks[k]===undefined?'لم يُفحص':checks[k]?'<span class="good">✓ مطابق</span>':'<span class="bad">يحتاج مراجعة</span>')+'</div>').join('')+'</div><small>'+(test?'آخر فحص '+new Date(test.at*1000).toLocaleString('ar-EG'):'افحص السجلات قبل نقل البريد.')+'</small><div class="tools">'+btn('test','فحص الآن',true)+btn('ptr','ضبط PTR')+btn('publish','تفعيل الاستقبال')+'</div><p>كل النطاقات تستخدم نفس الخادم <bdi>'+esc(host)+'</bdi>. النطاق الجديد يحتاج حسابًا أولًا.</p><details><summary>عرض سجلات DNS المقترحة</summary>'+
 [['A',host,s.ip],...(s.records[domain]||[])].map(r=>'<code>'+esc(r.join('   '))+'</code>').join('')+'</details></div>'
 }else{
 view.innerHTML='<div class="line"><h1>إعدادات الخادم</h1>'+btn('refresh','تحديث')+'</div><div class="panel">'+[['خادم البريد',host],['IPv4',s.ip],['شهادة البريد',s.tls?'تم نسخها':'في انتظار الإصدار'],['Docker Mailserver',s.services.includes('mail')?'يعمل':'في انتظار التشغيل'],['Roundcube',s.services.includes('web')?'يعمل':'متوقف'],['الذاكرة المتاحة',s.ram+' GiB'],['التخزين المتاح',s.free+' GiB'],['استقبال البريد','IMAP · SSL · 993'],['إرسال البريد','SMTP · STARTTLS · 587']].map(([k,v])=>'<div class="row">'+k+'<b dir="ltr">'+esc(v)+'</b></div>').join('')+'</div>'
 }
 if($('#domain'))$('#domain').onchange=e=>{domain=e.target.value;render()};
 if(s.job.busy)document.querySelectorAll('[data-do]').forEach(b=>b.disabled=true)
}
function rows(){
 const entries=Object.entries(state.boxes).filter(([email])=>email.endsWith('@'+domain)&&email.includes($('#search').value.toLowerCase()));
 $('#rows').innerHTML=entries.map(([email,q])=>'<div class="row"><span class="icon">'+esc(email[0].toUpperCase())+'</span><bdi dir="ltr" class="email">'+esc(email)+'</bdi><small>'+(q?'حد التخزين '+esc(q):'الحد الافتراضي')+'</small><button data-email="'+esc(email)+'">إدارة</button></div>').join('')||'<div class="row">لا توجد حسابات مطابقة</div>'
}
function dialog(a,email){
 let host='mail.'+state.primary,title='',body='';
 if(a==='add'){title='إنشاء حساب';body=form(a,'<bdi>@'+esc(domain)+'</bdi>'+user()+pw(),'إنشاء الحساب')}
 if(a==='domain'){title='إضافة نطاق';body=form(a,'<p>أنشئ أول حساب للنطاق. توليد مفتاح DKIM هيعيد تشغيل خدمة التوقيع لفترة قصيرة.</p>'+dn()+user()+pw(),'إضافة النطاق والحساب')}
 if(email){title='<bdi>'+esc(email)+'</bdi>';let id='<input type="hidden" name="user" value="'+esc(email.split('@')[0])+'">';
 body=form('quota',id+field('quota','حد التخزين بالميجابايت','number','1024','','required min="1" max="999999"'),'تحديث المساحة')+form('password',id+pw(),'تغيير كلمة المرور')}
 if(a==='ptr'){title='ضبط PTR';body=form(a,'<p>سيتم طلب تغيير الاسم العكسي لكل الخدمات على هذا العنوان. راجع القيمة الحالية في hPanel.</p>'+token()+field('confirm','اكتب اسم الخادم للتأكيد','text',host),'طلب تغيير PTR')}
 if(a==='publish'){title='تفعيل استقبال البريد';body=form(a,'<p>سيتم نشر MX وSPF وDKIM وDMARC. تأكد من نقل الرسائل القديمة وتجربة تسجيل الدخول وفحص المنافذ من الخارج. يتوقف التنفيذ عند تعارض السجلات.</p>'+token()+field('confirm','اكتب النطاق للتأكيد','text',domain),'نشر سجلات البريد')}
 $('#body').innerHTML='<h2>'+title+'</h2>'+body;modal.showModal()
}
document.addEventListener('click',async e=>{
 const b=e.target.closest('button');if(!b||b.closest('form'))return;
 try{
 if(b.id==='out'){await api({action:'logout'});login();return}
 if(b.classList.contains('close')){modal.close();return}
 if(b.dataset.page){page=b.dataset.page;render();return}
 const a=b.dataset.do;
 if(a==='refresh')return refresh();
 if(a==='test'){await api({action:a,domain});return refresh()}
 if(a||b.dataset.email)dialog(a,b.dataset.email)
 }catch(err){note(err.message,true)}
});
modal.onclose=()=>{$('#body').innerHTML=''};
document.addEventListener('submit',async e=>{
 e.preventDefault();const f=e.target,b=f.querySelector('button');if(waiting)return;
 waiting=b.disabled=true;
 try{const x={action:f.dataset.task,domain,...Object.fromEntries(new FormData(f))};
 if(!await api(x))return;modal.close();if(x.action==='domain')domain=x.domain;await refresh()}
 catch(err){modal.close();note(err.message,true)}
 finally{waiting=b.disabled=false}
});
refresh();
