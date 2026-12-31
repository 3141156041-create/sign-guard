# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Clean minimal window page: sign, verify, certificates, guide.

White, quiet, lots of whitespace: light sidebar, hairline separators,
rounded app icon and pill buttons — same visual language as our other
apps.  ``__UI_JSON__`` / ``__ICON_SVG__`` are replaced at render time.
"""

HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign Guard</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"Segoe UI",
"Microsoft YaHei","Noto Sans CJK SC",sans-serif;color:#1d1d1f;background:#fff}
.app{display:flex;min-height:100vh}
.side{width:228px;flex:0 0 228px;background:#f5f5f7;border-right:1px solid #e8e8ed;
padding:22px 14px;display:flex;flex-direction:column;gap:4px}
.brand{display:flex;gap:10px;align-items:center;padding:2px 8px 16px}
.brand .ic{width:42px;height:42px;border-radius:10px;overflow:hidden;flex:0 0 42px}
.brand .ic svg{width:100%;height:100%;display:block}
.brand b{font-size:16px;display:block}.brand span{font-size:11px;color:#86868b}
.nav{border:0;background:transparent;text-align:left;padding:9px 12px;
border-radius:9px;font-size:14px;color:#1d1d1f;cursor:pointer;width:100%}
.nav.on{background:#e8e8ed;font-weight:600}
.side .sp{flex:1}.side .meta{font-size:11px;color:#86868b;padding:6px 8px;line-height:1.7}
select,input[type=text],input[type=password],input[type=number]{
border:1px solid #d2d2d7;border-radius:9px;padding:8px 10px;font-size:14px;
background:#fff;color:#1d1d1f;width:100%}
.main{flex:1;padding:34px 42px;max-width:900px}
h1{font-size:27px;margin:0 0 6px} .sub{color:#86868b;font-size:14px;margin-bottom:22px}
.page{display:none}.page.on{display:block}
.drop{border:1.5px dashed #d2d2d7;border-radius:16px;padding:34px 20px;
text-align:center;color:#6e6e73;font-size:15px;cursor:pointer;background:#fbfbfd}
.drop:hover,.drop.over{border-color:#0071e3;color:#0071e3}
.drop b{display:block;color:#1d1d1f;font-size:16px;margin-bottom:6px;word-break:break-all}
.row{display:flex;gap:12px;align-items:center;margin:16px 0;flex-wrap:wrap}
.row label{font-size:13px;color:#6e6e73}
.btn{border:0;border-radius:999px;padding:9px 22px;font-size:14px;font-weight:600;
background:#e8e8ed;color:#0071e3;cursor:pointer}
.btn.primary{background:#0071e3;color:#fff}.btn:disabled{opacity:.45;cursor:default}
.btn.small{padding:5px 14px;font-size:12px}
.card{border:1px solid #e8e8ed;border-radius:16px;padding:18px 20px;margin:16px 0}
.kv{display:grid;grid-template-columns:150px 1fr;gap:7px 14px;font-size:13px}
.kv dt{color:#86868b}.kv dd{margin:0;word-break:break-all;font-family:ui-monospace,Consolas,monospace}
.banner{border-radius:14px;padding:16px 20px;font-size:16px;font-weight:600;margin:16px 0}
.banner.ok{background:#e9f7ee;color:#137333}.banner.warn{background:#fef7e0;color:#8a6d00}
.banner.bad{background:#fce8e6;color:#a50e0e}.banner.info{background:#e8f0fe;color:#174ea6}
.cert{display:flex;gap:14px;align-items:center;padding:14px 4px;border-bottom:1px solid #f0f0f3}
.cert:last-child{border-bottom:0}
.cert .who{flex:1;min-width:0}.cert b{font-size:15px}
.cert .fp{font-size:11px;color:#86868b;font-family:ui-monospace,Consolas,monospace;word-break:break-all}
.pill{font-size:11px;border-radius:999px;padding:3px 10px;background:#e8e8ed;color:#6e6e73;white-space:nowrap}
.pill.ok{background:#e9f7ee;color:#137333}.pill.bad{background:#fce8e6;color:#a50e0e}
.form{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.form .full{grid-column:1/-1}.form label{font-size:12px;color:#86868b;display:block;margin-bottom:5px}
.guide p{font-size:15px;line-height:1.75;margin:0 0 14px}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);
background:#1d1d1f;color:#fff;border-radius:999px;padding:9px 20px;font-size:13px;
display:none;z-index:9}
@media(prefers-color-scheme:dark){body{background:#1c1c1e;color:#f5f5f7}
.side{background:#2c2c2e;border-color:#3a3a3c}.nav{color:#f5f5f7}.nav.on{background:#3a3a3c}
.drop{background:#2c2c2e;border-color:#48484a;color:#aeaeb2}.drop b{color:#f5f5f7}
.card{border-color:#3a3a3c}select,input{background:#2c2c2e;color:#f5f5f7;border-color:#48484a}
.btn{background:#3a3a3c}.cert{border-color:#3a3a3c}}
</style></head><body>
<div class="app">
<aside class="side">
<div class="brand"><div class="ic">__ICON_SVG__</div>
<div><b id="b-title"></b><span id="b-ver"></span></div></div>
<button class="nav on" data-p="sign"></button>
<button class="nav" data-p="verify"></button>
<button class="nav" data-p="certs"></button>
<button class="nav" data-p="guide"></button>
<div class="sp"></div>
<select id="lang"></select>
<div class="meta"><span id="detect"></span><br>
<button class="btn small" id="upd"></button>
<div id="upd-msg"></div><span id="privacy"></span></div>
</aside>
<main class="main">
<div id="update-banner"></div>

<section class="page on" id="p-sign">
<h1 data-t="nav_sign"></h1><div class="sub" data-t="sub"></div>
<div class="drop" id="drop-sign"></div>
<input type="file" id="file-sign" hidden>
<div class="row"><label data-t="identity"></label>
<select id="sel-identity" style="width:auto;min-width:240px"></select>
<input type="password" id="sign-pass" style="width:200px">
<button class="btn primary" id="btn-sign"></button></div>
<div id="sign-out"></div>
</section>

<section class="page" id="p-verify">
<h1 data-t="nav_verify"></h1><div class="sub" data-t="sub"></div>
<div class="drop" id="drop-verify"></div>
<input type="file" id="file-verify" hidden>
<div class="row"><button class="btn" id="btn-pick-sig"></button>
<span id="sig-name" class="mono"></span>
<input type="file" id="file-sig" hidden accept=".json">
<button class="btn primary" id="btn-verify"></button></div>
<div id="verify-out"></div>
<div class="card"><b data-t="os_probe"></b>
<div class="sub" style="margin:6px 0 12px" data-t="os_probe_hint"></div>
<div class="row" style="margin:0"><input type="text" id="os-path" style="flex:1"
placeholder="C:\path\to\app.exe">
<button class="btn" id="btn-os"></button></div>
<div id="os-out" style="margin-top:12px"></div></div>
</section>

<section class="page" id="p-certs">
<h1 data-t="nav_certs"></h1><div class="sub" data-t="sub"></div>
<div class="card"><b data-t="create_cert"></b>
<div class="form" style="margin-top:14px">
<div><label data-t="name_label"></label><input type="text" id="c-name"></div>
<div><label data-t="org_label"></label><input type="text" id="c-org"></div>
<div><label data-t="days_label"></label><input type="number" id="c-days" value="365" min="1"></div>
<div><label data-t="password_label"></label><input type="password" id="c-pass"></div>
<div class="full sub" style="margin:0" data-t="password_hint"></div>
</div>
<div class="row"><button class="btn primary" id="btn-create"></button>
<button class="btn" id="btn-import"></button>
<input type="file" id="file-import" hidden accept=".json"></div></div>
<div class="card"><b data-t="certs_title"></b><div id="cert-list"></div></div>
<div class="card"><b data-t="x509_title"></b>
<div class="drop" id="drop-x509" style="margin-top:14px;padding:22px"></div>
<input type="file" id="file-x509" hidden>
<div id="x509-out"></div></div>
</section>

<section class="page guide" id="p-guide">
<h1 data-t="guide_title"></h1><div class="sub" data-t="sub"></div>
<p data-t="guide1"></p><p data-t="guide2"></p>
<p data-t="guide3"></p><p data-t="guide4"></p>
</section>
</main></div>
<div id="toast"></div>
<script>
const UI=__UI_JSON__;
let lang=localStorage.getItem("sg-lang")||"zh-CN";
if(!UI[lang])lang="zh-CN";
let state={identities:[],certs:[],version:""};
let signFile=null,verifyFile=null,sigText="",sigName="";
const $=id=>document.getElementById(id);
const t=k=>(UI[lang]&&UI[lang][k])||UI.en[k]||k;
function toast(m){const e=$("toast");e.textContent=m;e.style.display="block";
setTimeout(()=>e.style.display="none",2600)}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,
c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,body){
const r=await fetch(path,{method:body?"POST":"GET",
headers:{"Content-Type":"application/json"},
body:body?JSON.stringify(body):undefined});
const d=await r.json();if(!r.ok||d.error)throw new Error(d.error||r.status);
return d}
function fileB64(f){return new Promise((res,rej)=>{const r=new FileReader();
r.onload=()=>res(r.result.split(",")[1]);r.onerror=rej;
r.readAsDataURL(f)})}
function download(name,text){const a=document.createElement("a");
a.href=URL.createObjectURL(new Blob([text],{type:"application/json"}));
a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}
function dropZone(id,inputId,onFile){
const z=$(id),inp=$(inputId);
z.onclick=()=>inp.click();
inp.onchange=()=>{if(inp.files[0])onFile(inp.files[0])};
["dragover","dragenter"].forEach(e=>z.addEventListener(e,ev=>{
ev.preventDefault();z.classList.add("over")}));
["dragleave","drop"].forEach(e=>z.addEventListener(e,ev=>{
ev.preventDefault();z.classList.remove("over")}));
z.addEventListener("drop",ev=>{const f=ev.dataTransfer.files[0];
if(f)onFile(f)})}
function fmtTime(ts){return ts?new Date(ts*1000).toLocaleString():""}

function render(){
document.documentElement.lang=lang;
document.documentElement.dir=(lang==="ar")?"rtl":"ltr";
document.title=t("title");
$("b-title").textContent=t("title");
$("b-ver").textContent=t("version_label")+" "+state.version;
document.querySelectorAll("[data-t]").forEach(e=>e.textContent=t(e.dataset.t));
const navs=document.querySelectorAll(".nav");
["nav_sign","nav_verify","nav_certs","nav_guide"].forEach((k,i)=>
navs[i].textContent=t(k));
$("detect").textContent=state.platform?
t("detected")+" · "+state.platform:t("detecting");
$("privacy").textContent=t("privacy");
$("upd").textContent=t("check_update");
$("btn-sign").textContent=t("sign_btn");
$("btn-verify").textContent=t("verify_btn");
$("btn-pick-sig").textContent=t("drop_sig");
$("btn-create").textContent=t("create_cert");
$("btn-import").textContent=t("import_cert");
$("btn-os").textContent=t("os_probe");
$("sign-pass").placeholder=t("password_label");
$("drop-sign").innerHTML=signFile?
"<b>"+esc(signFile.name)+"</b>"+Math.round(signFile.size/102.4)/10+" KB":
esc(t("drop_sign"));
$("drop-verify").innerHTML=verifyFile?
"<b>"+esc(verifyFile.name)+"</b>"+Math.round(verifyFile.size/102.4)/10+" KB":
esc(t("drop_verify"));
$("drop-x509").textContent=t("x509_drop");
const sel=$("sel-identity");const cur=sel.value;
sel.innerHTML=state.identities.length?state.identities.map(i=>
'<option value="'+esc(i.cert.fingerprint)+'">'+esc(i.cert.subject)+
(i.encrypted?" 🔒":"")+"</option>").join(""):
'<option value="">'+esc(t("no_identity"))+"</option>";
if(cur)sel.value=cur;
renderCerts();
}
function certRow(c,extra,actions){
const st=c.status==="expired"?'<span class="pill bad">'+t("expired")+"</span>":
'<span class="pill ok">'+c.days_left+" "+t("days_left")+"</span>";
return '<div class="cert"><div class="who"><b>'+esc(c.cert.subject)+
"</b> "+(c.cert.org?'<span class="pill">'+esc(c.cert.org)+"</span>":"")+
extra+'<div class="fp">'+esc(c.cert.fingerprint)+"</div></div>"+st+actions+"</div>"}
function renderCerts(){
let html="";
state.identities.forEach(i=>{html+=certRow(i,
(i.encrypted?' <span class="pill">'+t("encrypted")+"</span>":""),
'<button class="btn small" data-act="export" data-fp="'+esc(i.cert.fingerprint)+'">'+t("export_cert")+"</button>"+
'<button class="btn small" data-act="del-id" data-fp="'+esc(i.cert.fingerprint)+'">'+t("delete")+"</button>")});
state.certs.forEach(c=>{html+=certRow(c,
' <span class="pill '+(c.trusted?"ok":"")+'">'+
(c.trusted?t("trusted"):t("untrusted"))+"</span>",
'<button class="btn small" data-act="trust" data-fp="'+esc(c.cert.fingerprint)+
'" data-v="'+(c.trusted?"0":"1")+'">'+(c.trusted?t("untrust"):t("trust"))+"</button>"+
'<button class="btn small" data-act="del-cert" data-fp="'+esc(c.cert.fingerprint)+'">'+t("delete")+"</button>")});
$("cert-list").innerHTML=html||'<div class="sub" style="margin:12px 0 0">'+
esc(t("no_identity"))+"</div>";
document.querySelectorAll("[data-act]").forEach(b=>b.onclick=async()=>{
try{
if(b.dataset.act==="export"){
const all=state.identities.concat(state.certs);
const found=all.find(x=>x.cert.fingerprint===b.dataset.fp);
download("certificate.json",JSON.stringify(found.cert,null,2));return}
await api("/api/certs/action",{action:b.dataset.act,
fingerprint:b.dataset.fp,value:b.dataset.v==="1"});
await load();
}catch(e){toast(t("failed")+": "+e.message)}});
}
async function load(){state=await api("/api/state");render()}

document.querySelectorAll(".nav").forEach(n=>n.onclick=()=>{
document.querySelectorAll(".nav").forEach(x=>x.classList.remove("on"));
n.classList.add("on");
document.querySelectorAll(".page").forEach(p=>p.classList.remove("on"));
$("p-"+n.dataset.p).classList.add("on")});
const langSel=$("lang");
langSel.innerHTML=Object.keys(UI).map(l=>
'<option value="'+l+'">'+l+"</option>").join("");
langSel.value=lang;
langSel.onchange=()=>{lang=langSel.value;
localStorage.setItem("sg-lang",lang);render()};

dropZone("drop-sign","file-sign",f=>{signFile=f;render()});
dropZone("drop-verify","file-verify",f=>{verifyFile=f;render()});
$("btn-pick-sig").onclick=()=>$("file-sig").click();
$("file-sig").onchange=async()=>{const f=$("file-sig").files[0];
if(f){sigText=await f.text();sigName=f.name;$("sig-name").textContent=f.name}};
dropZone("drop-x509","file-x509",async f=>{
try{const d=await api("/api/x509",{name:f.name,data_b64:await fileB64(f)});
$("x509-out").innerHTML='<dl class="kv" style="margin-top:14px">'+
Object.entries(d.info).map(([k,v])=>"<dt>"+esc(k)+"</dt><dd>"+
esc(v)+"</dd>").join("")+"</dl>";
}catch(e){toast(t("failed")+": "+e.message)}});

$("btn-sign").onclick=async()=>{
if(!signFile)return toast(t("need_file"));
if(!$("sel-identity").value)return toast(t("create_first"));
$("btn-sign").disabled=true;$("btn-sign").textContent=t("working");
try{const d=await api("/api/sign",{name:signFile.name,
data_b64:await fileB64(signFile),fingerprint:$("sel-identity").value,
password:$("sign-pass").value});
$("sign-out").innerHTML='<div class="banner ok">'+esc(t("valid_trusted"))+
'</div><div class="card"><dl class="kv"><dt>'+t("hash_label")+"</dt><dd>"+
esc(d.signature.sha256)+"</dd><dt>"+t("signer")+"</dt><dd>"+
esc(d.signature.signer.subject)+"</dd><dt>"+t("signed_at")+"</dt><dd>"+
fmtTime(d.signature.signed_at)+'</dd></dl><div class="row">'+
'<button class="btn primary" id="dl-sig">'+t("download_sig")+
"</button></div></div>";
$("dl-sig").onclick=()=>download(signFile.name+".sig.json",
JSON.stringify(d.signature,null,2));
}catch(e){toast(t("failed")+": "+e.message)}
$("btn-sign").disabled=false;render()};

$("btn-verify").onclick=async()=>{
if(!verifyFile)return toast(t("need_file"));
if(!sigText)return toast(t("need_sig"));
$("btn-verify").disabled=true;$("btn-verify").textContent=t("working");
try{const d=await api("/api/verify",{name:verifyFile.name,
data_b64:await fileB64(verifyFile),sig_text:sigText});
const v=d.result;
const cls=v.verdict==="valid-trusted"?"ok":
v.verdict==="invalid"?"bad":"warn";
const label=v.verdict==="valid-trusted"?t("valid_trusted"):
v.verdict==="invalid"?t("invalid"):t("valid_untrusted");
$("verify-out").innerHTML='<div class="banner '+cls+'">'+esc(label)+
'</div><div class="card"><dl class="kv"><dt>'+t("signer")+"</dt><dd>"+
esc(v.signer)+"</dd><dt>"+t("signed_at")+"</dt><dd>"+fmtTime(v.signed_at)+
"</dd><dt>"+t("fingerprint")+"</dt><dd>"+esc(v.fingerprint)+
"</dd><dt>"+t("hash_label")+"</dt><dd>"+esc(v.actual_sha256||v.sha256)+
"</dd></dl>"+
(v.reasons.length?'<div class="sub" style="margin:12px 0 0">'+
v.reasons.map(esc).join("<br>")+"</div>":"")+"</div>";
}catch(e){toast(t("failed")+": "+e.message)}
$("btn-verify").disabled=false;render()};

$("btn-os").onclick=async()=>{
try{const d=await api("/api/os-probe",{path:$("os-path").value});
$("os-out").innerHTML='<dl class="kv">'+Object.entries(d.result)
.map(([k,v])=>"<dt>"+esc(k)+"</dt><dd>"+esc(v)+"</dd>").join("")+"</dl>";
}catch(e){toast(t("failed")+": "+e.message)}};

$("btn-create").onclick=async()=>{
try{await api("/api/certs/create",{name:$("c-name").value,
org:$("c-org").value,days:parseInt($("c-days").value||"365",10),
password:$("c-pass").value});
toast(t("created"));await load();
}catch(e){toast(t("failed")+": "+e.message)}};
$("btn-import").onclick=()=>$("file-import").click();
$("file-import").onchange=async()=>{const f=$("file-import").files[0];
if(!f)return;
try{await api("/api/certs/import",{text:await f.text()});
toast(t("imported"));await load();
}catch(e){toast(t("failed")+": "+e.message)}};

async function checkUpdate(manual){
try{const d=await api("/api/update");
if(d.update){$("update-banner").innerHTML='<div class="banner info">'+
t("new_version")+" "+esc(d.latest)+
' <button class="btn small primary" id="dl-upd">'+t("download_update")+
"</button></div>";
$("dl-upd").onclick=async()=>{try{await api("/api/update/download",{})}
catch(e){toast(t("failed")+": "+e.message)}}}
else if(manual)$("upd-msg").textContent=t("up_to_date");
}catch(e){if(manual)$("upd-msg").textContent=t("failed")}}
$("upd").onclick=()=>checkUpdate(true);

setInterval(()=>fetch("/api/ping").catch(()=>{}),4000);
load().then(()=>checkUpdate(false)).catch(e=>toast(t("failed")+": "+e.message));
</script></body></html>
"""
