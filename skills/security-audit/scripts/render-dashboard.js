#!/usr/bin/env node
// Renders the security-audit reports as one self-contained HTML dashboard (before / after / manual actions).
// No dependencies, no network, no external assets. Report text is inserted with textContent (never as HTML).
//
// Usage:
//   node render-dashboard.js --before <before.tsv> [--after <after.tsv>] [--manual <manual.tsv>]
//        --project "<name>" [--date YYYY-MM-DD] [--lang ar|en] [--meta "<branch @ commit, scope>"] --out <file.html>
//
// before/after TSV  (one row per control, header optional):  ID  Control  Status  Severity  Evidence
//   Status: PASS | PARTIAL | FAIL | MANUAL | N/A      Severity: Critical | High | Medium | Low | —
// manual TSV:  Priority  Action  Finding  Owner  Where  DoneWhen      Priority: today | week | planned

'use strict';
const fs = require('fs');
const path = require('path');

function arg(name, def) { const i = process.argv.indexOf('--' + name); return i > 0 ? process.argv[i + 1] : def; }
const beforeFile = arg('before'), afterFile = arg('after'), manualFile = arg('manual'), out = arg('out');
if (!beforeFile || !out) { console.error('usage: node render-dashboard.js --before before.tsv [--after after.tsv] [--manual manual.tsv] --project NAME --out report.html'); process.exit(64); }

function readTsv(file, cols) {
  if (!file) return [];
  return fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/)
    .filter(l => l.trim() && !/^#/.test(l))
    .map(l => l.split('\t'))
    .filter(c => !(c[0] === cols[0] || c[0].toLowerCase() === cols[0].toLowerCase()))   // drop header row
    .map(c => Object.fromEntries(cols.map((k, i) => [k, (c[i] || '').trim()])));
}
const STATUSES = ['PASS', 'PARTIAL', 'FAIL', 'MANUAL', 'N/A'];
const norm = r => ({ ...r, Status: (r.Status || '').toUpperCase().replace(/^NA$/, 'N/A'), Severity: r.Severity && r.Severity !== '-' ? r.Severity : '—' });
const COLS = ['ID', 'Control', 'Status', 'Severity', 'Evidence', 'Impact', 'Fix', 'FixType', 'Batch', 'Confidence', 'Basis'];
const before = readTsv(beforeFile, COLS).map(norm);
const after = readTsv(afterFile, COLS).map(norm);
const manual = readTsv(manualFile, ['Priority', 'Action', 'Finding', 'Owner', 'Where', 'DoneWhen']);
const bad = [...before, ...after].filter(r => !STATUSES.includes(r.Status));
if (bad.length) { console.error('Unknown status in rows: ' + bad.map(r => r.ID + '=' + r.Status).join(', ')); process.exit(65); }

const data = {
  project: arg('project', path.basename(process.cwd())),
  date: arg('date', new Date().toISOString().slice(0, 10)),
  meta: arg('meta', ''),
  lang: arg('lang', 'ar'),
  before, after, manual,
};
const json = JSON.stringify(data).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

const html = `<!DOCTYPE html>
<html lang="${data.lang === 'ar' ? 'ar' : 'en'}" dir="${data.lang === 'ar' ? 'rtl' : 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>Security dashboard</title>
<style>
:root{--plane:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;--s1:#257de0;--s2:#f47230;
--good:#0aac23;--warn:#fbb315;--crit:#dc3c3d;--serious:#f18a59;--manual:#8a8a8a;--na:#cfcfcf;--up:#006c10;--down:#c22b2c;--chip:#f1f1f1}
@media (prefers-color-scheme:dark){:root{--plane:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--s1:#338ced;--s2:#e76624;
--manual:#7a7a7a;--na:#3d3d3d;--up:#53c556;--down:#eb6263;--chip:#262626}}
*{box-sizing:border-box}body{margin:0;background:var(--plane);color:var(--ink);font:14px/1.55 "Segoe UI",Tahoma,"Noto Sans Arabic",system-ui,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}.sub{color:var(--ink2);font-size:13px}
.card{background:var(--surface);border-radius:12px;padding:18px 20px;margin-top:16px;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:16px}
.kpi{background:var(--surface);border-radius:12px;padding:14px 16px;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.kpi .l{color:var(--ink2);font-size:12px}.kpi .v{font-size:30px;font-weight:650;font-variant-numeric:tabular-nums;direction:ltr;display:inline-block}
.kpi .d{font-size:13px;font-weight:600;margin-inline-start:8px;direction:ltr;unicode-bidi:isolate;display:inline-block}
.n{direction:ltr;unicode-bidi:isolate;display:inline-block;font-variant-numeric:tabular-nums}td.id{white-space:nowrap;font-variant-numeric:tabular-nums}.up{color:var(--up)}.down{color:var(--down)}.flat{color:var(--ink2)}
.legend{display:flex;flex-wrap:wrap;gap:14px;color:var(--ink2);font-size:12px;margin-bottom:10px}
.legend span{display:inline-flex;align-items:center;gap:6px}.sw{width:12px;height:12px;border-radius:3px;display:inline-block}
.stack{display:flex;gap:2px;height:30px;border-radius:6px;overflow:hidden;direction:ltr}
.stack div{display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:600;color:#fff;min-width:0;cursor:default}
.stackrow{display:grid;grid-template-columns:70px 1fr;align-items:center;gap:10px;margin:6px 0}
svg text{fill:var(--ink2);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:7px 8px;border-bottom:1px solid var(--grid);text-align:start;vertical-align:top}
th{color:var(--ink2);font-weight:600;font-size:12px;position:sticky;top:0;background:var(--surface)}
td.num{font-variant-numeric:tabular-nums;direction:ltr;text-align:center}
.badge{display:inline-flex;align-items:center;gap:4px;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.b-PASS{background:var(--good);color:#fff}.b-PARTIAL{background:var(--warn);color:#0b0b0b}.b-FAIL{background:var(--crit);color:#fff}
.b-MANUAL{background:var(--manual);color:#fff}.b-NA{background:var(--na);color:var(--ink)}
.sev{font-size:12px;font-weight:600}.sev-Critical{color:var(--crit)}.sev-High{color:var(--serious)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.filters select,.filters input{background:var(--chip);color:var(--ink);border:1px solid var(--grid);border-radius:8px;padding:6px 10px;font:inherit}
.ev{color:var(--ink2);font-size:12px;word-break:break-word;direction:ltr;text-align:left;unicode-bidi:plaintext}
.scroll{max-height:560px;overflow:auto}
#tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--surface);padding:6px 9px;border-radius:6px;font-size:12px;display:none;z-index:9;max-width:320px}
.empty{color:var(--ink2);font-style:italic}.note{color:var(--ink2);font-size:12px;margin-top:8px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:860px){.grid2{grid-template-columns:1fr}}
@media print{.filters{display:none}.scroll{max-height:none}.card,.kpi{box-shadow:none;border:1px solid #ddd}}
</style>
</head>
<body>
<div class="wrap" id="app"></div>
<div id="tip" role="tooltip"></div>
<script id="data" type="application/json">${json}</script>
<script>
(function(){
'use strict';
var D = JSON.parse(document.getElementById('data').textContent);
var AR = D.lang === 'ar';
var T = AR ? {
  title:'لوحة تقرير الأمان', before:'قبل', after:'بعد', compliance:'نسبة الالتزام', firm:'المتأكدين منه باختبار أو قراية', openCH:'ثغرات Critical + High مفتوحة',
  passed:'معايير متطبقة', manualN:'إجراءات يدوية مطلوبة', dist:'توزيع حالة المعايير', cat:'الالتزام حسب الفئة',
  sev:'الثغرات حسب الخطورة (FAIL + PARTIAL)', changes:'المعايير اللي حالتها اتغيرت', controls:'كل المعايير', manual:'الإجراءات اليدوية (تقرير 3)',
  basis:'الأساس', B:{tested:'مختبر',read:'الملف اتقرا كامل',lines:'السطور دي بس اتقرت',pattern:'نمط بس'},
  all:'الكل', search:'بحث بالرقم أو الاسم أو الدليل…', id:'الرقم', control:'المعيار', status:'الحالة', severity:'الخطورة', evidence:'الدليل',
  priority:'الأولوية', action:'الإجراء', finding:'الثغرة', owner:'المسؤول', where:'فين / إزاي', done:'يخلص إمتى',
  today:'النهارده', week:'الأسبوع ده', planned:'مخطط', noAfter:'مفيش تقرير "بعد" لسه: الأرقام دي حالة البداية. بعد تنفيذ الإصلاحات وإعادة الفحص هتظهر المقارنة هنا.',
  noChanges:'مفيش تغييرات (مفيش تقرير بعد، أو مفيش معيار اتغيرت حالته).', improved:'اتحسن', regressed:'اتراجع', changed:'اتغير',
  formula:'النسبة = PASS ÷ (PASS + PARTIAL + FAIL). MANUAL و N/A مش داخلين في الحساب.', points:'نقطة', rows:'صف',
  footer:'اتعمل بواسطة security-audit skill. التقرير مافيهوش أي قيم سرية: مذكور اسم المفتاح ومكانه بس.',
  S:{PASS:'متطبق',PARTIAL:'جزئي',FAIL:'مش متطبق',MANUAL:'يدوي','N/A':'لا ينطبق'},
  C:{AC:'الصلاحيات',AU:'الدخول والجلسات',IN:'الحقن والمدخلات',XS:'الواجهة / XSS',CR:'التشفير',CF:'الإعدادات',RL:'حدود الاستخدام',FU:'رفع الملفات',BL:'منطق الأعمال والدفع',SC:'المكتبات',LG:'السجلات',OP:'البنية التحتية'}
} : {
  title:'Security report dashboard', before:'Before', after:'After', compliance:'Compliance', firm:'Confirmed by test or reading', openCH:'Open Critical + High',
  passed:'Controls passing', manualN:'Manual actions', dist:'Control status distribution', cat:'Compliance by category',
  sev:'Findings by severity (FAIL + PARTIAL)', changes:'Controls whose status changed', controls:'All controls', manual:'Manual actions (report 3)',
  basis:'Basis', B:{tested:'tested',read:'read in full',lines:'cited lines read',pattern:'pattern only'},
  all:'All', search:'Search ID, name or evidence…', id:'ID', control:'Control', status:'Status', severity:'Severity', evidence:'Evidence',
  priority:'Priority', action:'Action', finding:'Finding', owner:'Owner', where:'Where / how', done:'Done when',
  today:'Today', week:'This week', planned:'Planned', noAfter:'No "after" report yet: these figures are the baseline. After approved fixes are re-checked, the comparison appears here.',
  noChanges:'No changes (no after report, or no control changed status).', improved:'Improved', regressed:'Regressed', changed:'Changed',
  formula:'Compliance = PASS / (PASS + PARTIAL + FAIL). MANUAL and N/A are excluded.', points:'pts', rows:'rows',
  footer:'Generated by the security-audit skill. No secret values are included: only key names and locations.',
  S:{PASS:'Pass',PARTIAL:'Partial',FAIL:'Fail',MANUAL:'Manual','N/A':'N/A'},
  C:{AC:'Access control',AU:'Authentication',IN:'Injection & input',XS:'Frontend / XSS',CR:'Cryptography',CF:'Configuration',RL:'Resource limits',FU:'File upload',BL:'Business logic',SC:'Supply chain',LG:'Logging',OP:'Infrastructure'}
};
var ST = ['PASS','PARTIAL','FAIL','MANUAL','N/A'];
var ICON = {PASS:'✓',PARTIAL:'◐',FAIL:'✕',MANUAL:'?','N/A':'–'};
var SCOL = {PASS:'var(--good)',PARTIAL:'var(--warn)',FAIL:'var(--crit)',MANUAL:'var(--manual)','N/A':'var(--na)'};
var SINK = {PASS:'#fff',PARTIAL:'#0b0b0b',FAIL:'#fff',MANUAL:'#fff','N/A':'var(--ink)'};
var SEVS = ['Critical','High','Medium','Low'];
var CATS = ['AC','AU','IN','XS','CR','CF','RL','FU','BL','SC','LG','OP'];
var hasAfter = D.after.length > 0;

function el(tag, attrs, kids){ var e=document.createElement(tag); if(attrs) for(var k in attrs){ if(k==='text') e.textContent=attrs[k]; else if(k==='style') e.setAttribute('style',attrs[k]); else e.setAttribute(k,attrs[k]); }
  (kids||[]).forEach(function(c){ if(c!=null) e.appendChild(typeof c==='string'?document.createTextNode(c):c); }); return e; }
function svg(tag, attrs){ var e=document.createElementNS('http://www.w3.org/2000/svg',tag); for(var k in attrs) e.setAttribute(k,attrs[k]); return e; }
function counts(rows){ var c={}; ST.forEach(function(s){c[s]=0}); rows.forEach(function(r){c[r.Status]++}); return c; }
function firm(a){ a=a||[]; var c=counts(a), d=c.PASS+c.PARTIAL+c.FAIL, n=a.filter(function(r){return r.Status==='PASS'&&r.Basis&&r.Basis!=='pattern'}).length; return d? Math.round(n*100/d) : 0; }
function pct(c){ var d=c.PASS+c.PARTIAL+c.FAIL; return d? Math.round(c.PASS*100/d) : null; }
function sevCounts(rows){ var s={}; SEVS.forEach(function(x){s[x]=0}); rows.forEach(function(r){ if((r.Status==='FAIL'||r.Status==='PARTIAL') && s[r.Severity]!=null) s[r.Severity]++; }); return s; }
function byCat(rows){ var m={}; CATS.forEach(function(c){ m[c]=counts(rows.filter(function(r){return r.ID.slice(0,2)===c})); }); return m; }
function badge(s){ var cls='badge b-'+(s==='N/A'?'NA':s); return el('span',{'class':cls,title:s},[ICON[s]+' '+T.S[s]]); }
function delta(a,b,goodUp,unit){ if(a==null||b==null) return null; var d=b-a; var cls=d===0?'flat':((d>0)===goodUp?'up':'down');
  return el('span',{'class':'d '+cls,text:(d>0?'▲ +':d<0?'▼ ':'= ')+d+(unit||'')}); }

var tip=document.getElementById('tip');
function hover(node, text){ node.addEventListener('mousemove',function(e){ tip.textContent=text; tip.style.display='block';
  tip.style.left=Math.min(e.clientX+14, window.innerWidth-tip.offsetWidth-8)+'px'; tip.style.top=(e.clientY+14)+'px'; });
  node.addEventListener('mouseleave',function(){ tip.style.display='none'; }); }

var app=document.getElementById('app');
var cb=counts(D.before), ca=counts(D.after), pb=pct(cb), pa=hasAfter?pct(ca):null, sb=sevCounts(D.before), sa=sevCounts(D.after);

// Header
app.appendChild(el('h1',{text:T.title+' — '+D.project}));
app.appendChild(el('div',{'class':'sub',text:D.date+(D.meta?' · '+D.meta:'')}));
if(!hasAfter) app.appendChild(el('div',{'class':'card note',text:T.noAfter}));

// KPI tiles
function kpi(label, vb, va, goodUp, unit){ var v=el('div',{},[el('span',{'class':'v',text:(hasAfter?va:vb)+(unit||'')})]);
  if(hasAfter){ v.appendChild(delta(vb,va,goodUp,unit)); }
  var sub=hasAfter? el('div',{'class':'sub'},[T.before+': ',el('span',{'class':'n',text:vb+(unit||'')})]) : null;
  return el('div',{'class':'kpi'},[el('div',{'class':'l',text:label}),v,sub]); }
app.appendChild(el('div',{'class':'kpis'},[
  kpi(T.compliance, pb, pa, true, '%'),
  kpi(T.firm, firm(D.before), firm(D.after), true, '%'),
  kpi(T.openCH, sb.Critical+sb.High, sa.Critical+sa.High, false),
  kpi(T.passed, cb.PASS, ca.PASS, true),
  el('div',{'class':'kpi'},[el('div',{'class':'l',text:T.manualN}),el('div',{},[el('span',{'class':'v',text:String(D.manual.length)})])])
]));

// Status distribution (100% stacked bars, 2px gaps, labels inside when wide enough)
var dist=el('div',{'class':'card'},[el('h2',{text:T.dist})]);
var lg=el('div',{'class':'legend'}); ST.forEach(function(s){ lg.appendChild(el('span',{},[el('i',{'class':'sw',style:'background:'+SCOL[s]}),ICON[s]+' '+T.S[s]])); }); dist.appendChild(lg);
function stackRow(label, c){ var total=ST.reduce(function(a,s){return a+c[s]},0)||1; var bar=el('div',{'class':'stack'});
  ST.forEach(function(s){ if(!c[s]) return; var w=c[s]*100/total; var seg=el('div',{style:'flex:'+c[s]+' 1 0;background:'+SCOL[s]+';color:'+SINK[s]},[w>=6?String(c[s]):'']);
    hover(seg, T.S[s]+': '+c[s]+' ('+Math.round(w)+'%)'); bar.appendChild(seg); });
  return el('div',{'class':'stackrow'},[el('div',{'class':'sub',text:label}),bar]); }
dist.appendChild(stackRow(T.before, cb)); if(hasAfter) dist.appendChild(stackRow(T.after, ca));
dist.appendChild(el('div',{'class':'note',text:T.formula}));
app.appendChild(dist);

// Category compliance: dumbbell (before dot -> after dot), single dot when no after
var cat=el('div',{'class':'card'},[el('h2',{text:T.cat})]);
var lg2=el('div',{'class':'legend'},[el('span',{},[el('i',{'class':'sw',style:'background:var(--s1);border-radius:50%'}),T.before])]);
if(hasAfter) lg2.appendChild(el('span',{},[el('i',{'class':'sw',style:'background:var(--s2);border-radius:50%'}),T.after])); cat.appendChild(lg2);
var mb=byCat(D.before), ma=byCat(D.after), rowH=30, labW=150, W=780, plotW=W-labW-100, H=CATS.length*rowH+30;
var s=svg('svg',{viewBox:'0 0 '+W+' '+H,width:'100%',role:'img','aria-label':T.cat,style:'direction:ltr'});
[0,25,50,75,100].forEach(function(t){ var x=labW+plotW*t/100; s.appendChild(svg('line',{x1:x,x2:x,y1:0,y2:H-22,stroke:'var(--grid)','stroke-width':1}));
  var tx=svg('text',{x:x,y:H-6,'text-anchor':'middle'}); tx.textContent=t+'%'; s.appendChild(tx); });
CATS.forEach(function(c,i){ var y=i*rowH+rowH/2, b=pct(mb[c]), a=hasAfter?pct(ma[c]):null;
  var lab=svg('text',{x:labW-10,y:y+4,'text-anchor':'end'}); lab.textContent=c+' · '+T.C[c]; s.appendChild(lab);
  if(b==null && a==null){ var na=svg('text',{x:labW+6,y:y+4}); na.textContent='—'; s.appendChild(na); return; }
  var g=svg('g',{}); s.appendChild(g);
  if(b!=null && a!=null) g.appendChild(svg('line',{x1:labW+plotW*b/100,x2:labW+plotW*a/100,y1:y,y2:y,stroke:'var(--axis)','stroke-width':2}));
  if(b!=null) g.appendChild(svg('circle',{cx:labW+plotW*b/100,cy:y,r:6,fill:'var(--s1)',stroke:'var(--surface)','stroke-width':2}));
  if(a!=null) g.appendChild(svg('circle',{cx:labW+plotW*a/100,cy:y,r:6,fill:'var(--s2)',stroke:'var(--surface)','stroke-width':2}));
  var v=hasAfter&&a!=null? a : b; var vt=svg('text',{x:labW+plotW+14,y:y+4,direction:'ltr','unicode-bidi':'isolate'}); vt.textContent=(v==null?'—':v+'%')+(hasAfter&&a!=null&&b!=null&&a!==b?'  '+(a>b?'+':'')+(a-b):''); s.appendChild(vt);
  var hit=svg('rect',{x:0,y:y-rowH/2,width:W,height:rowH,fill:'transparent'}); s.appendChild(hit);
  var mc=hasAfter?ma[c]:mb[c]; hover(hit, c+' '+T.C[c]+' — '+T.before+': '+(b==null?'—':b+'%')+(hasAfter?' · '+T.after+': '+(a==null?'—':a+'%'):'')+' · PASS '+mc.PASS+' / PARTIAL '+mc.PARTIAL+' / FAIL '+mc.FAIL+' / MANUAL '+mc.MANUAL);
});
cat.appendChild(s); app.appendChild(cat);

// Severity table + changes list
var two=el('div',{'class':'grid2'});
var sev=el('div',{'class':'card'},[el('h2',{text:T.sev})]);
var st=el('table',{},[el('thead',{},[el('tr',{},[el('th',{text:T.severity}),el('th',{text:T.before}),hasAfter?el('th',{text:T.after}):null,hasAfter?el('th',{text:'Δ'}):null])])]);
var stb=el('tbody'); SEVS.forEach(function(x){ stb.appendChild(el('tr',{},[el('td',{},[el('span',{'class':'sev sev-'+x,text:x})]),el('td',{'class':'num',text:String(sb[x])}),
  hasAfter?el('td',{'class':'num',text:String(sa[x])}):null, hasAfter?el('td',{'class':'num'},[delta(sb[x],sa[x],false)]):null])); });
st.appendChild(stb); sev.appendChild(st); two.appendChild(sev);

var rank={FAIL:0,PARTIAL:1,PASS:2}; var am={}; D.after.forEach(function(r){am[r.ID]=r});
var changes=D.before.filter(function(r){ return am[r.ID] && am[r.ID].Status!==r.Status; });
var ch=el('div',{'class':'card'},[el('h2',{text:T.changes+(hasAfter?' ('+changes.length+')':'')})]);
if(!changes.length) ch.appendChild(el('div',{'class':'empty',text:T.noChanges}));
else { var ct=el('table',{},[el('thead',{},[el('tr',{},[el('th',{text:T.id}),el('th',{text:T.before}),el('th',{text:T.after}),el('th',{text:''})])])]); var cbd=el('tbody');
  changes.forEach(function(r){ var a=am[r.ID]; var dir=(rank[a.Status]!=null&&rank[r.Status]!=null)?(rank[a.Status]>rank[r.Status]?'up':'down'):'flat';
    cbd.appendChild(el('tr',{},[el('td',{text:r.ID+' '+r.Control}),el('td',{},[badge(r.Status)]),el('td',{},[badge(a.Status)]),
      el('td',{'class':dir,text:dir==='up'?T.improved:dir==='down'?T.regressed:T.changed})])); });
  ct.appendChild(cbd); ch.appendChild(el('div',{'class':'scroll'},[ct])); }
two.appendChild(ch); app.appendChild(two);

// Full control table with filters (also the accessible table view of the charts)
var ctl=el('div',{'class':'card'},[el('h2',{text:T.controls})]);
var fStatus=el('select',{'aria-label':T.status},[el('option',{value:'',text:T.status+': '+T.all})]); ST.forEach(function(x){ fStatus.appendChild(el('option',{value:x,text:ICON[x]+' '+T.S[x]})); });
var fCat=el('select',{'aria-label':T.cat},[el('option',{value:'',text:T.cat+': '+T.all})]); CATS.forEach(function(c){ fCat.appendChild(el('option',{value:c,text:c+' · '+T.C[c]})); });
var fSev=el('select',{'aria-label':T.severity},[el('option',{value:'',text:T.severity+': '+T.all})]); SEVS.forEach(function(x){ fSev.appendChild(el('option',{value:x,text:x})); });
var fQ=el('input',{type:'search',placeholder:T.search,'aria-label':T.search});
var cnt=el('span',{'class':'sub'});
ctl.appendChild(el('div',{'class':'filters'},[fStatus,fCat,fSev,fQ,cnt]));
var tbl=el('table',{},[el('thead',{},[el('tr',{},[el('th',{text:T.id}),el('th',{text:T.control}),el('th',{text:hasAfter?T.before:T.status}),hasAfter?el('th',{text:T.after}):null,el('th',{text:T.severity}),el('th',{text:T.evidence})])])]);
var tb=el('tbody'); tbl.appendChild(tb); ctl.appendChild(el('div',{'class':'scroll'},[tbl])); app.appendChild(ctl);
function renderTable(){ tb.textContent=''; var q=fQ.value.trim().toLowerCase(), n=0;
  D.before.forEach(function(r){ var a=am[r.ID]; var cur=a||r;
    if(fStatus.value && cur.Status!==fStatus.value && r.Status!==fStatus.value) return;
    if(fCat.value && r.ID.slice(0,2)!==fCat.value) return;
    if(fSev.value && cur.Severity!==fSev.value && r.Severity!==fSev.value) return;
    if(q && (r.ID+' '+r.Control+' '+r.Evidence+' '+(a?a.Evidence:'')).toLowerCase().indexOf(q)<0) return;
    n++; tb.appendChild(el('tr',{},[el('td',{'class':'id',text:r.ID}),el('td',{text:r.Control}),el('td',{},[badge(r.Status)]),hasAfter?el('td',{},[a?badge(a.Status):el('span',{'class':'empty',text:'—'})]):null,
      el('td',{},[el('span',{'class':'sev sev-'+cur.Severity,text:cur.Severity})]),el('td',{},[el('div',{'class':'ev',text:(a&&a.Evidence)||r.Evidence}),cur.Status==='PASS'&&cur.Basis?el('div',{'class':'sub',text:T.basis+': '+T.B[cur.Basis]}):null].filter(Boolean))])); });
  cnt.textContent=n+' '+T.rows; }
[fStatus,fCat,fSev].forEach(function(x){x.addEventListener('change',renderTable)}); fQ.addEventListener('input',renderTable); renderTable();

// Manual actions
var man=el('div',{'class':'card'},[el('h2',{text:T.manual+' ('+D.manual.length+')'})]);
if(!D.manual.length) man.appendChild(el('div',{'class':'empty',text:'—'}));
else { var owners=[]; D.manual.forEach(function(m){ if(m.Owner && owners.indexOf(m.Owner)<0) owners.push(m.Owner); });
  var fOwner=el('select',{'aria-label':T.owner},[el('option',{value:'',text:T.owner+': '+T.all})]); owners.forEach(function(o){ fOwner.appendChild(el('option',{value:o,text:o})); });
  man.appendChild(el('div',{'class':'filters'},[fOwner]));
  var mt=el('table',{},[el('thead',{},[el('tr',{},[el('th',{text:T.priority}),el('th',{text:T.action}),el('th',{text:T.finding}),el('th',{text:T.owner}),el('th',{text:T.where}),el('th',{text:T.done})])])]);
  var mtb=el('tbody'); mt.appendChild(mtb); man.appendChild(el('div',{'class':'scroll'},[mt]));
  var PR={today:[T.today,'var(--crit)'],week:[T.week,'var(--serious)'],planned:[T.planned,'var(--ink2)']};
  var renderMan=function(){ mtb.textContent=''; D.manual.forEach(function(m){ if(fOwner.value && m.Owner!==fOwner.value) return; var p=PR[(m.Priority||'').toLowerCase()]||[m.Priority,'var(--ink2)'];
    mtb.appendChild(el('tr',{},[el('td',{},[el('span',{'class':'sev',style:'color:'+p[1],text:p[0]})]),el('td',{text:m.Action}),el('td',{text:m.Finding}),el('td',{text:m.Owner}),el('td',{},[el('div',{'class':'ev',text:m.Where})]),el('td',{text:m.DoneWhen})])); }); };
  fOwner.addEventListener('change',renderMan); renderMan(); }
app.appendChild(man);
app.appendChild(el('div',{'class':'note',text:T.footer}));
})();
</script>
</body>
</html>
`;
fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
fs.writeFileSync(out, html, 'utf8');
const pb = (c => { const d = c.PASS + c.PARTIAL + c.FAIL; return d ? Math.round(c.PASS * 100 / d) : 0; });
const cnt = rows => rows.reduce((m, r) => (m[r.Status] = (m[r.Status] || 0) + 1, m), { PASS: 0, PARTIAL: 0, FAIL: 0 });
console.log(`dashboard written: ${path.resolve(out)}  (before ${pb(cnt(before))}%${after.length ? `, after ${pb(cnt(after))}%` : ''}, ${before.length} controls, ${manual.length} manual actions)`);
