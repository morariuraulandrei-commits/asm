/**
 * ASM — passive external Attack Surface Monitor
 * Cloudflare Worker (edge). 100% passive & legal: subdomains from public
 * Certificate Transparency logs, public DNS, and one browser-level HTTPS GET
 * per host. No port scanning, no payloads, no intrusion.
 *
 * Routes:
 *   GET /              -> UI
 *   GET /api/asm?domain=example.com -> JSON report
 *
 * Author: Morariu Andrei Raul — https://morariuandreiraul.com/asm
 * License: MIT
 */

async function doh(name, type) {
  try {
    const r = await fetch(
      "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(name) + "&type=" + type,
      { headers: { accept: "application/dns-json" }, cf: { cacheTtl: 300 } }
    );
    if (!r.ok) return { ok: false, ad: false, answers: [] };
    const j = await r.json();
    return { ok: true, ad: j.AD === true, status: j.Status, answers: Array.isArray(j.Answer) ? j.Answer : [] };
  } catch (e) {
    return { ok: false, ad: false, answers: [] };
  }
}
function txtValues(ans) {
  return ans.map((a) => (a.data || "").replace(/^"|"$/g, "").replace(/" "/g, "")).filter(Boolean);
}
function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "max-age=60", "access-control-allow-origin": "*" },
  });
}

function addName(set, n, domain) {
  n = String(n || "").trim().toLowerCase().replace(/^\*\./, "");
  if (n && n !== domain && n.endsWith("." + domain) && /^[a-z0-9._-]+$/.test(n)) set.add(n);
}

// Subdomains from public Certificate Transparency logs.
async function crt(domain) {
  const set = new Set();
  // 1) certspotter — fast, reliable JSON
  try {
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 8000);
    const r = await fetch(
      "https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(domain) +
        "&include_subdomains=true&expand=dns_names",
      { signal: ctrl.signal, cf: { cacheTtl: 900 }, headers: { accept: "application/json", "user-agent": "ASM (+https://morariuandreiraul.com/asm)" } }
    );
    clearTimeout(to);
    if (r.ok) {
      const j = await r.json();
      for (const row of j) for (const n of (row.dns_names || [])) addName(set, n, domain);
    }
  } catch (e) {}
  // 2) crt.sh — fallback
  if (set.size === 0) {
    try {
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetch(
        "https://crt.sh/?q=" + encodeURIComponent("%." + domain) + "&output=json",
        { signal: ctrl.signal, cf: { cacheTtl: 900 }, headers: { accept: "application/json", "user-agent": "ASM (+https://morariuandreiraul.com/asm)" } }
      );
      clearTimeout(to);
      if (r.ok) {
        const j = await r.json();
        for (const row of j) for (const n of String(row.name_value || "").split(/\n|,/)) addName(set, n, domain);
      }
    } catch (e) {}
  }
  return Array.from(set).sort();
}

async function head(host) {
  try {
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 5000);
    const r = await fetch("https://" + host + "/", {
      method: "GET", redirect: "follow", signal: ctrl.signal, cf: { cacheTtl: 120 },
      headers: { "user-agent": "ASM (+https://morariuandreiraul.com/asm)" },
    });
    clearTimeout(to);
    const h = r.headers;
    const csp = h.get("content-security-policy") || "";
    const flags = {
      hsts: h.get("strict-transport-security") != null,
      csp: csp !== "",
      xcto: h.get("x-content-type-options") != null,
      xfo: h.get("x-frame-options") != null || /frame-ancestors/i.test(csp),
      ref: h.get("referrer-policy") != null,
      pp: h.get("permissions-policy") != null,
    };
    const n = Object.values(flags).filter(Boolean).length;
    return { alive: true, status: r.status, server: (h.get("server") || "").slice(0, 40), flags, headers: n };
  } catch (e) {
    return { alive: false };
  }
}

async function handleAsm(url, ctx) {
  let d = (url.searchParams.get("domain") || "").trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:.*$/, "").replace(/\.$/, "");
  d = d.replace(/^www\./, ""); // normalize www.x.com -> x.com (SPF/DMARC live on the apex)
  const valid = /^(?=.{1,253}$)([a-z0-9](-?[a-z0-9]){0,62}\.)+[a-z]{2,63}$/.test(d);
  const blocked = /(^|\.)(local|internal|lan|test|localhost|home|corp|intranet)$/.test(d) || /^\d{1,3}(\.\d{1,3}){3}$/.test(d);
  if (!valid || blocked) return json({ ok: false, error: "Invalid domain. Enter a public domain, e.g. example.com" }, 400);

  const cache = caches.default;
  const key = new Request("https://asm.local/api/asm?domain=" + d);
  const hit = await cache.match(key);
  if (hit) return hit;

  const subsAll = await crt(d);
  const subs = subsAll.slice(0, 14);

  const [txt, dmarc, dnskeyQ, caa, mx] = await Promise.all([
    doh(d, "TXT"), doh("_dmarc." + d, "TXT"), doh(d, "DNSKEY"), doh(d, "CAA"), doh(d, "MX"),
  ]);
  const spf = txtValues(txt.answers).find((t) => /v=spf1/i.test(t));
  const spfStrict = spf && /[-~]all\s*$/.test(spf);
  const dm = txtValues(dmarc.answers).find((t) => /v=DMARC1/i.test(t));
  const dmP = dm ? ((dm.match(/p=([a-z]+)/i) || [])[1] || "none") : null;
  const dnssec = dnskeyQ.answers.length > 0 || txt.ad === true;
  const hasCaa = caa.answers.length > 0;
  const hasMx = mx.answers.length > 0;

  const [apex, ...subRes] = await Promise.all([head(d), ...subs.map((s) => head(s).then((h) => ({ host: s, ...h })))]);
  const subsLive = subRes.filter((s) => s.alive);

  const emailItems = [];
  emailItems.push(spf ? { label: "SPF", status: spfStrict ? "pass" : "warn", detail: spfStrict ? "Present and restrictive." : "Present, but not -all/~all." } : { label: "SPF", status: "fail", detail: "Missing." });
  emailItems.push(dm ? { label: "DMARC", status: dmP === "reject" || dmP === "quarantine" ? "pass" : "warn", detail: "p=" + dmP + "." } : { label: "DMARC", status: "fail", detail: "Missing." });
  emailItems.push({ label: "DNSSEC", status: dnssec ? "pass" : "warn", detail: dnssec ? "Active." : "Inactive." });
  emailItems.push({ label: "CAA", status: hasCaa ? "pass" : "warn", detail: hasCaa ? "Present." : "Missing." });
  emailItems.push({ label: "MX (email)", status: "info", detail: hasMx ? mx.answers.length + " mail server(s)." : "No MX." });

  const hl = [
    ["HSTS", "hsts"], ["Content-Security-Policy", "csp"], ["X-Content-Type-Options", "xcto"],
    ["Anti-clickjacking", "xfo"], ["Referrer-Policy", "ref"], ["Permissions-Policy", "pp"],
  ];
  const headerItems = [];
  let headPass = 0;
  if (apex.alive) {
    for (const [label, k] of hl) {
      const ok = apex.flags[k];
      if (ok) headPass++;
      headerItems.push({ label, status: ok ? "pass" : "fail", detail: ok ? "Present." : "Missing." });
    }
    if (apex.server) headerItems.push({ label: "Server", status: "info", detail: apex.server });
  } else {
    headerItems.push({ label: "HTTPS", status: "warn", detail: "Apex domain did not respond over HTTPS." });
  }

  let score = 0;
  if (spfStrict) score += 10; else if (spf) score += 5;
  if (dmP === "reject" || dmP === "quarantine") score += 12; else if (dm) score += 6;
  if (dnssec) score += 10;
  if (hasCaa) score += 5;
  if (apex.alive) score += Math.round((headPass / 6) * 45);
  if (subsLive.length) score += Math.round((subsLive.filter((s) => s.flags && s.flags.hsts).length / subsLive.length) * 18);
  else score += 18;
  score = Math.max(0, Math.min(100, Math.round(score)));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  const out = new Response(JSON.stringify({
    ok: true, domain: d, score, grade,
    summary: { subsFound: subsAll.length, subsShown: subs.length, subsLive: subsLive.length, headersPass: headPass },
    sections: [
      { title: "Email & DNS security", items: emailItems },
      { title: "Security headers (apex domain)", items: headerItems },
    ],
    subdomains: subRes.map((s) => ({ host: s.host, alive: !!s.alive, server: s.server || "", headers: s.alive ? s.headers : null, hsts: s.alive ? !!(s.flags && s.flags.hsts) : false })),
    ts: Date.now(),
  }), { headers: { "content-type": "application/json; charset=utf-8", "cache-control": "max-age=600", "access-control-allow-origin": "*" } });
  ctx.waitUntil(cache.put(key, out.clone()));
  return out;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/asm") return handleAsm(url, ctx);
    return new Response(UI, { headers: { "content-type": "text/html; charset=utf-8" } });
  },
};

const UI = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASM — Attack Surface Monitor</title>
<style>
:root{--bg:#0a0a0c;--card:#141418;--line:#26262d;--fg:#e9e9ec;--mut:#9a9aa2;--red:#EC0000;--green:#38d39f;--amber:#f5a623}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font-family:ui-monospace,"DejaVu Sans Mono",monospace;line-height:1.5}
.wrap{max-width:860px;margin:0 auto;padding:40px 18px 80px}
h1{font-size:30px;margin:0 0 6px}h1 b{color:var(--red)}
.sub{color:var(--mut);margin:0 0 26px}
form{display:flex;gap:10px;flex-wrap:wrap}
input{flex:1;min-width:220px;background:var(--card);border:1px solid var(--line);color:var(--fg);padding:14px 16px;border-radius:10px;font:inherit;font-size:16px}
button{background:var(--red);color:#fff;border:0;padding:14px 22px;border-radius:10px;font:inherit;font-weight:700;cursor:pointer}
button:disabled{opacity:.5}
.ex{margin:10px 0 0;color:var(--mut);font-size:13px}.ex a{color:var(--mut)}
#out{margin-top:30px}
.score{display:flex;align-items:center;gap:20px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;margin-bottom:20px;flex-wrap:wrap}
.ring{width:96px;height:96px;border-radius:50%;display:grid;place-items:center;flex:none;font-size:30px;font-weight:700}
.sec{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:18px}
.sec h3{margin:0 0 10px;font-size:16px}
.row{display:flex;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}.row:last-child{border:0}
.dot{flex:none;width:10px;height:10px;border-radius:50%;margin-top:7px}
.pass .dot{background:var(--green)}.warn .dot{background:var(--amber)}.fail .dot{background:var(--red)}.info .dot{background:var(--mut)}
.lbl{font-weight:700}.det{color:var(--mut);font-size:14px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:700}
.ok{color:var(--green)}.no{color:var(--mut)}
.scroll{overflow-x:auto}
.note{color:var(--mut);font-size:12px;margin-top:30px;border-top:1px solid var(--line);padding-top:16px}
</style></head><body><div class="wrap">
<h1>🛰️ ASM<b>.</b></h1>
<p class="sub">Passive external attack-surface monitor — subdomains, email/DNS posture & per-host security headers.</p>
<form id="f"><input id="d" placeholder="example.com" autocomplete="off" autocapitalize="off" spellcheck="false"><button id="b">Scan</button></form>
<p class="ex">Try: <a href="#" data-d="github.com">github.com</a> · <a href="#" data-d="tryhackme.com">tryhackme.com</a></p>
<div id="out"></div>
<p class="note">ASM performs no active scanning: subdomains come from public Certificate Transparency logs, and each host is checked with a single browser-level HTTPS GET. No ports, payloads or intrusion. GDPR-clean.</p>
</div><script>
var col={A:"#38d39f",B:"#8ed34f",C:"#f5a623",D:"#f5781a",F:"#EC0000"};
function run(dom){
  var out=document.getElementById('out'),b=document.getElementById('b');
  out.innerHTML='<p style="color:#9a9aa2">Scanning '+dom+'… (certificate logs + live checks, up to ~15s)</p>';b.disabled=true;
  fetch('/api/asm?domain='+encodeURIComponent(dom)).then(function(r){return r.json()}).then(function(j){
    b.disabled=false;
    if(!j.ok){out.innerHTML='<p style="color:#EC0000">'+(j.error||'Error')+'</p>';return}
    var c=col[j.grade]||'#9a9aa2',s=j.summary;
    var h='<div class="score"><div class="ring" style="color:'+c+';background:conic-gradient('+c+' '+(j.score*3.6)+'deg,#26262d 0)"><div style="width:76px;height:76px;border-radius:50%;background:#141418;display:grid;place-items:center">'+j.grade+'</div></div><div><div style="font-size:30px;font-weight:700">'+j.score+'<span style="color:#9a9aa2;font-size:18px">/100</span></div><div style="color:#9a9aa2">'+j.domain+'</div><div style="color:#9a9aa2;font-size:13px;margin-top:4px">'+s.subsFound+' subdomains discovered · '+s.subsLive+' live · '+s.headersPass+'/6 headers</div></div></div>';
    j.sections.forEach(function(sec){
      h+='<div class="sec"><h3>'+sec.title+'</h3>';
      sec.items.forEach(function(x){h+='<div class="row '+x.status+'"><div class="dot"></div><div><div class="lbl">'+x.label+'</div><div class="det">'+x.detail+'</div></div></div>'});
      h+='</div>';
    });
    if(j.subdomains&&j.subdomains.length){
      h+='<div class="sec"><h3>Subdomains ('+j.subdomains.length+' checked of '+s.subsFound+')</h3><div class="scroll"><table><tr><th>Host</th><th>State</th><th>Server</th><th>Headers</th><th>HSTS</th></tr>';
      j.subdomains.forEach(function(x){
        h+='<tr><td>'+x.host+'</td><td>'+(x.alive?'<span class="ok">live</span>':'<span class="no">—</span>')+'</td><td>'+(x.server||'—')+'</td><td>'+(x.headers!=null?x.headers+'/6':'—')+'</td><td>'+(x.alive?(x.hsts?'<span class="ok">yes</span>':'<span class="no">no</span>'):'—')+'</td></tr>';
      });
      h+='</table></div></div>';
    }
    out.innerHTML=h;
  }).catch(function(){b.disabled=false;out.innerHTML='<p style="color:#EC0000">Network error.</p>'});
}
document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();var d=document.getElementById('d').value.trim();if(d)run(d)});
document.querySelectorAll('.ex a').forEach(function(a){a.addEventListener('click',function(e){e.preventDefault();document.getElementById('d').value=a.dataset.d;run(a.dataset.d)})});
</script></body></html>`;
