const $=s=>document.querySelector(s),SEV=["critical","high","medium","low"];
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
const time=t=>t?new Date(t).toLocaleTimeString():"n/a";
async function api(url,method="GET",body){const r=await fetch(url,{method,headers:{"Content-Type":"application/json"},body:body&&JSON.stringify(body)});const d=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(Error(d.error||"Request failed. Try again shortly."),{status:r.status});return d}
function toast(t){$("#toast").textContent=t;setTimeout(()=>$("#toast").textContent="",2500)}
const card=(title,html,wide)=>`<section class="card ${wide?"wide":""}" id="${title.replace(/\W+/g,"-")}"><h2>${title}</h2>${html}</section>`;
const table=(head,rows)=>`<div class="scroll"><table><tr>${head.map(h=>`<th>${h}</th>`).join("")}</tr>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")||"<tr><td>No records yet.</td></tr>"}</table></div>`;
const bars=items=>{const max=Math.max(1,...items.map(i=>i[1]));return items.map(([n,v,c])=>`<div class="bar"><span>${esc(n)}</span><svg viewBox="0 0 100 8" preserveAspectRatio="none"><rect class="${c||""}" width="${v/max*100}" height="8"/></svg><b>${v}</b></div>`).join("")};
const tally=(list,key)=>Object.entries(list.reduce((a,x)=>(a[x[key]]=(a[x[key]]||0)+1,a),{}));
const spot=ip=>{const n=[...ip].reduce((a,c)=>a*31+c.charCodeAt(0)>>>0,7);return[20+n%360,20+(n>>>9)%140]};
function render(d){
 const count=Object.fromEntries(d.counts.map(x=>[x.severity,x.count])),E=d.events,pill=s=>`<span class="pill ${esc(s)}">${esc(s)}</span>`;
 const level=d.risk>=60?"critical":d.risk>=30?"medium":"low";
 const fraud=E.filter(e=>/login|credential|api|traffic|endpoint/i.test(e.category));
 const act=e=>e.status==="resolved"?"":`${e.status==="open"?`<button data-do="investigate" data-id="${e.id}">Investigate</button> `:""}<button data-do="resolve" data-id="${e.id}">Resolve</button>`;
 $("main").innerHTML=[
 card("Security overview",`<div class="score ${level}"><svg viewBox="0 0 36 36"><circle cx="18" cy="18" r="15.9"/><circle class="arc" cx="18" cy="18" r="15.9" pathLength="100" stroke-dasharray="${d.score} 100"/></svg><strong>${d.score}</strong></div><p>Security score out of 100. Protection status: ${level==="low"?"stable":level==="medium"?"elevated":"action needed"}.</p>`),
 card("Risk assessment",`<p class="big">${d.risk}<small>/100</small></p><p>Unresolved events weighted: critical 25, high 12, medium 5, low 1.</p>${bars(SEV.map(s=>[s,count[s]||0,s]))}`),
 card("Fraud detection analytics",`<p>Unresolved signals by category (simulated unless marked live).</p>${bars(tally(fraud.filter(e=>e.status!=="resolved"),"category"))}`),
 card("Threat map",`<svg class="map" viewBox="0 0 400 180" role="img" aria-label="Simulated threat positions">${[...Array(9)].map((_,i)=>`<path d="M${i*50} 0V180M0 ${i*30}H400"/>`).join("")}${E.filter(e=>e.status!=="resolved").map(e=>{const[x,y]=spot(e.source);return`<circle class="${esc(e.severity)}" cx="${x}" cy="${y}" r="6" data-ip="${esc(e.source)}"><title>${esc(e.source)}</title></circle>`}).join("")}</svg><p id="mapInfo">Select a point. Positions are illustrative, not geolocation.</p>`,1),
 card("Live event feed",`<button id="simulate">Simulate threat</button><ol>${E.slice(0,7).map(e=>`<li>${pill(e.severity)} ${time(e.created_at)} ${esc(e.category)}</li>`).join("")}</ol>`),
 card("Incident management",table(["Severity","Category","Source","Detail","Status","Action"],E.map(e=>[pill(e.severity),esc(e.category),esc(e.source),esc(e.detail),esc(e.status),act(e)])),1),
 card("Alerts and suspicious activity",table(["Alert","Source"],E.filter(e=>e.status!=="resolved"&&/critical|high/.test(e.severity)).map(e=>[`${pill(e.severity)} ${esc(e.detail)}`,esc(e.source)])),1),
 card("IP monitoring",table(["IP","Events","Open","Assessment"],d.ips.map(x=>[esc(x.ip),x.events,x.open,x.reputation])),1),
 card("Login and session activity",`<p>Signed in ${time(d.session.since)} from ${esc(d.session.ip)}. Expires ${time(d.session.expires)}. Failed sign-ins from this IP in 15 minutes: ${d.session.failed}.</p>${table(["Time","User","Result"],d.logs.filter(l=>l.action.startsWith("login")).map(l=>[time(l.created_at),esc(l.actor),esc(l.action)]))}`,1),
 card("System health",table(["Check","Reading"],[["Database",d.health.database],["Uptime",d.health.uptime+" s"],["Memory",d.health.memoryMB+" MB"],["Node",d.health.node]])),
 card("Security event logs",table(["Time","Actor","Action","Detail"],d.logs.map(l=>[time(l.created_at),esc(l.actor),esc(l.action),esc(l.detail)])),1)].join("");
 if(!$("nav").innerHTML)$("nav").innerHTML=[...document.querySelectorAll("main section")].map(s=>`<a href="#${s.id}">${s.querySelector("h2").textContent}</a>`).join("");
}
const signedOut=()=>{$("#app").classList.add("hidden");$("#loginForm").classList.remove("hidden")};
async function refresh(){try{render(await api("/api/overview"));$("#loginForm").classList.add("hidden");$("#app").classList.remove("hidden")}catch(e){e.status===401?signedOut():toast(e.message)}}
$("#loginForm").onsubmit=async e=>{e.preventDefault();try{await api("/api/login","POST",Object.fromEntries(new FormData(e.target)));e.target.reset();$("#loginError").textContent="";await refresh()}catch(x){$("#loginError").textContent=x.message}};
$("#logoutBtn").onclick=async()=>{try{await api("/api/logout","POST",{});signedOut()}catch(e){toast(e.message)}};
$("main").onclick=async e=>{const t=e.target;if(t.dataset.ip){$("#mapInfo").textContent=`${t.dataset.ip} (${t.getAttribute("class")}, simulated position)`;return}
 try{if(t.id==="simulate")await api("/api/events/simulate","POST",{});else if(t.dataset.do)await api(`/api/events/${t.dataset.id}/${t.dataset.do}`,"PATCH",{});else return;await refresh()}catch(x){toast(x.message)}};
api("/api/session").then(s=>s.authenticated?refresh():signedOut()).catch(e=>{signedOut();toast(e.message)});
setInterval(()=>$("#app").classList.contains("hidden")||refresh(),30000);
