const $ = id => document.getElementById(id);
let pendingHost = null, lastSeq = 0, followLog = true;
const logRows = [];
const AGENT_COLORS = {coordinator:"#2dd4bf",recon:"#38bdf8",server:"#fbbf24",web:"#f472b6",
  api:"#a78bfa",wordpress:"#60a5fa",takeover:"#fb7185",agent:"#94a3b8"};
const agentLastSeen = {};

async function api(path, opts) {
  const r = await fetch(path, opts);
  return r.json().catch(() => ({ok:false, error:"bad response"}));
}
function esc(s){return String(s??"").replace(/[&<>\"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function countUp(el, target){
  const start = parseInt(el.dataset.v||"0",10);
  if (start === target) { el.textContent = target; return; }
  el.dataset.v = target;
  const t0 = performance.now(), dur = 700;
  const tick = t => { const p = Math.min(1,(t-t0)/dur);
    el.textContent = Math.round(start + (target-start)*(1-Math.pow(1-p,3)));
    if (p<1) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}

function renderAgents(agents){
  if (!agents || !agents.length) { $("agents").innerHTML = '<p class="hint">Agents load nahi hue.</p>'; return; }
  const now = Date.now();
  $("agents").innerHTML = agents.map(a=>{
    const key = (a.name||"").toLowerCase();
    const color = AGENT_COLORS[key] || "#94a3b8";
    const active = agentLastSeen[key] && (now - agentLastSeen[key] < 45000);
    return `<div class="agent${active?" active":""}" id="agent-${esc(key)}" data-agent="${esc(key)}" title="Click: sirf is agent ka log" style="cursor:pointer">
      <div class="avatar" style="background:${color}">${esc((a.title||a.name||"?").trim()[0].toUpperCase())}</div>
      <div class="a-name">${esc(a.title||a.name)}</div>
      <div class="a-focus">${esc(a.focus||"")}</div>
      <div class="a-state">${active?"● kaam kar raha hai":"○ tayyar"}</div></div>`;
  }).join("");
}

async function refreshStatus() {
  const s = await api("/api/status");
  if (!s.ok) { $("statusbar").innerHTML = '<span class="pulse-dot"></span>Status nahi mila'; return; }
  $("statusbar").innerHTML = `<span class="pulse-dot"></span>Dashboard <b class="ok">UP</b> &middot; OmniRoute ` +
    (s.omniroute.up ? `<b class="ok">UP</b> (${s.omniroute.models} models)` : `<b class="bad">DOWN</b>`) +
    ` &middot; Tools ${s.tools.installed}/${s.tools.registry}` +
    (s.privileges ? ` &middot; ${s.privileges.can_privileged ? '<b class="ok">full permission</b>' : '<b class="bad">fallback mode</b>'}` : "") +
    (s.orchestrator ? ` &middot; Orchestrator <b class="ok">ON</b>` : "");
  countUp($("stat-models"), s.omniroute.models||0);
  $("stat-tools").textContent = `${s.tools.installed}/${s.tools.registry}`;
  countUp($("stat-agents"), (s.agents||[]).length);
  countUp($("stat-skills"), (s.skills||[]).length);
  countUp($("stat-scope"), (s.scope||[]).length);
  renderAgents(s.agents);
  $("scope").innerHTML = s.scope.length
    ? s.scope.map(x=>`<li>⌖ ${esc(x)}</li>`).join("")
    : "<li>abi koi scope confirm nahi</li>";
  $("skills").innerHTML = s.skills.length
    ? s.skills.map(x=>`<li>✦ ${esc(x.title)}</li>`).join("")
    : "<li>abi koi skill nahi</li>";
  $("jobstate").textContent = s.job.running
    ? `● Job chal raha hai: ${s.job.host} (${s.job.started})${s.job.cancel_requested ? " — stopping..." : ""}`
    : (s.job.result_status ? `Last job: ${s.job.result_status}` : "");
  $("run").disabled = !!s.job.running;
  $("stop").disabled = !s.job.running;
  const h = await api("/api/history");
  $("history").innerHTML = (h.history||[]).slice(-8).reverse()
    .map(x=>`<li>${esc(x.time||"")} ${esc(x.goal||x.action||x.target||"")}</li>`).join("") || "<li>koi history nahi</li>";
  const r = await api("/api/reports");
  const groups = {};
  (r.reports||[]).forEach(x=>{
    const parts = String(x.name).split("/");
    const domain = parts.length>1 ? parts[0] : "(root)";
    (groups[domain] = groups[domain]||[]).push(
      {file: parts.slice(1).join("/")||parts[0], url: x.url, size: x.size});
  });
  $("reports").innerHTML = Object.keys(groups).length
    ? Object.entries(groups).map(([d,files])=>
        `<div class="report-domain"><div class="d-name">▦ ${esc(d)}/</div><ul>` +
        files.slice(0,8).map(f=>`<li><a href="${esc(f.url||"#")}" target="_blank" rel="noopener">${esc(f.file)}</a> <span class="hint">${Math.round((f.size||0)/1024)} KB</span></li>`).join("") + `</ul></div>`).join("")
    : '<p class="hint">koi report nahi</p>';
}

async function loadTools() {
  const t = await api("/api/tools");
  const tools = t.tools || [];
  $("toolcount").textContent = `(${tools.filter(x=>x.installed).length}/${tools.length} installed, missing pehli dafa use par auto-install)`;
  const render = () => {
    const q = $("toolsearch").value.toLowerCase();
    const state = $("toolstate").value;
    const matched = tools.filter(x =>
      (!q || (x.name+" "+x.category+" "+x.desc).toLowerCase().includes(q)) &&
      (!state || (state === "installed") === !!x.installed));
    $("toolshown").textContent = `${matched.length} tools mile`;
    $("tools").innerHTML = matched.slice(0, 240)
      .map(x=>`<div class="tool"><b>${esc(x.name)}</b> <span class="cat">${esc(x.category)}</span> ` +
              (x.installed?'<span class="ok">● installed</span>':'<span class="bad">○ missing</span>') +
              `<div class="desc">${esc(x.desc)}</div></div>`).join("");
  };
  render();
  $("toolsearch").addEventListener("input", render);
  $("toolstate").addEventListener("change", render);
}

function logClass(text){
  if (/FAIL|error|band ho gaya/i.test(text)) return "lg-fail";
  if (/OK|complete|khatam|verified/i.test(text)) return "lg-ok";
  if (/scope|confirm|unverified|potential/i.test(text)) return "lg-warn";
  if (/\[coordinator\]|\[recon\]|\[server\]|\[web\]|\[api\]|\[wordpress\]|\[takeover\]/i.test(text)) return "lg-agent";
  return "";
}
function addDiscussion(who, text, time){
  const box = $("discussion");
  const hint = box.querySelector("p.hint"); if (hint) hint.remove();
  const color = AGENT_COLORS[who] || "#94a3b8";
  const div = document.createElement("div");
  div.className = "msg";
  div.innerHTML = `<div class="m-avatar" style="background:${color}">${esc(who[0].toUpperCase())}</div>
    <div class="m-body"><span class="m-who" style="color:${color}">${esc(who)}</span><span class="m-time">${esc(time||"")}</span><br>${esc(text)}</div>`;
  box.appendChild(div);
  while (box.children.length > 120) box.removeChild(box.firstChild);
  if (followLog) box.scrollTop = box.scrollHeight;
  agentLastSeen[who] = Date.now();
  const card = $("agent-"+who);
  if (card) { card.classList.add("active");
    const st = card.querySelector(".a-state"); if (st) st.textContent = "● kaam kar raha hai"; }
}
function applyLogFilter(){
  const q = $("logsearch").value.toLowerCase();
  const agent = $("agentfilter").value;
  const level = $("levelfilter").value;
  let shown = 0;
  document.querySelectorAll("#log > span").forEach((el, i) => {
    const row = logRows[i] || {text: el.textContent};
    const ok = (!q || row.text.toLowerCase().includes(q)) &&
      (!agent || row.text.toLowerCase().includes("["+agent+"]")) &&
      (!level || el.classList.contains(level));
    el.style.display = ok ? "" : "none";
    if (ok) shown++;
  });
  $("logcount").textContent = shown + " lines";
}
function addLog(row) {
  logRows.push(row); if (logRows.length > 400) logRows.shift();
  const el = $("log");
  const line = document.createElement("span");
  line.className = logClass(row.text);
  line.textContent = `[${row.time}] ${row.text}\n`;
  el.appendChild(line);
  while (el.childNodes.length > 400) el.removeChild(el.firstChild);
  if (followLog) el.scrollTop = el.scrollHeight;
  applyLogFilter();
  lastSeq = Math.max(lastSeq, row.seq);
  const m = String(row.text).match(/\[(coordinator|recon|server|web|api|wordpress|takeover)\]\s*(.*)/i);
  if (m) addDiscussion(m[1].toLowerCase(), m[2] || row.text, row.time);
}
function connectStream() {
  const es = new EventSource("/api/stream?since=" + lastSeq);
  es.onmessage = e => { try { addLog(JSON.parse(e.data)); } catch(_){} };
  es.onerror = () => { es.close(); setTimeout(connectStream, 3000); };
}
async function loadOldLogs() {
  const r = await api("/api/logs?since=0");
  (r.lines||[]).slice(-200).forEach(addLog);
}

async function run() {
  const goal = $("goal").value.trim();
  if (!goal) { $("goal").focus(); return; }
  const res = await api("/api/run", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({goal, max_steps:+$("steps").value, parallel:+$("parallel").value})});
  if (res.need_scope) {
    pendingHost = res.host;
    $("scopetext").textContent = `Scope confirm karo (sirf pehli dafa): ${res.host}. Sirf wahi target jis ki testing ki permission hai.`;
    $("scopebox").classList.remove("hidden");
  } else if (!res.ok) {
    alert(res.error || "Job start nahi hua");
  } else {
    $("scopebox").classList.add("hidden");
  }
  refreshStatus();
}
$("run").addEventListener("click", run);
$("goal").addEventListener("keydown", e => { if (e.key === "Enter") run(); });
$("stop").addEventListener("click", async () => { await api("/api/stop",{method:"POST"}); refreshStatus(); });
$("confirmscope").addEventListener("click", async () => {
  if (!pendingHost) return;
  await api("/api/scope", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({host: pendingHost})});
  $("scopebox").classList.add("hidden");
  run();
});
document.querySelectorAll(".chip").forEach(c => c.addEventListener("click", () => {
  const typed = $("goal").value.match(/[a-z0-9.-]+\.[a-z]{2,}|\d+\.\d+\.\d+\.\d+/i);
  $("goal").value = typed ? c.dataset.goal.replace("example.com", typed[0]) : c.dataset.goal;
  $("goal").focus();
}));

["logsearch","agentfilter","levelfilter"].forEach(id =>
  $(id).addEventListener("input", applyLogFilter));
$("followbtn").addEventListener("click", () => {
  followLog = !followLog;
  $("followbtn").textContent = "Follow: " + (followLog ? "ON" : "OFF");
  $("followbtn").setAttribute("aria-pressed", followLog);
});
$("copylog").addEventListener("click", () => {
  const visible = [...document.querySelectorAll("#log > span")]
    .filter(el => el.style.display !== "none").map(el => el.textContent).join("");
  if (navigator.clipboard) navigator.clipboard.writeText(visible);
  $("copylog").textContent = "Copied!";
  setTimeout(() => $("copylog").textContent = "Copy log", 1500);
});
document.addEventListener("click", e => {
  const card = e.target.closest(".agent[data-agent]");
  if (card) { $("agentfilter").value = card.dataset.agent; applyLogFilter();
    $("log").scrollIntoView({behavior:"smooth"}); }
});
loadOldLogs().then(connectStream);
refreshStatus(); loadTools();
setInterval(refreshStatus, 5000);
