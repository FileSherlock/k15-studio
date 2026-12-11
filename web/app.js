// k15 studio: the page. It talks to the program that served it, with a session that the
// one-time link's token was traded for.
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const SESSION = "k15studio.session";

let session = localStorage.getItem(SESSION);
let state = null;      // what /api/state said
let jobId = null;
let since = 0;
let polling = null;
let formMem = {};      // what the form last said: kept by the program, in its folder
let formTimer = null;

// ---- talking to the program ---------------------------------------------------------

async function api(method, path, body, signal) {
  const r = await fetch(path, {
    method,
    signal,
    headers: { "Authorization": "Bearer " + session, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });
  let data = {};
  try { data = await r.json(); } catch (_) { /* not JSON */ }
  if (r.status === 401) {
    showFatal("This page has no session with k15-studio (it was restarted, or this is another browser). Open the link it printed in the terminal; each link works once.");
    throw new Error("no session");
  }
  return { ok: r.ok, status: r.status, data };
}

async function startSession() {
  const m = location.hash.match(/[#&]t=([0-9a-f]+)/);
  if (!m) return;
  history.replaceState(null, "", "/");
  const r = await fetch("/api/session", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: m[1] }),
  });
  const data = await r.json().catch(() => ({}));
  if (r.ok && data.session) {
    session = data.session;
    localStorage.setItem(SESSION, session);
  } else if (!session) {
    throw new Error(data.error || "The link did not work.");
  }
}

function showFatal(msg) {
  const f = $("#fatal");
  f.textContent = msg;
  f.hidden = false;
  $("#form").hidden = true;
  $("#job").hidden = true;
}

// ---- the form ------------------------------------------------------------------------

const form = $("#form");

function radio(name) {
  const r = $(`input[name="${name}"]:checked`, form);
  return r ? r.value : "";
}
function setRadio(name, value) {
  const r = $(`input[name="${name}"][value="${CSS.escape(value)}"]`, form);
  if (r) r.checked = true;
}

const defaults = {
  target: "", action: "", site: "", name: "", sans: "", fixed: "0", ip: "", ip6: "",
  host: "", provider: "hetzner", hcloudServer: "", hcloudKey: "", linodeId: "", linodeHelper: "", linodeK15: "",
  rescue: "", boot: "", disk: "", first: false, email: "", staging: false, sshKey: "",
  certMode: "private", certDir: "", firmware: "download", firmwareDir: "",
  port80: "redirect", hsts: "", cache: "", headers: "", compress: true,
  actionFor: {},
};

function readForm() {
  const v = {};
  for (const k of Object.keys(defaults)) {
    if (k === "actionFor") continue;
    const el = form.elements[k];
    if (!el) continue;
    if (el instanceof RadioNodeList) v[k] = radio(k);
    else if (el.type === "checkbox") v[k] = el.checked;
    else v[k] = el.value;
  }
  // (a radio's input event comes before its change event: the action still checked may be
  // the other system's)
  const a = $('input[name="action"]:checked', form);
  v.action = a ? a.value : "";
  v.actionFor = Object.assign({}, saved().actionFor);
  if (v.target && a && a.dataset.for === v.target) v.actionFor[v.target] = a.value;
  return v;
}

function saved() {
  return Object.assign({}, defaults, formMem);
}

function fillForm(v) {
  for (const [k, val] of Object.entries(v)) {
    if (k === "action" || k === "actionFor") continue;
    const el = form.elements[k];
    if (!el) continue;
    if (el instanceof RadioNodeList) setRadio(k, String(val));
    else if (el.type === "checkbox") el.checked = !!val;
    else el.value = val;
  }
  pickAction(v.target, v.actionFor);
}

// each system remembers what was last done with it
function pickAction(target, actionFor) {
  $$('input[name="action"]', form).forEach(r => { r.checked = false; });
  if (!target || target === "rpi4") return;
  const want = (actionFor || {})[target] || (target === "x86" ? "publish" : "deploy");
  const r = $(`input[name="action"][data-for="${target}"][value="${want}"]`, form);
  if (r) r.checked = true;
}

function remember() {
  formMem = readForm();
  clearTimeout(formTimer);
  formTimer = setTimeout(() => api("POST", "/api/form", formMem).catch(() => {}), 500);
}

// what is shown follows what is chosen
function update() {
  const target = radio("target");
  const action = target === "rpi4" ? "build" : radio("action");
  const ctx = {
    target, action,
    provider: form.elements.provider.value,
    cert: radio("certMode"),
    firmware: radio("firmware"),
  };
  // radios of the action that belong to the other system are not part of the form
  $$('input[name="action"]', form).forEach(r => { r.disabled = r.dataset.for !== target; });
  for (const el of $$("[data-show-target], [data-show-action], [data-hide-action], [data-show-provider], [data-show-cert], [data-show-firmware]", form)) {
    let show = true;
    const has = (attr, val) => el.dataset[attr].split(" ").includes(val);
    if (el.dataset.showTarget !== undefined) show &&= has("showTarget", target);
    if (el.dataset.showAction !== undefined) show &&= !!action && has("showAction", action);
    if (el.dataset.hideAction !== undefined) show &&= !has("hideAction", action);
    if (el.dataset.showProvider !== undefined) show &&= has("showProvider", ctx.provider);
    if (el.dataset.showCert !== undefined) show &&= has("showCert", ctx.cert);
    if (el.dataset.showFirmware !== undefined) show &&= has("showFirmware", ctx.firmware);
    el.hidden = !show;
  }
  let n = target === "rpi4" ? 1 : 2;
  for (const num of $$("[data-num]", form)) {
    if (num.closest("[hidden]")) continue;
    num.textContent = ++n;
  }
  const label = {
    "x86/publish": "Publish to the server",
    "x86/build": "Make the disk image",
    "arm/deploy": "Start it on the server",
    "arm/build": "Make the disk image",
    "rpi4/build": "Make the SD card image",
  }[`${target}/${action}`];
  const go = $("#goBtn");
  go.textContent = label || "Go";
  const missing = state ? (state.missing[`${target}/${action}`] || []) : [];
  const names = missing.map(id => checkLabel(id));
  $("#needsMsg").textContent = missing.length ? "Missing on this machine: " + names.join(", ") + " (see Setup)." : "";
  go.disabled = !label || missing.length > 0;
}

function checkLabel(id) {
  const c = state && state.checks.find(c => c.id === id);
  return c ? c.label : id;
}

function clearErrors() {
  $$(".err[data-err]").forEach(e => { e.textContent = ""; });
  $$(".bad").forEach(e => e.classList.remove("bad"));
  $("#setupError").hidden = true;
}

function showErrors(errs, root = document) {
  let first = null;
  for (const [k, msg] of Object.entries(errs)) {
    if (k === "setup") {
      const s = $("#setupError");
      s.textContent = msg;
      s.hidden = false;
      first = first || s;
      continue;
    }
    const e = $(`.err[data-err="${k}"]`, root);
    if (e) e.textContent = msg;
    const input = root.querySelector(`[name="${k}"], #${CSS.escape(k)}`);
    if (input && input.classList) input.classList.add("bad");
    first = first || e;
  }
  if (first) first.scrollIntoView({ behavior: "smooth", block: "center" });
}

function formBody() {
  const v = readForm();
  const target = v.target;
  return {
    target,
    action: target === "rpi4" ? "build" : v.action,
    site: v.site.trim(),
    name: v.name.trim(),
    sans: [v.sans],
    fixed: v.fixed === "1",
    ip: v.ip.trim(),
    ip6: v.ip6.trim(),
    port80: v.port80,
    hsts: v.hsts.trim(),
    cache: v.cache.trim(),
    headers: [v.headers],
    noCompress: !v.compress,
    certMode: v.certMode,
    certDir: v.certDir.trim(),
    host: v.host.trim(),
    provider: v.provider,
    hcloudServer: v.hcloudServer.trim(),
    hcloudKey: v.hcloudKey.trim(),
    linodeId: v.linodeId.trim(),
    linodeHelper: v.linodeHelper.trim(),
    linodeK15: v.linodeK15.trim(),
    rescue: v.rescue.trim(),
    boot: v.boot.trim(),
    disk: v.disk.trim(),
    first: v.first,
    email: v.email.trim(),
    staging: v.staging,
    sshKey: v.sshKey.trim(),
    firmware: v.firmware,
    firmwareDir: v.firmwareDir.trim(),
  };
}

form.addEventListener("change", e => {
  if (e.target.name === "target") pickAction(e.target.value, saved().actionFor);
  if (e.target.name === "ip") setRadio("fixed", "1");
  update();
  remember();
  if (e.target.name === "site") siteInfo();
});
form.addEventListener("input", e => {
  if (e.target.name === "ip" && e.target.value) setRadio("fixed", "1");
  remember();
});

form.addEventListener("submit", async e => {
  e.preventDefault();
  clearErrors();
  const body = formBody();
  const go = $("#goBtn");
  go.disabled = true;
  try {
    if (body.action === "publish" || body.action === "deploy") {
      // what is wrong first; then the question; then the deed
      const c = await api("POST", "/api/run", Object.assign({ check: true }, body));
      if (!c.ok) {
        if (c.data.errors) showErrors(c.data.errors, form);
        else alert(c.data.error || "That did not work.");
        return;
      }
      const what = body.action === "publish"
        ? `Publish ${body.name} on ${body.host}?\n\nThe server's whole disk is written over, and the server is without a site for a minute or two.`
        : `Start k15 on ${body.host}?\n\nIt replaces the running Debian until the server is reset.`;
      if (!confirm(what)) return;
    }
    const r = await api("POST", "/api/run", body);
    if (r.ok) {
      showJob(r.data.job);
    } else if (r.data.errors) {
      showErrors(r.data.errors, form);
    } else {
      alert(r.data.error || "That did not work.");
    }
  } finally {
    update();
  }
});

let siteTimer = null;
$("#site").addEventListener("input", () => {
  clearTimeout(siteTimer);
  siteTimer = setTimeout(siteInfo, 400);
});

let siteAsk = null;   // (the question before: given up when another is asked)
async function siteInfo() {
  const p = $("#site").value.trim();
  const out = $("#siteInfo");
  out.textContent = "";
  if (siteAsk) siteAsk.abort();
  if (!p) return;
  const ask = siteAsk = new AbortController();
  let r;
  try {
    r = await api("GET", "/api/site?path=" + encodeURIComponent(p), undefined, ask.signal);
  } catch (e) {
    if (e.name === "AbortError") return;
    throw e;
  }
  if (ask !== siteAsk) return;
  if (!r.ok) { out.textContent = r.data.error || ""; return; }
  const d = r.data;
  const bits = [`${d.files.toLocaleString()}${d.more ? "+" : ""} file${d.files === 1 ? "" : "s"}, ${size(d.bytes)}`];
  bits.push(d.index ? "index.html ✓" : "no index.html: “/” will be not found");
  if (d.notFound) bits.push("404.html ✓");
  if (d.tooLarge) bits.push("too large: an image holds 768 MB at most");
  if (d.outside) bits.push(`${d.outside.toLocaleString()} ${d.outside === 1 ? "is a link" : "are links"} to outside the folder: what ${d.outside === 1 ? "it points" : "they point"} at is packed too`);
  out.textContent = bits.join(" · ");
}

function size(n) {
  if (n < 1024) return `${n} bytes`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

// ---- a job ---------------------------------------------------------------------------

function showJob(id) {
  jobId = id;
  since = 0;
  $("#log").textContent = "";
  $("#results").textContent = "";
  $("#jobState").hidden = true;
  $("#stopBtn").hidden = false;
  $("#backBtn").hidden = true;
  $("#logBox").open = true;
  form.hidden = true;
  $("#job").hidden = false;
  window.scrollTo({ top: 0 });
  poll();
}

let lastWarning = "";

async function poll() {
  clearTimeout(polling);
  if (!jobId) return;
  let r;
  try {
    r = await api("GET", `/api/job?id=${encodeURIComponent(jobId)}&since=${since}`);
  } catch (_) {
    polling = setTimeout(poll, 2000);
    return;
  }
  if (!r.ok) return;
  const j = r.data;
  lastWarning = j.warning || "";
  $("#jobTitle").textContent = j.title;
  const mins = Math.floor(j.seconds / 60), secs = j.seconds % 60;
  $("#jobTime").textContent = (j.state === "running" ? "Running for " : "Took ") + (mins ? `${mins} min ` : "") + `${secs} s`;

  const steps = $("#jobSteps");
  steps.textContent = "";
  j.steps.forEach((s, i) => {
    const li = document.createElement("li");
    li.textContent = s;
    if (i < j.step || j.state === "ok") li.className = "done";
    else if (i === j.step) li.className = j.state === "running" ? "now" : (j.state === "failed" ? "failed" : "");
    steps.append(li);
  });

  if (j.lines && j.lines.length) {
    const log = $("#log");
    const atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
    log.append(document.createTextNode(j.lines.join("\n") + "\n"));
    if (atEnd) log.scrollTop = log.scrollHeight;
  }
  since = j.next;

  if (j.state === "running") {
    polling = setTimeout(poll, 600);
    return;
  }
  $("#stopBtn").hidden = true;
  $("#backBtn").hidden = false;
  const st = $("#jobState");
  st.hidden = false;
  if (j.state === "ok") {
    st.className = "notice ok";
    st.textContent = "Done.";
    $("#logBox").open = false;
    showResults(j);
  } else if (j.state === "cancelled") {
    st.className = "notice warn";
    st.textContent = "Stopped.";
  } else {
    st.className = "notice error";
    st.textContent = "It did not work: " + (j.error || "see below") + ". What the tools said is below.";
  }
  refreshState();
}

function showResults(j) {
  const box = $("#results");
  box.textContent = "";
  for (const res of j.results || []) {
    const div = document.createElement("div");
    div.className = "result";
    const h = document.createElement("h3");
    h.textContent = res.label;
    if (res.size) {
      const s = document.createElement("span");
      s.className = "size";
      s.textContent = size(res.size);
      h.append(s);
    }
    if (res.secret) {
      const s = document.createElement("span");
      s.className = "secret";
      s.textContent = "holds the private key: keep it to yourself";
      h.append(s);
    }
    div.append(h);
    if (res.text) {
      const p = document.createElement("p");
      p.textContent = res.text;
      div.append(p);
    }
    if (res.kind === "link") {
      const a = document.createElement("a");
      a.className = "open";
      a.href = res.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = "Open " + res.url;
      div.append(a);
    }
    if (res.kind === "file") {
      const row = document.createElement("div");
      row.className = "row";
      const lab = document.createElement("span");
      lab.textContent = "Save to";
      lab.className = "help";
      lab.style.margin = "0";
      const dir = document.createElement("input");
      dir.type = "text";
      dir.value = state ? state.saveDir : "";
      dir.spellcheck = false;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "primary";
      btn.textContent = "Save " + res.name;
      const out = document.createElement("div");
      out.className = "saved";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        out.className = "saved";
        out.textContent = "Saving…";
        const r = await api("POST", "/api/save", { job: j.id, result: res.id, dir: dir.value });
        btn.disabled = false;
        if (!r.ok) {
          out.className = "err";
          out.textContent = r.data.error || "It could not be saved.";
          return;
        }
        out.textContent = "Saved: " + r.data.path;
        const show = document.createElement("button");
        show.type = "button";
        show.className = "secondary";
        show.textContent = "Show in folder";
        show.addEventListener("click", () => api("POST", "/api/reveal", { path: r.data.path }));
        out.append(show);
        if (state) state.saveDir = dir.value;
      });
      row.append(lab, dir, btn);
      div.append(row, out);
    }
    box.append(div);
  }
}

$("#stopBtn").addEventListener("click", async () => {
  if (!confirm("Stop it?" + (lastWarning ? "\n\n" + lastWarning : ""))) return;
  await api("POST", "/api/job/stop", { id: jobId });
  poll();
});

$("#backBtn").addEventListener("click", () => {
  if (jobId) api("POST", "/api/job/close", { id: jobId }).catch(() => {});
  jobId = null;
  $("#job").hidden = true;
  form.hidden = false;
  update();
});

// ---- setup ---------------------------------------------------------------------------

async function refreshState() {
  const r = await api("GET", "/api/state");
  if (!r.ok) return;
  state = r.data;
  renderState();
}

function renderState() {
  $("#fwRelease").textContent = state.firmware.release;
  $("#fwReady").hidden = !state.firmware.ready;
  for (const el of $$("[data-needs]")) {
    const t = el.dataset.needs;
    const all = new Set();
    for (const [k, list] of Object.entries(state.missing)) if (k.startsWith(t + "/")) list.forEach(x => all.add(x));
    el.textContent = all.size ? "Needs: " + [...all].map(checkLabel).join(", ") : "";
  }
  const bad = state.checks.some(c => !c.ok && c.id !== "hcloud");
  $("#setupBadge").hidden = !bad;
  update();
}

function renderChecks() {
  const tb = $("#checks");
  tb.textContent = "";
  for (const c of state.checks) {
    const tr = document.createElement("tr");
    const a = document.createElement("td");
    a.textContent = c.ok ? "✓" : "✕";
    a.className = c.ok ? "yes" : "no";
    const b = document.createElement("td");
    b.textContent = c.label;
    const d = document.createElement("td");
    const det = document.createElement("div");
    det.className = "detail";
    det.textContent = c.detail;
    d.append(det);
    if (!c.ok && c.hint) {
      const h = document.createElement("div");
      h.className = "hint";
      h.textContent = c.hint;
      d.append(h);
    }
    tr.append(a, b, d);
    tb.append(tr);
  }
  $("#dataDir").textContent = state.data;
}

$("#setupBtn").addEventListener("click", async () => {
  await refreshState();
  $("#setK15").value = state.settings.k15 || "";
  $("#setArm").value = state.settings.k15arm || "";
  $$("#setup .err").forEach(e => { e.textContent = ""; });
  renderChecks();
  $("#setup").showModal();
});
$("#setupCancel").addEventListener("click", () => $("#setup").close());
$("#setupSave").addEventListener("click", async () => {
  $$("#setup .err").forEach(e => { e.textContent = ""; });
  const r = await api("POST", "/api/settings", {
    k15: $("#setK15").value, k15arm: $("#setArm").value, saveDir: state.settings.saveDir || "",
  });
  if (!r.ok) {
    if (r.data.errors) showErrors(r.data.errors, $("#setup"));
    return;
  }
  state = r.data;
  renderState();
  renderChecks();
});

// ---- picking a folder or a file ------------------------------------------------------

let browseFor = null;
let browseFiles = false;
let browseAt = "";

async function browse(path) {
  const r = await api("GET", `/api/browse?path=${encodeURIComponent(path)}&hidden=${$("#browseHidden").checked ? 1 : 0}&files=${browseFiles ? 1 : 0}`);
  if (!r.ok) return;
  const d = r.data;
  browseAt = d.path;
  $("#browsePath").value = d.path;
  $("#browseUp").disabled = !d.parent;
  $("#browseUp").dataset.path = d.parent || "";
  const ul = $("#browseList");
  ul.textContent = "";
  if (!d.entries || !d.entries.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = browseFiles ? "Nothing here." : "No folders in here.";
    ul.append(li);
  }
  for (const e of d.entries || []) {
    const li = document.createElement("li");
    li.tabIndex = 0;
    const icon = document.createElement("span");
    icon.className = "icon";
    icon.textContent = e.dir ? "▸" : "·";
    const name = document.createElement("span");
    name.textContent = e.name;
    li.append(icon, name);
    const open = () => {
      if (e.dir) browse(e.path);
      else { pick(e.path); }
    };
    li.addEventListener("click", open);
    li.addEventListener("keydown", ev => { if (ev.key === "Enter") open(); });
    ul.append(li);
  }
}

function pick(path) {
  const input = document.getElementById(browseFor);
  input.value = path;
  input.dispatchEvent(new Event("change", { bubbles: true }));
  $("#browser").close();
}

for (const b of $$("[data-browse]")) {
  b.addEventListener("click", () => {
    browseFor = b.dataset.browse;
    browseFiles = b.dataset.files === "1";
    $("#browseTitle").textContent = browseFiles ? "Choose a file" : "Choose a folder";
    $("#browsePick").hidden = browseFiles;
    $("#browseHidden").checked = browseFiles;
    const cur = document.getElementById(browseFor).value.trim();
    $("#browser").showModal();
    browse(browseFiles && cur ? cur.replace(/\/[^/]*$/, "") : cur);
  });
}
$("#browseUp").addEventListener("click", () => browse($("#browseUp").dataset.path));
$("#browseGo").addEventListener("click", () => browse($("#browsePath").value));
$("#browsePath").addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); browse($("#browsePath").value); } });
$("#browseHidden").addEventListener("change", () => browse(browseAt));
$("#browseCancel").addEventListener("click", () => $("#browser").close());
$("#browsePick").addEventListener("click", () => pick(browseAt));

// ---- start ---------------------------------------------------------------------------

(async () => {
  try {
    await startSession();
  } catch (e) {
    showFatal(e.message);
    return;
  }
  if (!session) {
    showFatal("Open the link k15-studio printed in the terminal; each link works once.");
    return;
  }
  try {
    const r = await api("GET", "/api/state");
    if (!r.ok) return;
    state = r.data;
  } catch (_) {
    return;
  }
  formMem = state.form || {};
  fillForm(saved());
  form.hidden = false;
  renderState();
  if (state.checks.some(c => !c.ok && (c.id === "k15" || c.id === "k15arm"))) $("#setupBadge").hidden = false;
  if ($("#site").value) siteInfo();
  if (state.job) showJob(state.job);
})();
