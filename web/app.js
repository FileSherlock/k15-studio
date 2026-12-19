// k15 studio: the page. It talks to the program that served it, with a session that the
// one-time link's token was traded for.
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const SESSION = "k15studio.session";
const NEWLINK = "Press Enter in the terminal it runs in, and open the new link it prints (each link works once).";

let session = localStorage.getItem(SESSION);
let state = null;      // what /api/state said
let jobId = null;
let since = 0;
let polling = null;
let formMem = {};      // what the form last said: kept by the program, in its folder
let formTimer = null;

// ---- talking to the program ---------------------------------------------------------

async function api(method, path, body, signal) {
  let r;
  try {
    r = await fetch(path, {
      method,
      signal,
      headers: { "Authorization": "Bearer " + session, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch (e) {
    if (e.name !== "AbortError" && $("#fatal").hidden) {
      if ($("#gone").hidden) window.scrollTo({ top: 0 });
      $("#gone").hidden = false;
    }
    throw e;
  }
  $("#gone").hidden = true;
  let data = {};
  try { data = await r.json(); } catch (_) { /* not JSON */ }
  if (r.status === 401) {
    showFatal("This page has no session with k15-studio: it was restarted, or its page was opened elsewhere. " + NEWLINK);
    throw new Error("no session");
  }
  return { ok: r.ok, status: r.status, data };
}

async function startSession() {
  const m = location.hash.match(/[#&]t=([0-9a-f]+)/);
  if (!m) return;
  // (the link stays in the address bar until it has worked: a reload then tries it again)
  const r = await fetch("/api/session", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: m[1] }),
  });
  const data = await r.json().catch(() => ({}));
  if (r.ok && data.session) {
    session = data.session;
    localStorage.setItem(SESSION, session);
    history.replaceState(null, "", "/");
  } else if (!session) {
    throw new Error(data.error || "The link did not work. " + NEWLINK);
  }
}

// a new link opened in this very tab changes only what is behind the "#": no reload by itself
window.addEventListener("hashchange", () => { if (/[#&]t=/.test(location.hash)) location.reload(); });

function showFatal(msg) {
  const f = $("#fatal");
  f.textContent = msg;
  f.hidden = false;
  $("#gone").hidden = true;
  $(".top-buttons").hidden = true;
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
  host: "", provider: "hetzner", hcloudServer: "", hcloudKey: "", linodeId: "", linodeHelper: "", linodeK15: "", hcloudArm: "",
  rescue: "", boot: "", disk: "", email: "", staging: false, sshKey: "",
  certMode: "private", certDir: "", firmware: "download", firmwareDir: "",
  port80: "redirect", hsts: "", cacheMode: "age", cache: "", headers: "", compress: true, mon: false, boost: false,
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
    else {
      // (a server, a key or a configuration picked before: known before the host says which there are)
      if (el.dataset.from && val) addOption(el, val, val);
      el.value = val;
    }
  }
  pickAction(v.target, v.actionFor);
}

// each system remembers what was last done with it
function pickAction(target, actionFor) {
  $$('input[name="action"]', form).forEach(r => { r.checked = false; });
  if (!target || target === "rpi4") return;
  const want = (actionFor || {})[target] || (target === "x86" ? "publish" : "deploy");
  const r = $$('input[name="action"]', form).find(r => r.dataset.for === target && r.value === want);
  if (r) r.checked = true;
}

function remember() {
  formMem = readForm();
  // (the commands stay in this page: people put API tokens into them. The program would not
  // keep them either)
  clearTimeout(formTimer);
  formTimer = setTimeout(() => api("POST", "/api/form", kept()).catch(() => {}), 500);
}

function kept() {
  const { rescue, boot, ...rest } = formMem;
  return rest;
}

// ---- what the hosts' APIs show of the user's servers -----------------------------------

const hosts = {
  hetzner: { data: null, ask: null, again: ["#hetznerAgain", "#armAgain"] }, // data: what it said (null: not asked yet)
  linode: { data: null, ask: null, again: ["#linodeAgain"] },
};

// hasToken: the program has an API token for the host (the page is told where it is from)
function hasToken(host) {
  return !!(state && state.tokens && state.tokens[host] && state.tokens[host].from);
}

function addOption(sel, value, text) {
  let o = [...sel.options].find(o => o.value === value);
  if (!o) sel.add(o = new Option(text, value));
  o.textContent = text;
  return o;
}

async function loadHost(name) {
  const h = hosts[name];
  if (h.ask) h.ask.abort();
  const ask = h.ask = new AbortController();
  const again = h.again.map(s => $(s));
  for (const b of again) { b.disabled = true; b.textContent = "Looking…"; }
  try {
    const q = name === "hetzner" ? "?key=" + encodeURIComponent($("#sshKey").value.trim()) : "";
    const r = await api("GET", `/api/${name}${q}`, undefined, ask.signal);
    if (ask !== h.ask) return;
    h.data = r.ok ? r.data : { error: r.data.error || "It could not be asked.", servers: [], keys: [] };
    if (state && h.data.token) state.tokens[name] = h.data.token;
    renderTokens();
    if (name === "hetzner") renderHetzner(); else renderLinode();
    update();
  } catch (e) {
    if (ask === h.ask) h.data = null;
  } finally {
    if (ask === h.ask) {
      h.ask = null;
      for (const b of again) { b.disabled = false; b.textContent = "Look again"; }
    }
  }
}

// renderTokens: where a host's token is from, or the field to give one
function renderTokens() {
  for (const box of $$("[data-token]")) {
    const host = box.dataset.token;
    const t = (state && state.tokens && state.tokens[host]) || { from: "" };
    const from = $("[data-token-from]", box);
    from.replaceChildren();
    if (t.from) {
      from.append(`API token: ${t.from}. `);
      if (t.kept) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "linkish";
        b.textContent = "Forget it";
        b.addEventListener("click", () => setToken(box, ""));
        from.append(b, " ");
      }
      // (one that its host refuses can be put right here: one given here comes first)
      const other = document.createElement("button");
      other.type = "button";
      other.className = "linkish";
      other.textContent = "Give another";
      other.addEventListener("click", () => { $("[data-token-ask]", box).hidden = false; $("input", box).focus(); });
      from.append(other);
    }
    from.hidden = !t.from;
    $("[data-token-ask]", box).hidden = !!t.from;
  }
}

// setToken: the token typed, checked by its host and kept by the program ("": forgotten).
// The page does not keep it: the field is emptied once it is kept
async function setToken(box, token) {
  const host = box.dataset.token, input = $("input", box), btn = $("[data-token-keep]", box);
  clearError(input);
  if (token === null) {
    token = input.value.trim();
    if (!token) { showErrors({ [host + "Token"]: "Paste the token first." }, form); return; }
  }
  btn.disabled = true;
  btn.textContent = token ? "Checking…" : btn.textContent;
  try {
    const r = await api("POST", "/api/token", { host, token });
    if (!r.ok) { showErrors(r.data.errors || { [host + "Token"]: r.data.error || "That did not work." }, form); return; }
    input.value = "";
    state.tokens[host] = r.data.token;
    hosts[host].data = null;
    renderTokens();
    update();
  } finally {
    btn.disabled = false;
    btn.textContent = "Check and keep";
  }
}

for (const box of $$("[data-token]")) {
  $("[data-token-keep]", box).addEventListener("click", () => setToken(box, null));
  $("input", box).addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); setToken(box, null); } });
}

const addr = s => s.ip || s.ip6 || "no public address";

function renderHetzner() {
  const { error, servers, keys } = hosts.hetzner.data;
  const has = hasToken("hetzner");
  const server = $("#hcloudServer"), key = $("#hcloudKey");
  let note = has ? error || "" : "";
  if (has && !error) {
    fillSelect(server, servers.map(s => ({ value: s.name, off: s.arm,
      text: `${s.name} (${addr(s)})` + (s.arm ? ", ARM: choose “ARM64 server” at the top" : "") })));
    fillSelect($("#hcloudArm"), servers.map(s => ({ value: s.name, off: !s.arm,
      text: `${s.name} (${addr(s)})` + (s.arm ? "" : ", x86: choose “x86-64 server” at the top") })), "Elsewhere: I type its address");
    fillSelect(key, keys.map(k => ({ value: k.name, text: k.name + (k.here ? "" : " (not on this machine)") })));
    const here = keys.filter(k => k.here);
    if (here.length && !here.some(k => k.name === key.value)) key.value = here[0].name;
    if (!servers.length) note = "Your Hetzner project has no server yet: make one in the Hetzner console, then press Look again.";
    else if (!keys.length) note = "Your Hetzner project has no SSH key yet: add this machine's public key in the Hetzner console, then press Look again.";
    else if (!here.length) note = "No SSH key of your Hetzner project was found on this machine. Choose the key's file under More settings. (If it has a passphrase, run ssh-add with it in a terminal, then press Look again.)";
  }
  $("#hetznerServerRow").hidden = !has;
  // (one key that fits: there is nothing to choose)
  $("#hetznerKeyRow").hidden = !has || !!error || keys.filter(k => k.here).length === 1;
  $("#hetznerNote").textContent = note;
  $("#hetznerNote").hidden = !note;
  if (picker() === "arm") pickArm(false); else pickServer(false);
}

function renderLinode() {
  const { error, servers } = hosts.linode.data;
  const has = hasToken("linode");
  let note = has ? error || "" : "";
  if (has && !error) {
    fillSelect($("#linodeId"), servers.map(s => ({ value: String(s.id), text: `${s.label} (${addr(s)})` })));
    if (!servers.length) note = "Your Linode account has no Linode yet: make one in Cloud Manager and set it up for k15 (see below), then press Look again.";
  }
  $("#linodeRow").hidden = !has;
  $("#linodeNote").textContent = note;
  $("#linodeNote").hidden = !note;
  pickLinode(false);
}

function fillSelect(sel, list, first = "Choose…") {
  const was = sel.value;
  sel.replaceChildren(new Option(first, ""));
  for (const o of list) addOption(sel, o.value, o.text).disabled = !!o.off;
  const still = list.find(o => o.value === was);
  if (was && !still) addOption(sel, was, was + " (not there any more)");
  sel.value = still && still.off ? "" : was;
}

// the server picked in the list that is shown, if one is (and so its address)
function picked() {
  const p = picker();
  const h = hosts[p === "linode" ? "linode" : "hetzner"].data;
  if (!p || !h || h.error) return null;
  if (p === "linode") return h.servers.find(s => String(s.id) === $("#linodeId").value) || null;
  return h.servers.find(s => s.name === $(p === "arm" ? "#hcloudArm" : "#hcloudServer").value) || null;
}

// takeAddress: a server's address comes with it (and, when it is chosen, its IPv6 address)
function takeAddress(s, chosen) {
  if (s) $("#host").value = s.ip || s.ip6;
  if (s && chosen) $("#ip6").value = s.ip6;
  if (chosen && !s) $("#host").value = "";
  if (s || chosen) { showChanged(); remember(); }
}

function pickServer(chosen) { takeAddress(picker() === "hetzner" ? picked() : null, chosen && picker() === "hetzner"); }

function pickArm(chosen) {
  const s = picker() === "arm" ? picked() : null;
  if (s || chosen && $("#hcloudArm").value) takeAddress(s, chosen);
}

// pickLinode: its address, and its configurations: those called helper and k15 where it has
// them, else the two the user says
function pickLinode(chosen) {
  const s = picker() === "linode" ? picked() : null;
  const found = $("#linodeFound"), both = $("#linodeConfigs");
  const helper = $("#linodeHelper"), k15 = $("#linodeK15");
  found.hidden = !s;
  both.hidden = true;
  if (s) {
    const configs = s.configs.map(c => ({ value: String(c.id), text: `${c.label} (${c.id})` }));
    fillSelect(helper, configs);
    fillSelect(k15, configs);
    if (s.helper && s.k15) {
      helper.value = String(s.helper);
      k15.value = String(s.k15);
      found.textContent = "Its configurations helper and k15 are used: the first starts its rescue system, the second k15.";
    } else if (s.configs.length >= 2) {
      both.hidden = false;
      found.textContent = "It has no configurations called helper and k15: say which of its configurations is which.";
    } else {
      found.textContent = "This Linode is not set up for k15 yet: it needs a second disk with a small Linux on it, and two configurations, helper and k15. The one-time setup is in k15's docs/server.md (below).";
    }
  }
  takeAddress(s, chosen);
}

// showChanged: what under More settings is not as it comes, said while that is folded
const moreNames = {
  sans: "more names", ip6: "IPv6", ip: "fixed address", sshKey: "SSH key", disk: "disk", email: "e-mail", staging: "test certificate",
  firmware: "own firmware", port80: "port 80", hsts: "HSTS", cacheMode: "caching", cache: "caching", headers: "headers", compress: "no compression", mon: "monitoring", boost: "1.8 GHz",
};
function showChanged() {
  const v = readForm();
  const set = new Set();
  const s = picked();
  for (const [k, name] of Object.entries(moreNames)) {
    const el = form.elements[k];
    if ((el instanceof RadioNodeList ? el[0] : el).closest("[hidden]")) continue;
    if (k === "ip6" && s && v.ip6 === s.ip6) continue; // (it came with the server)
    if (k === "ip" ? v.fixed === "1" : typeof v[k] === "string" ? v[k].trim() !== defaults[k] : v[k] !== defaults[k]) set.add(name);
  }
  $("#moreSet").textContent = set.size ? "set: " + [...set].join(", ") : "";
}

// picker: which list the server is picked from, its address with it ("": it is typed)
function picker() {
  const t = radio("target");
  const a = $$('input[name="action"]', form).find(r => r.checked);
  const p = form.elements.provider.value;
  if (t === "x86" && a && a.value === "publish" && (p === "hetzner" || p === "linode")) return p;
  if (t === "arm" && a && a.value === "deploy" && hasToken("hetzner") && $("#hcloudArm").value) return "arm";
  return "";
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
  // (a Pi with monitoring: its numbers take the end of port 80's redirect, so no page there)
  const mon = target === "rpi4" && $("#mon").checked;
  if (mon) setRadio("port80", "redirect");
  $$('input[name="port80"]', form).forEach(r => { r.disabled = mon; });
  const pick = picker();
  $("#hostRow").hidden = !!pick;
  const arm = $("#armPickRow");
  arm.hidden = !(target === "arm" && action === "deploy" && hasToken("hetzner"));
  if ((pick === "hetzner" || !arm.hidden) && !hosts.hetzner.data && !hosts.hetzner.ask) loadHost("hetzner");
  if (pick === "linode" && !hosts.linode.data && !hosts.linode.ask) loadHost("linode");
  showChanged();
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
    "rpi4/build": cardPicked() ? "Write the card" : "Make the SD card image",
  }[`${target}/${action}`];
  const go = $("#goBtn");
  go.textContent = label || "Go";
  const missing = state ? (state.missing[`${target}/${action}`] || []) : [];
  const names = missing.map(id => checkLabel(id));
  const noCard = target === "rpi4" && !radio("card");
  $("#needsMsg").textContent = missing.length ? "Missing on this machine: " + names.join(", ") + " (see Setup)."
    : noCard ? "Put the microSD card into this computer, or choose to save the image as a file." : "";
  go.disabled = !label || missing.length > 0 || noCard;
  watchCards(target === "rpi4" && !form.hidden);
  if (target === "rpi4" && !form.hidden && state) lanSuggest();
}

// ---- the Pi's card --------------------------------------------------------------------

// the cards in this machine, asked for every two seconds while the Pi is chosen: one put in
// shows up by itself, and is chosen where it is the only one
let cardTimer = null, cardsSeen = "", cardTouched = false;
function watchCards(on) {
  if (!on) { clearTimeout(cardTimer); cardTimer = null; return; }
  if (cardTimer === null) { cardTimer = 0; listCards(); }
}
async function listCards() {
  let r = null;
  try { r = await api("GET", "/api/cards"); } catch (_) { /* said at the top */ }
  if (cardTimer === null) return;
  cardTimer = setTimeout(listCards, 2000);
  if (!r || !r.ok) return;
  const seen = JSON.stringify(r.data);
  if (seen === cardsSeen) return;
  cardsSeen = seen;
  renderCards(r.data.cards || [], r.data.none || "");
}
function renderCards(cards, none) {
  const was = $('input[name="card"]:checked', form);
  const wasKey = was && was.value !== "file" ? was.dataset.key : "";
  const list = $("#cardList");
  list.replaceChildren(...cards.map(c => {
    const label = document.createElement("label");
    label.className = "choice" + (c.locked ? " locked" : "");
    const input = document.createElement("input");
    input.type = "radio";
    input.name = "card";
    input.value = c.id;
    input.dataset.key = c.key;
    input.dataset.words = `${c.name}, ${gb(c.size)} (${c.device})`;
    input.disabled = !!c.locked;
    input.checked = !c.locked && c.key === wasKey;
    const title = document.createElement("span");
    title.className = "title";
    title.textContent = c.name;
    const desc = document.createElement("span");
    desc.className = "desc";
    desc.textContent = `${gb(c.size)} · ${c.device}` + (c.locked ? " · locked: slide its switch away from LOCK" : "")
      + (c.parts.length ? " · on it: " + c.parts.join("; ") : " · nothing on it that this machine knows");
    label.append(input, title, desc);
    return label;
  }));
  const usable = cards.filter(c => !c.locked);
  const help = $("#cardNone");
  help.hidden = cards.length > 0;
  help.textContent = none || "Put the microSD card into this computer (its card reader, or one on USB). It shows up here by itself.";
  const file = $('input[name="card"][value="file"]', form);
  if (none) file.checked = true;
  else if (!$('input[name="card"]:checked', form) && usable.length === 1 && !cardTouched) {
    $(`input[name="card"][value="${CSS.escape(usable[0].id)}"]`, form).checked = true;
  }
  if (was && was.value !== "file" && !$('input[name="card"]:checked', form)) clearError(was);
  update();
}
function cardPicked() {
  const c = $('input[name="card"]:checked', form);
  return c && c.value !== "file" ? c : null;
}
function gb(n) {
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.round(n / 1e6)} MB`;
}

function checkLabel(id) {
  const c = state && state.checks.find(c => c.id === id);
  return c ? c.label : id;
}

// clearError: what was said of a field is no longer said once that field is changed
function clearError(el) {
  const k = el.name || el.id;
  if (!k) return;
  const e = $$(".err[data-err]", form).find(e => e.dataset.err === k);
  if (e) e.textContent = "";
  if (el.classList) el.classList.remove("bad");
  $("#setupError").hidden = true;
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
    const folded = e && e.closest("details");
    if (folded) folded.open = true;
    if (!e || e.closest("[hidden]")) { // (about what is not asked for here: said at the top)
      const s = $("#setupError");
      s.textContent = (s.hidden ? "" : s.textContent + " ") + msg;
      s.hidden = false;
      first = first || s;
      continue;
    }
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
    noCache: v.cacheMode === "none",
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
    hcloudArm: picker() === "arm" ? v.hcloudArm : "",
    rescue: v.rescue.trim(),
    boot: v.boot.trim(),
    disk: v.disk.trim(),
    email: v.email.trim(),
    staging: v.staging,
    sshKey: v.sshKey.trim(),
    firmware: v.firmware,
    firmwareDir: v.firmwareDir.trim(),
    mon: target === "rpi4" && v.mon,
    boost: target === "rpi4" && v.boost,
    card: target === "rpi4" && cardPicked() ? cardPicked().value : "",
    cardKey: target === "rpi4" && cardPicked() ? cardPicked().dataset.key : "",
  };
}

// lanSuggest: a Pi gets an address of its own unless one is said: one on this machine's network
// that nothing answers on just now (the program looks: /api/lanaddr). Once a page.
let lanAsked = false;
async function lanSuggest() {
  const said = () => $("#name").value.trim() || $("#ip").value.trim();
  if (lanAsked || said()) return;
  lanAsked = true;
  const r = await api("GET", "/api/lanaddr").catch(() => null);
  const s = r && r.ok ? r.data : {};
  if (!s.ip || radio("target") !== "rpi4" || said()) return;
  $("#name").value = s.ip;
  $("#ip").value = s.ip;
  setRadio("fixed", "1");
  $("#lanHint").textContent = ` Filled in: ${s.ip}, which nothing on your network (${s.net}) answers on just now, as the Pi's fixed address. If your router hands out addresses up to there, pick another.`;
  update();
  remember();
}

form.addEventListener("change", e => {
  if (e.target.name === "target") pickAction(e.target.value, saved().actionFor);
  if (e.target.name === "card") cardTouched = true;
  // (another system, deed or host: what was said was about the one before)
  if (["target", "action", "provider"].includes(e.target.name)) { clearErrors(); leavePicked(); }
  else clearError(e.target);
  if (e.target.name === "hcloudServer") pickServer(true);
  if (e.target.name === "hcloudArm") { leavePicked(); pickArm(true); }
  if (e.target.name === "linodeId") pickLinode(true);
  if (e.target.name === "sshKey") hosts.hetzner.data = null; // (which keys are here: asked again)
  update();
  remember();
  if (e.target.name === "site") siteInfo();
});
// leavePicked: an address that came with a server picked in a list is not another one's
function leavePicked() {
  const p = picker();
  if (p === "hetzner") { pickServer(true); return; }
  if (p === "linode") { pickLinode(true); return; }
  if (p === "arm") { pickArm(true); return; }
  const h = hosts.hetzner.data, l = hosts.linode.data;
  const all = [].concat(h && !h.error ? h.servers : [], l && !l.error ? l.servers : []);
  for (const s of all) {
    if ($("#host").value === (s.ip || s.ip6)) $("#host").value = "";
    if ($("#ip6").value === s.ip6 && s.ip6) $("#ip6").value = "";
  }
}
$("#hetznerAgain").addEventListener("click", () => loadHost("hetzner"));
$("#armAgain").addEventListener("click", () => loadHost("hetzner"));
$("#linodeAgain").addEventListener("click", () => loadHost("linode"));

form.addEventListener("input", e => {
  clearError(e.target);
  if (e.target.name === "name" || e.target.name === "ip") $("#lanHint").textContent = "";
  if (e.target.name === "ip" && e.target.value) setRadio("fixed", "1");
  if (e.target.name === "cache" && e.target.value) setRadio("cacheMode", "age");
  remember();
});

form.addEventListener("submit", e => {
  e.preventDefault();
  start();
});

let starting = false;

async function start() {
  if (starting) return;
  starting = true;
  clearErrors();
  formMem = readForm();
  const body = Object.assign(formBody(), { form: kept() });
  const go = $("#goBtn");
  go.disabled = true;
  if (body.action === "publish") go.textContent = "Checking…";
  for (const b of $$("#sites button")) b.disabled = true;
  try {
    if (body.card) {
      const c = await api("POST", "/api/run", Object.assign({ check: true }, body));
      if (!c.ok) {
        if (c.data.errors) showErrors(c.data.errors, form);
        else alert(c.data.error || "That did not work.");
        return;
      }
      const said = await ask({ title: "Write over the card?", yes: "Write the card",
        text: `${cardPicked().dataset.words}: everything on it is erased, and k15 with your site is written in its place.` }, c.data.notes, c.data.asks);
      if (!said) return;
    }
    if (body.action === "publish" || body.action === "deploy") {
      // what is wrong first; then the question; then the deed
      const c = await api("POST", "/api/run", Object.assign({ check: true }, body));
      if (!c.ok) {
        if (c.data.errors) showErrors(c.data.errors, form);
        else alert(c.data.error || "That did not work.");
        return;
      }
      const disk = body.disk && body.provider !== "linode" ? `The server's disk ${body.disk}` : "The server's whole disk";
      const said = await ask(body.action === "publish"
        ? { title: `Publish ${body.name} on ${body.host}?`, yes: "Publish",
            text: `${disk} is written over, and the server is without a site for a minute or two.` }
        : { title: `Start k15 on ${body.host}?`, yes: "Start it",
            text: "It replaces the running Debian until the server is reset." }, c.data.notes, c.data.asks);
      if (!said) return;
      body.first = !!said.first;
    }
    const r = await api("POST", "/api/run", body);
    if (r.ok) {
      showJob(r.data.job);
    } else if (r.data.errors) {
      showErrors(r.data.errors, form);
    } else {
      alert(r.data.error || "That did not work.");
    }
  } catch (e) {
    if ($("#fatal").hidden && $("#gone").hidden) throw e; // (else it is said at the top)
  } finally {
    starting = false;
    renderPublished();
    update();
  }
}

// ask: a question with what is to be known before it is answered. Each tick asked for has to
// be set, but for the optional ones; what comes back says which are (null: no)
function ask(q, notes, asks) {
  const d = $("#ask"), yes = $("#askYes");
  $("#askTitle").textContent = q.title;
  $("#askText").textContent = q.text;
  yes.textContent = q.yes;
  $("#askNotes").replaceChildren(...(notes || []).map(n => {
    const li = document.createElement("li");
    li.textContent = n;
    return li;
  }));
  const ticks = [];
  $("#askTicks").replaceChildren(...(asks || []).map(a => {
    const div = document.createElement("div");
    div.className = a.optional ? "tick" : "tick notice warn";
    const p = document.createElement("p");
    p.textContent = a.text;
    const label = document.createElement("label");
    label.className = "check";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.addEventListener("change", ready);
    label.append(box, " " + a.label);
    ticks.push({ a, box });
    if (a.optional) {
      p.className = "help";
      div.append(label, p);
    } else div.append(p, label);
    return div;
  }));
  function ready() { yes.disabled = ticks.some(t => !t.a.optional && !t.box.checked); }
  ready();
  return new Promise(done => {
    let said = null;
    yes.onclick = () => {
      said = Object.fromEntries(ticks.map(t => [t.a.id, t.box.checked]));
      d.close();
    };
    $("#askNo").onclick = () => d.close();
    d.onclose = () => done(said);
    d.showModal();
  });
}

// ---- the sites published before --------------------------------------------------------

function renderPublished() {
  const list = (state && state.published) || [];
  const pis = (state && state.pis) || [];
  $("#published").hidden = !list.length && !pis.length;
  $("#sites").replaceChildren(...list.map(s => {
    const days = Math.floor((new Date(s.until) - Date.now()) / 86400000);
    const due = days < 30;
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = `https://${s.name}/`;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = s.name;
    const about = document.createElement("span");
    about.className = due ? "due" : "help";
    const date = new Date(s.until).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
    about.textContent = (s.staging ? "Test certificate" : "Certificate") + (days < 0 ? ` ended on ${date}: browsers refuse the site`
      : ` good until ${date}` + (due ? `: ${days === 1 ? "1 day" : days + " days"} left, renew it now` : ""));
    const button = (label, cls, does) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = cls;
      b.textContent = label;
      b.disabled = starting;
      b.addEventListener("click", does);
      return b;
    };
    const text = document.createElement("div");
    text.append(a, about);
    const again = button(due ? "Renew" : "Update", due ? "primary" : "secondary", () => publishAgain(s));
    again.title = due ? "Publishes it again, with a new certificate" : "Publishes what is in its folder now";
    const said = document.createElement("span");
    said.className = "help said";
    text.append(said);
    const cal = button("Remind me", "secondary", () => remind(s.name, said));
    cal.title = "Puts the day to renew it into your calendar";
    li.append(text, again, cal,
      button("Remove", "secondary", async () => {
        if (!confirm(`Take ${s.name} out of this list?\n\nNothing is done to its server.`)) return;
        await api("POST", "/api/published/forget", { name: s.name });
        refreshState();
      }));
    text.append(statusLine(s.name));
    return li;
  }), ...pis.map(piItem));
  showStatus();
  watchStatus();
}

// a Pi a card was written for: where it is, and the card written again
function piItem(p) {
  const li = document.createElement("li");
  const a = document.createElement("a");
  a.href = `https://${p.name.includes(":") ? `[${p.name}]` : p.name}/`;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  a.textContent = p.name;
  const about = document.createElement("span");
  about.className = "help";
  about.textContent = "Raspberry Pi 4" + (p.addr ? ` at ${p.addr}` : "") + (p.dhcp ? ", its address from your router" : "")
    + ", card written on " + new Date(p.when).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
  const text = document.createElement("div");
  text.append(a, about, statusLine(p.name));
  const button = (label, does) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "secondary";
    b.textContent = label;
    b.disabled = starting;
    b.addEventListener("click", does);
    return b;
  };
  const again = button("Write a card again", () => {
    fillForm(Object.assign({}, defaults, p.form));
    update();
    remember();
    siteInfo();
    $("#cardList").closest("section").scrollIntoView({ behavior: "smooth", block: "center" });
  });
  again.title = "Fills in the form as it was for this Pi: then put the card in, and write it";
  li.append(text, again, button("Remove", async () => {
    if (!confirm(`Take ${p.name} out of this list?` + "\n\nNothing is done to the Pi.")) return;
    await api("POST", "/api/pis/forget", { name: p.name });
    refreshState();
  }));
  return li;
}

// ---- whether your sites answer ---------------------------------------------------------

// asked every minute while the page is in front (not while it is hidden: then at once when
// it is shown again); one that stops answering is said, and told in a notification where
// the browser has been allowed to
let status = {}, statusTimer = null, statusAt = null;
const wasUp = {};
function statusLine(name) {
  const f = document.createDocumentFragment();
  for (const c of ["status", "mon"]) {
    const span = document.createElement("span");
    span.className = c;
    span.dataset.site = name;
    f.append(span);
  }
  return f;
}
// monWords: what a Pi made with monitoring says it is doing (its port 80; the rates are
// those since it was asked before)
function monWords(m) {
  const two = n => String(n).padStart(2, "0");
  const rate = n => n < 10 ? String(Math.round(n * 10) / 10) : String(Math.round(n));
  const w = [];
  if (m.temp) w.push(m.temp.toFixed(1) + " \u00b0C");
  if (m.firmware) w.push("its firmware says: " + m.firmware + (m.earlier ? " (earlier, not now)" : ""));
  if (m.rates && m.busy && m.busy.length) w.push("busy " + m.busy.map(b => b + "%").join(" "));
  if (m.rates) w.push(`${rate(m.hs)} handshakes and ${rate(m.req)} requests a second`);
  w.push(`up ${Math.floor(m.up / 86400)} d ${two(Math.floor(m.up / 3600) % 24)}:${two(Math.floor(m.up / 60) % 60)}`,
    m.lost ? m.lost + " frames lost" : "no frame lost");
  return w.join(" \u00b7 ");
}
function watchStatus() {
  const any = ((state && state.published) || []).length + ((state && state.pis) || []).length > 0;
  if (!any || document.hidden) { clearTimeout(statusTimer); statusTimer = null; return; }
  if (statusTimer === null) { statusTimer = 0; askStatus(); }
}
async function askStatus() {
  let r = null;
  try { r = await api("GET", "/api/status"); } catch (_) { /* said at the top */ }
  if (statusTimer === null) return;
  statusTimer = setTimeout(askStatus, 60000);
  if (!r || !r.ok) return;
  status = {};
  let moved = false;
  for (const s of r.data.sites || []) {
    status[s.name] = s;
    if (wasUp[s.name] && !s.up) tell(`${s.name} does not answer`, s.note || "It answered a minute ago.");
    if (wasUp[s.name] === false && s.up) tell(`${s.name} answers again`, "");
    wasUp[s.name] = s.up;
    moved = moved || !!s.moved;
  }
  statusAt = new Date(r.data.at);
  if (moved) refreshState(); // (a Pi by DHCP at another address: the list says where)
  else showStatus();
}
function showStatus() {
  for (const span of $$("#sites .status")) {
    const s = status[span.dataset.site];
    span.className = "status";
    if (!s) { span.textContent = statusTimer === null ? "" : "Asking\u2026"; continue; }
    if (!s.up) {
      span.classList.add("down");
      span.textContent = "Does not answer" + (s.note ? ": " + s.note : ".");
      continue;
    }
    span.classList.add(s.note ? "warn" : "up");
    const days = s.until ? Math.floor((new Date(s.until) - Date.now()) / 86400000) : null;
    span.textContent = `Answers, in ${s.ms} ms` + (s.kind === "pi" && s.addr ? ` at ${s.addr}` : "")
      + (days !== null && days < 30 ? ` \u00b7 its certificate ends in ${days} days` : "") + (s.note ? ". " + s.note : "");
  }
  for (const span of $$("#sites .mon")) {
    const s = status[span.dataset.site];
    span.textContent = s && s.up && s.mon ? monWords(s.mon) : "";
    span.classList.toggle("warn", !!(s && s.mon && s.mon.firmware && !s.mon.earlier));
    span.title = s && s.mon && s.mon.rates ? `Each processor, and the rates, over the last ${s.mon.over} seconds` : "";
  }
  $("#statusAt").textContent = statusAt ? "Asked at " + statusAt.toLocaleTimeString() + ", every minute while this page is open." : "";
  $("#notifyBtn").hidden = !("Notification" in window) || Notification.permission !== "default" || $("#published").hidden;
}
function tell(title, body) {
  if ("Notification" in window && Notification.permission === "granted") new Notification(title, { body });
}
$("#notifyBtn").addEventListener("click", async () => {
  await Notification.requestPermission();
  showStatus();
});
document.addEventListener("visibilitychange", watchStatus);

// remind: the day to renew a site, into the calendar of this machine (a file, opened there)
async function remind(name, said) {
  said.textContent = "";
  const r = await api("POST", "/api/published/remind", { name });
  if (!r.ok) { said.textContent = r.data.error || "That did not work."; return; }
  said.textContent = (r.data.opened ? `Opened in your calendar, for ${r.data.day}. If nothing opened, import this file there: ` : `For ${r.data.day}. Import this file into your calendar: `) + r.data.path;
}

// publishAgain: the form as it was for that site, and started (which asks first)
function publishAgain(s) {
  fillForm(Object.assign({}, defaults, s.form));
  update();
  remember();
  siteInfo();
  if (s.form.provider === "custom") {
    clearErrors();
    showErrors({ rescue: "Give your commands again (they are not kept), then press Publish." }, form);
    return;
  }
  start();
}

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
  out.classList.remove("over");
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
  if (d.tooLarge) bits.push(`too large: a site may be ${size(d.limit)} at most`);
  else if (d.nearLimit) bits.push(`close to the limit of ${size(d.limit)}: it may not fit`);
  out.classList.toggle("over", !!d.tooLarge);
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
  $("#jobNotes").hidden = true;
  $("#stopBtn").hidden = false;
  $("#backBtn").hidden = true;
  $("#logBox").open = false;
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

  const notes = $("#jobNotes");
  notes.hidden = !(j.notes && j.notes.length);
  notes.replaceChildren(...(j.notes || []).map(n => {
    const p = document.createElement("p");
    p.textContent = n;
    return p;
  }));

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
    showResults(j);
  } else if (j.state === "cancelled") {
    st.className = "notice warn";
    st.textContent = "Stopped.";
  } else {
    st.className = "notice error";
    st.textContent = "It did not work: " + (j.error || "see below").replace(/([^.?!)])$/, "$1.");
    $("#logBox").open = true;
  }
  refreshState();
}

// what was made: all that is needed saved with one button; what few need is folded away
function showResults(j) {
  const box = $("#results");
  box.textContent = "";
  const files = (j.results || []).filter(r => r.kind === "file");
  const main = files.filter(r => !r.extra), extra = files.filter(r => r.extra);
  for (const res of (j.results || []).filter(r => !r.extra)) box.append(resultBox(res));
  if (main.length) box.append(saver(j, main, main.length > 1 ? `Save ${main.length} files` : "Save"));
  if (extra.length) {
    const d = document.createElement("details");
    const sum = document.createElement("summary");
    const label = document.createElement("span");
    label.className = "more";
    label.textContent = "Other files";
    sum.append(label);
    d.append(sum);
    for (const res of extra) {
      const div = resultBox(res);
      div.append(saver(j, [res], "Save"));
      d.append(div);
    }
    box.append(d);
  }
}

function resultBox(res) {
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
  if (res.how && res.how.length) {
    const d = document.createElement("details");
    d.className = "how";
    const sum = document.createElement("summary");
    const label = document.createElement("span");
    label.className = "more";
    label.textContent = res.kind === "file" && /certificate/i.test(res.label) ? "How to add it" : "How to use it";
    sum.append(label);
    d.append(sum);
    for (const h of res.how) {
      const p = document.createElement("p");
      p.textContent = h.text;
      d.append(p);
      if (h.code) {
        const pre = document.createElement("pre");
        pre.className = "log cmd";
        pre.textContent = h.code;
        d.append(pre);
      }
    }
    div.append(d);
  }
  if (res.kind === "pi") div.append(finder(res));
  if (res.kind === "link") {
    const a = document.createElement("a");
    a.className = "open";
    a.href = res.url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Open " + res.url;
    div.append(a);
  }
  if (res.remind) {
    const row = document.createElement("div");
    row.className = "remind";
    const b = document.createElement("button");
    b.type = "button";
    b.className = "secondary";
    b.textContent = "Put the day to renew it into my calendar";
    const said = document.createElement("span");
    said.className = "help";
    b.addEventListener("click", () => remind(res.remind, said));
    row.append(b, said);
    div.append(row);
  }
  return div;
}

// saver: a folder, and a button that saves these files there, one after the other. What has
// to be asked (a folder to make, files there already) is asked once for all of them
function saver(j, files, title) {
  const div = document.createElement("div");
  div.className = "saver";
  const row = document.createElement("div");
  row.className = "row";
  const button = (label, cls, does) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = label;
    b.addEventListener("click", does);
    return b;
  };
  const dir = document.createElement("input");
  dir.type = "text";
  dir.value = state ? state.saveDir : "";
  dir.spellcheck = false;
  dir.setAttribute("aria-label", "Folder to save to");
  const out = document.createElement("div");
  out.className = "saved";
  const btn = button(title, "primary", () => save(0, [], {}));
  const offer = (label, does) => out.append(button(label, "secondary", does));
  // (from: the first of the files that is not saved yet; done: where the others are)
  const save = async (from, done, how) => {
    btn.disabled = true;
    out.className = "saved";
    out.textContent = "Saving…";
    for (let i = from; i < files.length; i++) {
      let r;
      try {
        r = await api("POST", "/api/save", { job: j.id, result: files[i].id, dir: how.dir ?? dir.value, create: !!how.create, exists: how.exists || "" });
      } catch (_) {
        r = { ok: false, data: {} };
      }
      if (r.ok) {
        done = [...done, r.data.path];
        if (state) {
          // (the other files' folder too, where none was chosen for them)
          for (const el of $$("#results .saver input")) if (el.value === state.saveDir) el.value = r.data.dir;
          state.saveDir = r.data.dir;
        }
        continue;
      }
      btn.disabled = false;
      out.textContent = r.data.error || "It could not be saved.";
      if (r.data.ask === "create") {
        out.className = "saved ask";
        offer("Make it and save", () => save(i, done, { ...how, dir: r.data.path, create: true }));
      } else if (r.data.ask === "replace") {
        out.className = "saved ask";
        offer("Replace", () => save(i, done, { ...how, exists: "replace" }));
        offer("Keep both", () => save(i, done, { ...how, exists: "keep" }));
      } else {
        out.className = "err";
      }
      return;
    }
    btn.disabled = false;
    out.textContent = "Saved: " + done.map((p, i) => i ? p.split(/[\\/]/).pop() : p).join(", ");
    offer("Show in folder", () => api("POST", "/api/reveal", { path: done[0] }));
  };
  // (what was asked was about the folder named then)
  dir.addEventListener("input", () => { out.textContent = ""; });
  row.append(dir, button("Browse…", "secondary", () => openBrowser(dir, false)), btn);
  div.append(row, out);
  return div;
}

$("#stopBtn").addEventListener("click", async () => {
  if (!confirm("Stop it?" + (lastWarning ? "\n\n" + lastWarning : ""))) return;
  await api("POST", "/api/job/stop", { id: jobId });
  poll();
});

// finder: whether the Pi answers yet, asked every few seconds (at its address, or all over this
// machine's network for one that got its address by DHCP) until it does, or the job is left
let finding = 0;
function finder(res) {
  const me = ++finding;
  const box = document.createElement("div");
  const line = document.createElement("p");
  line.className = "finder";
  const dot = document.createElement("span");
  dot.className = "waiting";
  const words = document.createElement("span");
  const where = res.find ? ` at ${res.find}` : " on your network";
  words.textContent = `Waiting for the Pi to answer${where}…`;
  line.append(dot, words);
  const hint = document.createElement("p");
  hint.className = "help";
  hint.hidden = true;
  hint.textContent = "Nothing yet. Is the network cable in at both ends, and does the Pi's green light flicker as it starts? A Pi that gets its address from your router is in the router's list of devices.";
  box.append(line, hint);
  const started = Date.now();
  const look = async () => {
    if (me !== finding) return;
    let r = null;
    try { r = await api("GET", "/api/findpi?" + (res.find ? "addr=" + encodeURIComponent(res.find) : "scan=1")); } catch (_) { /* said at the top */ }
    if (me !== finding) return;
    const found = r && r.ok ? r.data.found || [] : [];
    if (!found.length) {
      hint.hidden = Date.now() - started < 120000;
      setTimeout(look, res.find ? 3000 : 6000);
      return;
    }
    line.className = "finder found";
    dot.remove();
    const url = res.url;
    const host = url.slice("https://".length, -1);
    words.textContent = "Your Pi answers" + (res.find ? "" : ` at ${found.join(" and ")}`) + ". Your site is online.";
    hint.hidden = true;
    if (!res.find && !found.includes(host)) {
      // (by DHCP: the name the certificate is for has to lead there)
      const p = document.createElement("p");
      p.className = "help";
      p.textContent = `For ${host} to reach it, the name has to point at ${found[0]}: in your router, give the Pi that address for good (an address reservation), and add the name to your router's DNS, or to this computer's hosts file.`;
      box.append(p);
    }
    const a = document.createElement("a");
    a.className = "open";
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Open " + url;
    box.append(a);
  };
  look();
  return box;
}

$("#backBtn").addEventListener("click", () => {
  finding++;
  if (jobId) api("POST", "/api/job/close", { id: jobId }).catch(() => {});
  jobId = null;
  $("#job").hidden = true;
  form.hidden = false;
  update();
});

$("#quitBtn").addEventListener("click", async () => {
  let r = await api("POST", "/api/quit", {});
  if (r.status === 409) {
    if (!confirm(r.data.error + "\n\nStop it, and quit?")) return;
    r = await api("POST", "/api/quit", { stop: true });
  }
  if (!r.ok) return;
  clearTimeout(polling);
  jobId = null;
  showFatal("k15-studio has ended. You can close this page.");
  $("#fatal").classList.remove("error");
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
  const bad = state.checks.some(c => !c.ok && !c.optional);
  $("#setupBadge").hidden = !bad;
  renderTokens();
  renderPublished();
  update();
}

function renderChecks() {
  const tb = $("#checks");
  tb.textContent = "";
  for (const c of state.checks) {
    const tr = document.createElement("tr");
    const a = document.createElement("td");
    a.textContent = c.ok ? "✓" : c.optional ? "–" : "✕";
    a.className = c.ok ? "yes" : c.optional ? "" : "no";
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
  renderChecks();
  $("#setup").showModal();
});
$("#setupCancel").addEventListener("click", () => $("#setup").close());

// ---- picking a folder or a file ------------------------------------------------------

let browseFor = null;   // the input that gets what is picked
let browseFiles = false;
let browseAt = "";      // the folder shown ("": none yet)

// browse shows a folder; one that cannot be read is said to be so, and what was shown stays
async function browse(path) {
  const r = await api("GET", `/api/browse?path=${encodeURIComponent(path)}&hidden=${$("#browseHidden").checked ? 1 : 0}&files=${browseFiles ? 1 : 0}`);
  const err = $("#browseError");
  if (!r.ok) {
    err.textContent = r.data.error || "That folder cannot be shown.";
    if (browseAt) $("#browsePath").value = browseAt;
    return false;
  }
  const d = r.data;
  err.textContent = d.note || "";
  browseAt = d.path;
  $("#browsePick").disabled = false;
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
  return true;
}

function pick(path) {
  browseFor.value = path;
  browseFor.dispatchEvent(new Event("input", { bubbles: true }));
  browseFor.dispatchEvent(new Event("change", { bubbles: true }));
  $("#browser").close();
}

async function openBrowser(input, files) {
  browseFor = input;
  browseFiles = files;
  browseAt = "";
  $("#browseTitle").textContent = files ? "Choose a file" : "Choose a folder";
  $("#browsePick").hidden = files;
  $("#browsePick").disabled = true;
  $("#browseHidden").checked = files;
  $("#browseList").textContent = "";
  $("#browseError").textContent = "";
  $("#browser").showModal();
  if (await browse(input.value.trim())) return;
  // (what is named cannot be read: home, and what was wrong still said)
  const why = $("#browseError").textContent;
  if (await browse("")) $("#browseError").textContent = why;
}

for (const b of $$("[data-browse]")) {
  b.addEventListener("click", () => openBrowser(document.getElementById(b.dataset.browse), b.dataset.files === "1"));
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
    showFatal("This page opens with a link from k15-studio. " + NEWLINK);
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
  if ($("#site").value) siteInfo();
  if (state.job) showJob(state.job);
})();
