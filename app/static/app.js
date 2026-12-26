"use strict";
const $ = (s) => document.querySelector(s);
const form = $("#cfg");
const STATE_TEXT = {
  idle: "Not connected", authenticating: "Logging in", waiting_login: "Waiting for web login",
  connecting: "Connecting", connected: "Connected", reconnecting: "Waiting to retry", failed: "Gave up reconnecting",
};
let status = { state: "idle" };
let dirty = false;

async function api(path, body, method = "POST") {
  const r = await fetch(path, body === undefined ? {} : {
    method, headers: { "Content-Type": "application/json" }, body: body === null ? undefined : JSON.stringify(body),
  });
  if (r.status === 401) { location.href = "/login"; throw new Error("Sign in needed"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

// ---------------- settings form ----------------
let schools = [];  // from app/schools.py: servers whose web login is filled in automatically
const schoolSelect = $("#school");

function schoolFor(server) {
  let host;
  try { host = new URL(server.includes("://") ? server : `https://${server}`).hostname; } catch { return undefined; }
  return schools.find((s) => host === s.domain || host.endsWith(`.${s.domain}`));
}

schoolSelect.addEventListener("change", () => {
  form.elements.server.value = schoolSelect.value;
  if (schoolSelect.value) form.querySelector("[name=auth_mode][value=sso]").checked = true;
  syncForm();
  if (!schoolSelect.value) form.elements.server.focus();
});

function fillForm(cfg) {
  for (const el of form.elements) {
    if (!el.name || !(el.name in cfg)) continue;
    if (el.type === "checkbox") el.checked = !!cfg[el.name];
    else if (el.type === "radio") el.checked = el.value === cfg[el.name];
    else el.value = cfg[el.name];
  }
  schoolSelect.value = schools.some((s) => s.server === cfg.server) ? cfg.server : "";
  dirty = false;
  syncForm();
}

function readForm() {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") out[el.name] = el.checked;
    else if (el.type === "radio") { if (el.checked) out[el.name] = el.value; }
    else if (el.type === "number") out[el.name] = Number(el.value || 0);
    else out[el.name] = el.value;
  }
  return out;
}

function syncForm() {
  const mode = form.querySelector("[name=auth_mode]:checked")?.value || "password";
  for (const el of form.querySelectorAll("[data-mode]")) el.hidden = el.dataset.mode !== mode;
  const school = mode === "sso" ? schoolFor(form.elements.server.value.trim()) : undefined;
  $("#custom-server").hidden = !!schoolSelect.value;
  $("#credentials").hidden = mode === "sso" && !school;
  $("#bypass").hidden = $("#school-hint").hidden = !school;
  if (school) $("#school-hint").textContent = `${school.name}: fill in the fields below and the login is done for you, also after a drop.`;
  form.querySelector("[data-proxy-auth]").hidden = !form.elements.proxy_auth.checked;
  $("#wg-endpoint-hint").textContent = form.elements.wg_endpoint.value.trim() ? ""
    : `Empty: clients use ${location.hostname}:51820. Set this if they reach this machine by another name, or through a different port.`;
  refreshTotp();
}

form.addEventListener("input", () => { dirty = true; syncForm(); });
form.addEventListener("change", syncForm);

async function save() {
  const msg = $("#save-msg");
  try {
    const r = await api("/api/config", readForm());
    fillForm(r.config);
    msg.textContent = r.message;
    loadWg();
    return true;
  } catch (e) {
    msg.textContent = `Not saved: ${e.message}`;
    return false;
  }
}
form.addEventListener("submit", (e) => { e.preventDefault(); save(); });

// ---------------- current TOTP code ----------------
let totpTimer = null;
async function refreshTotp() {
  const secret = form.elements.totp_secret.value.trim();
  const box = $("#totp");
  clearTimeout(totpTimer);
  if (!secret || form.querySelector("[data-mode=password]").hidden) { box.hidden = true; return; }
  box.hidden = false;
  try {
    const r = await api("/api/totp", { secret });
    $("#totp-code").textContent = r.code;
    $("#totp-left").style.width = `${(r.remaining / r.period) * 100}%`;
    $("#totp-hint").textContent = `Changes in ${r.remaining} s. Check it matches your authenticator app.`;
  } catch (e) {
    $("#totp-code").textContent = "------";
    $("#totp-left").style.width = "0";
    $("#totp-hint").textContent = e.message;
  }
  totpTimer = setTimeout(refreshTotp, 1000);
}

// ---------------- Bark ----------------
$("#btn-bark").addEventListener("click", async () => {
  const msg = $("#save-msg");
  try {
    await api("/api/bark/test", { bark_url: form.elements.bark_url.value.trim() });
    msg.textContent = "Test notification sent. Check your phone.";
  } catch (e) { msg.textContent = `Notification failed: ${e.message}`; }
});

// ---------------- WireGuard ----------------
function ago(ts) {
  if (!ts) return "never connected";
  return `last handshake ${duration(Date.now() / 1000 - ts)} ago`;
}
function bytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

async function loadWg() {
  let s;
  try { s = await api("/api/wg"); } catch { return; }
  const err = $("#wg-error");
  err.hidden = !s.error;
  err.textContent = s.error;
  const ul = $("#wg-peers");
  ul.replaceChildren();
  for (const p of s.peers) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.className = "peer-name";
    name.textContent = p.name;
    const info = document.createElement("span");
    info.className = "hint";
    info.textContent = `${p.ip} · ${s.running ? ago(p.handshake) : "server off"}` +
      (p.handshake ? ` · ↓${bytes(p.tx)} ↑${bytes(p.rx)}` : "");
    const show = document.createElement("button");
    show.type = "button"; show.className = "btn small"; show.textContent = "Show config";
    show.onclick = () => showWgConfig(p.id);
    const del = document.createElement("button");
    del.type = "button"; del.className = "btn small"; del.textContent = "Delete";
    del.onclick = async () => {
      if (!confirm(`Delete client "${p.name}"? Its configuration stops working.`)) return;
      await api(`/api/wg/peers/${p.id}`, null, "DELETE");
      loadWg();
    };
    li.append(name, info, show, del);
    ul.append(li);
  }
  if (!s.peers.length) {
    const li = document.createElement("li");
    li.className = "hint";
    li.textContent = "No clients yet.";
    ul.append(li);
  }
}

let wgConf = { name: "", config: "" };
async function showWgConfig(id) {
  try {
    wgConf = await api(`/api/wg/peers/${id}/config`);
  } catch (e) { $("#save-msg").textContent = e.message; return; }
  $("#wg-dialog-title").textContent = `Client "${wgConf.name}"`;
  $("#wg-qr").innerHTML = wgConf.qr_svg;  // generated by the server (segno), not user input
  $("#wg-conf").textContent = wgConf.config;
  $("#wg-dialog").showModal();
}
$("#btn-wg-close").addEventListener("click", () => $("#wg-dialog").close());
$("#btn-wg-download").addEventListener("click", () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([wgConf.config], { type: "text/plain" }));
  a.download = `${wgConf.name.replace(/[^A-Za-z0-9_=+.-]/g, "_").slice(0, 15) || "wg0"}.conf`;
  a.click();
  URL.revokeObjectURL(a.href);
});
$("#btn-wg-add").addEventListener("click", async () => {
  const input = $("#wg-name");
  try {
    const r = await api("/api/wg/peers", { name: input.value.trim() });
    input.value = "";
    await loadWg();
    showWgConfig(r.id);
  } catch (e) { $("#save-msg").textContent = `Could not add the client: ${e.message}`; }
});
setInterval(() => { if (!$("#wg-dialog").open) loadWg(); }, 10000);

// ---------------- connect / disconnect ----------------
$("#btn-connect").addEventListener("click", async () => {
  if (dirty && !(await save())) return;
  try { await api("/api/connect", {}); } catch (e) { $("#state-detail").textContent = e.message; }
});
$("#btn-disconnect").addEventListener("click", () => api("/api/disconnect", {}));

function duration(sec) {
  sec = Math.floor(sec);
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
  return h ? `${h} h ${m} min` : m ? `${m} min ${sec % 60} s` : `${sec} s`;
}

function renderStatus() {
  const s = status;
  $("#status").dataset.state = s.state;
  $("#state-text").textContent = STATE_TEXT[s.state] || s.state;
  let detail = "";
  if (s.state === "connected") {
    detail = `VPN address ${s.ip || "unknown"}, up for ${duration(Date.now() / 1000 - s.connected_since)}`;
  } else if (s.state === "reconnecting") {
    detail = `Retry ${s.failures} of ${s.max_retries} coming up. Last error: ${s.last_error}`;
  } else if (s.state === "failed") {
    detail = s.last_error;
  } else if (s.state === "waiting_login") {
    detail = "Log in in the window below.";
  } else if (s.state === "idle" && s.net_error) {
    detail = s.net_error;
  } else if (s.state === "idle") {
    detail = s.server ? `Server ${s.server}` : "Fill in the settings below, then connect.";
  } else {
    detail = s.server;
  }
  $("#state-detail").textContent = detail;
  const up = s.state === "connected";
  const direct = up ? "standby" : s.fallback_direct ? "active" : "blocked";
  $("#status").dataset.direct = direct;
  $("#status").dataset.flow = up ? "vpn" : direct === "active" ? "direct" : "none";
  $("#tun-ip").textContent = up && s.ip ? `VPN ${s.ip}` : "VPN";
  $("#tun-direct").textContent = up ? (s.fallback_direct ? "Direct if the VPN drops" : "Blocked if the VPN drops")
    : s.fallback_direct ? "Direct, not through the VPN" : "Blocked";
  $("#tun-server").textContent = s.server || "VPN server";
  $("#bypass-left").textContent = `${s.bypass_codes_left ?? 0} left.`;
  const running = s.desired || !["idle", "failed"].includes(s.state);
  $("#btn-connect").hidden = running;
  $("#btn-disconnect").hidden = !running;
}
setInterval(() => { if (status.state === "connected") renderStatus(); }, 1000);

// ---------------- log ----------------
function addLog(item) {
  const ol = $("#logs");
  const atBottom = ol.scrollHeight - ol.scrollTop - ol.clientHeight < 40;
  const li = document.createElement("li");
  const t = document.createElement("time");
  t.textContent = new Date(item.ts * 1000).toLocaleTimeString([], { hour12: false });
  li.append(t, item.msg);
  if (/^(Failed|Stopped retrying)/.test(item.msg)) li.className = "fail";
  else if (item.msg.startsWith("Connected")) li.className = "good";
  ol.append(li);
  while (ol.children.length > 500) ol.firstChild.remove();
  if (atBottom) ol.scrollTop = ol.scrollHeight;
}

// ---------------- remote browser ----------------
let ws = null;
const screen = $("#screen"), wrap = $("#screen-wrap");
const send = (m) => ws && ws.readyState === 1 && ws.send(JSON.stringify(m));

function pos(e) {
  const r = screen.getBoundingClientRect();
  return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height };
}
const kbd = $("#kbd");
// Keystrokes go to a hidden textarea: special keys are sent as key presses, everything else (typing, IME,
// paste, autofill) arrives as text through the input event.
const SPECIAL = ["Enter", "Backspace", "Tab", "Escape", "Delete", "ArrowLeft", "ArrowRight", "ArrowUp",
  "ArrowDown", "Home", "End", "PageUp", "PageDown"];
screen.addEventListener("click", (e) => { send({ type: "click", ...pos(e) }); kbd.focus({ preventScroll: true }); });
wrap.addEventListener("wheel", (e) => { e.preventDefault(); send({ type: "wheel", dy: e.deltaY, ...pos(e) }); }, { passive: false });
kbd.addEventListener("keydown", (e) => {
  if (e.isComposing) return;
  const shortcut = (e.ctrlKey || e.metaKey) && e.key.length === 1 && e.key.toLowerCase() !== "v";
  if (!SPECIAL.includes(e.key) && !shortcut) return;
  e.preventDefault();
  send({ type: "key", key: e.key, ctrl: e.ctrlKey, meta: e.metaKey, alt: e.altKey, shift: e.shiftKey });
});
function flushText() {
  if (kbd.value) send({ type: "text", text: kbd.value });
  kbd.value = "";
}
kbd.addEventListener("input", (e) => { if (!e.isComposing) flushText(); });
kbd.addEventListener("compositionend", flushText);
$("#br-back").addEventListener("click", () => send({ type: "back" }));
$("#br-reload").addEventListener("click", () => send({ type: "reload" }));

function showBrowser(m) {
  $("#browser").hidden = !m.active;
  if (m.url) $("#br-url").textContent = m.url;
  if (!m.active) { screen.removeAttribute("src"); $("#screen-wait").hidden = false; }
}

// ---------------- WebSocket ----------------
function connectWs(delay = 1000) {
  ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.type === "status") { status = m; renderStatus(); }
    else if (m.type === "log") addLog(m);
    else if (m.type === "logs") { $("#logs").replaceChildren(); m.items.forEach(addLog); }
    else if (m.type === "browser") showBrowser(m);
    else if (m.type === "frame") { screen.src = `data:image/jpeg;base64,${m.data}`; $("#screen-wait").hidden = true; }
  };
  ws.onopen = () => { delay = 1000; };
  ws.onclose = () => setTimeout(() => connectWs(Math.min(delay * 2, 15000)), delay);
}

(async () => {
  const r = await api("/api/config");
  schools = r.schools;
  schoolSelect.prepend(...schools.map((s) => new Option(s.name, s.server)));
  fillForm(r.config);
  connectWs();
  loadWg();
})();
