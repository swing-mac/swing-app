// Swing on the phone. It talks to its owner's Mac over a relay that sees only sealed bytes.
// The Mac trusts nothing this page says by itself: a session needs the passkey (face), the PIN and, once a day, the
// password, all checked on the Mac; every approval carries its own passkey signature over that one request.
"use strict";
(() => {
// One relay, the same one the Mac uses, so that the two always meet.
const RELAYS = ["wss://broker.emqx.io:8084/mqtt"];
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
const web = bytes => b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unweb = text => unb64(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
const hex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
const sha = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const join = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };

// What is kept on the phone: keys that cannot be taken out of the browser, and the address of the Mac.
const store = {
  db: null,
  open() { return new Promise((yes, no) => { const r = indexedDB.open("swing", 1); r.onupgradeneeded = () => r.result.createObjectStore("kv"); r.onsuccess = () => { this.db = r.result; yes(); }; r.onerror = () => no(r.error); }); },
  get(key) { return new Promise((yes, no) => { const r = this.db.transaction("kv").objectStore("kv").get(key); r.onsuccess = () => yes(r.result); r.onerror = () => no(r.error); }); },
  set(key, value) { return new Promise((yes, no) => { const t = this.db.transaction("kv", "readwrite"); t.objectStore("kv").put(value, key); t.oncomplete = () => yes(); t.onerror = () => no(t.error); }); },
  clear() { return new Promise((yes, no) => { const t = this.db.transaction("kv", "readwrite"); t.objectStore("kv").clear(); t.oncomplete = () => yes(); t.onerror = () => no(t.error); }); }
};

// The line to the relay: MQTT over a web socket, only what is needed. It reconnects by itself.
class Wire {
  constructor(topics, onMessage, onState) { this.topics = topics; this.onMessage = onMessage; this.onState = onState; this.turn = 0; this.closed = false; this.open(); }
  static len(n) { const out = []; do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 128; out.push(b); } while (n > 0); return Uint8Array.from(out); }
  static text(s) { const b = enc.encode(s); return join(Uint8Array.from([b.length >> 8, b.length & 255]), b); }
  static packet(kind, body) { return join(Uint8Array.from([kind]), Wire.len(body.length), body); }
  open() {
    if (this.closed) return;
    const socket = new WebSocket(RELAYS[this.turn++ % RELAYS.length], "mqtt");
    socket.binaryType = "arraybuffer"; this.socket = socket; this.buffer = new Uint8Array(0);
    socket.onopen = () => socket.send(Wire.packet(0x10, join(Wire.text("MQTT"), Uint8Array.from([4, 2, 0, 60]), Wire.text("swingp" + hex(crypto.getRandomValues(new Uint8Array(8)))))));
    socket.onmessage = event => { this.buffer = join(this.buffer, new Uint8Array(event.data)); this.parse(); };
    socket.onclose = () => { if (socket !== this.socket) return; this.up = false; this.onState(false); clearInterval(this.pings); if (!this.closed) setTimeout(() => this.open(), 3000); };
    // A line that hangs without an answer is dropped and opened afresh.
    setTimeout(() => { if (socket === this.socket && !this.up && !this.closed) { try { socket.close(); } catch (e) {} } }, 10000);
    clearInterval(this.pings);
    this.pings = setInterval(() => { if (socket.readyState === 1) socket.send(Uint8Array.from([0xC0, 0])); }, 25000);
  }
  close() { this.closed = true; clearInterval(this.pings); try { this.socket.close(); } catch (e) {} }
  publish(topic, payload) { if (this.socket && this.socket.readyState === 1 && this.up) { this.socket.send(Wire.packet(0x30, join(Wire.text(topic), payload))); return true; } return false; }
  parse() {
    for (;;) {
      const b = this.buffer; if (b.length < 2) return;
      let size = 0, shift = 0, at = 1;
      for (;;) { if (at >= b.length) return; size |= (b[at] & 127) << shift; shift += 7; at++; if (!(b[at - 1] & 128)) break; if (shift > 21) { this.buffer = new Uint8Array(0); return; } }
      if (b.length < at + size) return;
      const body = b.slice(at, at + size); this.buffer = b.slice(at + size);
      const kind = b[0] >> 4;
      if (kind === 2 && body[1] === 0) {
        let list = Uint8Array.from([0, 1]); for (const t of this.topics) list = join(list, Wire.text(t), Uint8Array.from([0]));
        this.socket.send(Wire.packet(0x82, list));
      } else if (kind === 9) { this.up = true; this.onState(true); }
      else if (kind === 3) { const n = body[0] << 8 | body[1]; this.onMessage(dec.decode(body.slice(2, 2 + n)), body.slice(2 + n)); }
    }
  }
}

// `locked` is the page's own lock: set when the app starts or leaves the front, and lifted only by an unlock made here and
// now. Whatever the Mac says about an open session, a locked page shows nothing and asks the Mac to close it.
const S = { key: null, topic: null, wire: null, ask: null, open: false, count: 0, last: 0, state: {}, pending: null, online: false, locked: true, unlocking: false, faceBusy: false };

async function seal(message) {
  S.count = Math.max(S.count + 1, Date.now()); message.n = S.count;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const box = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, S.key, enc.encode(JSON.stringify(message))));
  return enc.encode(b64(join(iv, box)));
}
async function unseal(payload) {
  try {
    const raw = unb64(dec.decode(payload));
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, S.key, raw.slice(12));
    const said = JSON.parse(dec.decode(plain));
    if (typeof said.n !== "number" || said.n <= S.last || Math.abs(said.n - Date.now()) > 120000) return null;
    S.last = said.n; return said;
  } catch (e) { return null; }
}
// Waits a little for the line when it has only just been opened.
async function send(message) {
  if (!S.wire || !S.key) return false;
  for (let i = 0; i < 40 && !S.wire.up && !S.wire.closed; i++) await new Promise(done => setTimeout(done, 250));
  return S.wire.publish(S.topic + "/up", await seal(message));
}

function show(view) { for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== "v-" + view; S.view = view; }
const standalone = () => window.navigator.standalone === true || matchMedia("(display-mode: standalone)").matches || location.hostname === "localhost";

// The owner's face: the passkey signs these exact words, and the phone checks face or passcode before it does.
// The Face ID sheet can make the phone report the app as hidden for a moment. That must not lock the app in the middle of
// the check it asked for itself; but if its owner really has left by the time the check ends, it locks then.
async function withFace(work) {
  S.faceBusy = true;
  let passed = false;
  try { const got = await work(); passed = true; return got; }
  finally {
    S.faceBusy = false;
    // A check that passed means its owner is here, however long it took (typing the phone's passcode can take a while).
    // A check that did not pass while the app was away for more than a blink, or an app that is still away, locks.
    const away = S.awayLong; S.awayLong = false;
    setTimeout(() => { if (document.visibilityState === "hidden" || (away && !passed)) lock(); }, 400);
  }
}
async function face(words) {
  const id = await store.get("passkeyID");
  const got = await withFace(async () => navigator.credentials.get({ publicKey: { challenge: await sha(enc.encode(words)), rpId: location.hostname, allowCredentials: [{ type: "public-key", id: unweb(id) }], userVerification: "required", timeout: 60000 } }));
  return { auth: web(got.response.authenticatorData), client: web(got.response.clientDataJSON), sig: web(got.response.signature) };
}

// Pairing: a code from the Mac's screen, then a number that must be the same on both.
async function pair() {
  const code = $("code").value.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (code.length !== 10) { $("pair-note").textContent = "The code has 10 letters and digits."; return; }
  $("pair-go").disabled = true; $("pair-note").textContent = "Looking for your Mac";
  // Pressing Pair again for the same code keeps the same key, so the Mac sees one phone trying twice, not two phones.
  if (!S.pairKey || S.pairCode !== code) { S.pairKey = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]); S.pairCode = code; }
  const mine = S.pairKey;
  const myPub = new Uint8Array(await crypto.subtle.exportKey("raw", mine.publicKey));
  // The meeting place is made from the code slowly, so that whoever watches the relay cannot work the code out in time.
  const slow = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveBits"]);
  const topic = "swingpair/" + hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode("swing-pair-v2"), iterations: 200000 }, slow, 256)).slice(0, 32);
  // The phone first promises its key (sends only its fingerprint), then the Mac shows its key, then the phone shows the key it
  // promised. Nobody in the middle can then make both screens show the same number.
  const promise = b64(await sha(myPub));
  let key = null;
  const wire = new Wire([topic + "/down"], async (_, payload) => {
    const text = dec.decode(payload);
    if (!key) {
      let said; try { said = JSON.parse(text); } catch (e) { return; }
      if (!said.pub) return;
      const macPub = unb64(said.pub);
      const theirs = await crypto.subtle.importKey("raw", macPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
      const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: theirs }, mine.privateKey, 256);
      const base = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
      key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: enc.encode("swing-phone-v1"), info: new Uint8Array(0) }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const digest = await sha(join(macPub, myPub, enc.encode(code)));
      const number = (((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0) % 1000000;
      const shown = String(number).padStart(6, "0");
      $("number").textContent = shown.slice(0, 3) + " " + shown.slice(3); $("pair-number").hidden = false; $("pair-note").textContent = "Waiting for you to confirm on the Mac";
      // The key is said again every two seconds until the Mac has it; the Mac takes no notice of repeats.
      const showing = setInterval(() => { if (wire.closed) { clearInterval(showing); return; } wire.publish(topic + "/up", enc.encode(JSON.stringify({ v: 2, pub: b64(myPub) }))); }, 2000);
      wire.publish(topic + "/up", enc.encode(JSON.stringify({ v: 2, pub: b64(myPub) })));
      return;
    }
    S.key = key; S.last = 0;
    const said = await unseal(payload);
    if (!said || said.type !== "paired") return;
    await store.set("key", key); await store.set("topic", said.topic); await store.set("vapid", said.vapid);
    S.topic = said.topic; S.ask = said.ask;
    wire.close(); connect(); show("setup");
  }, () => {});
  // The Mac may still be on its way to the relay, so the phone says hello until it is answered.
  const began = Date.now();
  const calling = setInterval(() => { if (key || wire.closed) { clearInterval(calling); return; }
    if (Date.now() - began > 75000) { clearInterval(calling); wire.close(); $("pair-go").disabled = false; $("pair-note").textContent = "Your Mac did not answer. On the Mac, press Cancel and Pair a phone to get a new code, then type the new code here."; return; } wire.publish(topic + "/up", enc.encode(JSON.stringify({ v: 2, promise }))); }, 2000);
}

// Setting the lock: a passkey that only this phone holds, a PIN and a password. The Mac keeps what it needs to check them.
async function setup() {
  const pin = $("set-pin").value, word = $("set-word").value, note = $("setup-note");
  if (!/^\d{4}$/.test(pin)) { note.textContent = "The PIN is 4 digits."; return; }
  if (word.length < 6) { note.textContent = "The password needs 6 or more characters."; return; }
  if (word !== $("set-word2").value) { note.textContent = "The two passwords differ."; return; }
  $("setup-go").disabled = true; note.textContent = "";
  try {
    const made = await withFace(() => navigator.credentials.create({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: "Swing", id: location.hostname },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "Swing owner", displayName: "Swing owner" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }, timeout: 120000 } }));
    const publicKey = made.response.getPublicKey();
    if (!publicKey || made.response.getPublicKeyAlgorithm() !== -7) throw new Error("This phone gave no usable passkey.");
    await store.set("passkeyID", web(made.rawId));
    S.unlocking = true;
    if (!await send({ type: "setup", passkey: web(publicKey), passkeyID: web(made.rawId), pin, word })) throw new Error("The line to the Mac is closed. Try again in a moment.");
    $("set-pin").value = $("set-word").value = $("set-word2").value = "";
    note.textContent = "Waiting for the Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); $("setup-go").disabled = false; }
}

async function unlock() {
  const note = $("lock-note"), pin = $("pin").value;
  if (!/^\d{4}$/.test(pin)) { note.textContent = "The PIN is 4 digits."; return; }
  if (!S.ask) { note.textContent = "Your Mac has not answered yet. It may be asleep or offline."; send({ type: "hello" }); return; }
  $("unlock-go").disabled = true; note.textContent = "";
  try {
    const message = { type: "unlock", pin, face: await face("unlock|" + S.ask) };
    if (!$("word-row").hidden) message.word = $("word").value;
    S.unlocking = true;
    if (!await send(message)) throw new Error("The line to the Mac is closed. Try again in a moment.");
    $("pin").value = $("word").value = "";
    note.textContent = "Asking your Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); }
  $("unlock-go").disabled = false;
}

function approve(request) {
  S.pending = request;
  $("sheet-title").textContent = request.title; $("sheet-detail").textContent = request.detail; $("sheet-pin").value = ""; $("sheet-note").textContent = ""; $("sheet").hidden = false;
}
async function approveNow() {
  const request = S.pending, pin = $("sheet-pin").value, note = $("sheet-note");
  if (!request) return;
  if (!/^\d{4}$/.test(pin)) { note.textContent = "The PIN is 4 digits."; return; }
  try {
    const signed = await face(`approve|${request.id}|${request.kind}|${request.title}|${request.ask}`);
    // The sheet stays until the Mac has said what it made of the answer.
    if (!await send({ type: "answer", id: request.id, yes: true, pin, face: signed })) throw new Error("The line to the Mac is closed. Try again in a moment.");
    note.textContent = "Asking your Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); }
}

function draw() {
  const st = S.state;
  $("line").className = "dot" + (S.online ? " on" : "");
  if (!st.open) return;
  $("phase").textContent = st.phase || "Ready"; $("heard").textContent = st.heard ? "You: " + st.heard : ""; $("reply").textContent = st.reply || "";
  $("say").disabled = $("send").disabled = !st.commands;
  $("main-note").textContent = st.commands ? "" : "Commands from the phone are switched off on the Mac.";
  const box = $("asks"); box.textContent = "";
  for (const request of st.requests || []) {
    const card = document.createElement("div"); card.className = "ask";
    const title = document.createElement("b"); title.textContent = request.title;
    const detail = document.createElement("p"); detail.textContent = request.detail;
    const row = document.createElement("div"), yes = document.createElement("button"), no = document.createElement("button");
    yes.className = "main"; yes.textContent = "Approve"; yes.onclick = () => approve(request);
    no.className = "quiet"; no.textContent = "Deny"; no.onclick = () => send({ type: "answer", id: request.id, yes: false });
    row.append(yes, no); card.append(title, detail, row); box.append(card);
  }
}

async function heard(payload) {
  const said = await unseal(payload);
  if (!said) return;
  S.lastHeard = Date.now();
  if (said.type === "locked") { show("locked-out"); return; }
  if (said.type === "refused") {
    if (said.ask) S.ask = said.ask;
    const why = { pin: "Wrong PIN.", word: "Wrong password.", face: "Face ID did not pass.", session: "Swing is locked. Unlock it first.", off: "Commands from the phone are switched off on the Mac.", setup: "The Mac did not accept the setup. Check the PIN and password.", passkey: "The Mac did not accept the passkey." }[said.why] || "Refused.";
    const text = why + (said.left !== undefined ? " " + said.left + " tries left." : "");
    if (said.why === "pin" || said.why === "word" || said.why === "face") S.unlocking = false;
    for (const id of ["lock-note", "sheet-note", "setup-note", "main-note"]) $(id).textContent = text;
    $("sheet-pin").value = "";
    $("setup-go").disabled = false;
    return;
  }
  if (said.type === "frame") { const img = $("screen"); img.src = "data:image/jpeg;base64," + said.jpeg; img.classList.add("on"); return; }
  if (said.type === "done") { if (S.pending && S.pending.id === said.id) { $("sheet").hidden = true; S.pending = null; } send({ type: "hello" }); return; }
  if (said.type === "state") {
    S.state = said; if (said.ask) S.ask = said.ask;
    $("word-row").hidden = !said.word;
    if (!said.ready) { if (S.view !== "setup") show("setup"); return; }
    if (said.open && S.locked && S.unlocking) { S.locked = false; S.unlocking = false; }
    if (said.open && S.locked) { send({ type: "lock" }); said.open = false; S.state = {}; }
    if (said.open) {
      if (S.view !== "main") { show("main"); watch(); bell(); }
      draw();
    } else {
      if (S.view !== "lock") show("lock");
      $("lock-note").textContent = said.waiting ? "Swing is asking for your approval. Unlock to see it." : $("lock-note").textContent;
    }
  }
}

function connect() {
  if (S.wire) S.wire.close();
  S.wire = new Wire([S.topic + "/down"], (_, payload) => heard(payload), up => { S.online = up; draw(); if (up) send({ type: "hello" }); });
}

// The Mac's screen, while the app is open and unlocked.
function watch() { if (S.view === "main" && document.visibilityState === "visible") send({ type: "screen", on: true }); }

// Notifications: the Mac sends them itself, sealed for this phone, when it needs an approval.
async function bell(asked) {
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) return;
  const row = $("bell-row");
  if (Notification.permission === "default" && !asked) { row.hidden = false; return; }
  if (Notification.permission === "default" && await Notification.requestPermission() !== "granted") return;
  if (Notification.permission !== "granted") { row.hidden = true; return; }
  row.hidden = true;
  try {
    const worker = await navigator.serviceWorker.ready;
    const vapid = await store.get("vapid");
    const sub = await worker.pushManager.getSubscription() || await worker.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unweb(vapid) });
    send({ type: "push", endpoint: sub.endpoint, p256dh: web(sub.getKey("p256dh")), auth: web(sub.getKey("auth")) });
  } catch (e) { $("main-note").textContent = "Notifications could not be switched on: " + (e.message || e); }
}

async function start() {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  if (!standalone()) { show("install"); return; }
  if (!window.PublicKeyCredential || !crypto.subtle) { show("pair"); $("pair-note").textContent = "This phone's browser is too old for Swing. Update iOS to 16.4 or newer."; $("pair-go").disabled = true; return; }
  await store.open();
  S.key = await store.get("key"); S.topic = await store.get("topic");
  if (S.key && S.topic) { show("lock"); connect(); } else show("pair");
}

$("pair-go").onclick = pair;
$("setup-go").onclick = setup;
$("unlock-go").onclick = unlock;
$("send").onclick = async () => { const text = $("say").value.trim(); if (text && await send({ type: "command", text })) $("say").value = ""; };
$("stop").onclick = () => send({ type: "stop" });
$("lock-now").onclick = () => { lock(); send({ type: "hello" }); };
$("bell").onclick = () => bell(true);
$("sheet-yes").onclick = approveNow;
$("sheet-no").onclick = () => { $("sheet").hidden = true; S.pending = null; };
$("repair").onclick = async () => { await store.clear(); if (S.wire) S.wire.close(); S.key = S.topic = null; show("pair"); };
setInterval(() => { if (S.wire && document.visibilityState === "visible") { send({ type: "hello" }); watch(); } }, 9000);
// Leaving the app locks it: coming back needs the face and the PIN again.
function lock() { S.locked = true; S.unlocking = false; if (!S.key || !S.topic) return; send({ type: "lock" }); if (S.view !== "main") return; S.state = {}; S.pending = null; $("sheet").hidden = true; $("screen").classList.remove("on"); $("screen").removeAttribute("src"); $("asks").textContent = ""; $("reply").textContent = ""; $("heard").textContent = ""; show("lock"); }
document.addEventListener("visibilitychange", () => {
  if (!S.wire) return;
  if (document.visibilityState === "hidden") { S.hiddenAt = Date.now(); if (!S.faceBusy) lock(); }
  else {
    // A Face ID sheet hides the app only for a moment. Longer than that, its owner was away, even if the phone froze the page.
    if (S.hiddenAt && Date.now() - S.hiddenAt > 3000) { if (S.faceBusy) S.awayLong = true; else lock(); }
    S.hiddenAt = 0;
    if (S.locked) send({ type: "lock" }); send({ type: "hello" });
  }
});
start();
})();
