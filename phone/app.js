// Swing on the phone. It talks to its owner's Mac over a relay that sees only sealed bytes.
// The Mac trusts nothing this page says by itself: a session opens only with the passkey, which the phone unlocks with its
// owner's face, checked on the Mac; every approval carries its own passkey signature over that one request.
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

function show(view) { for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== "v-" + view; S.view = view; document.body.classList.toggle("main", view === "main"); if (view === "main") fitPage(); }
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

// Setting the lock: a passkey that only this phone holds. The Mac keeps its public half to check every signature.
async function setup() {
  const note = $("setup-note");
  $("setup-go").disabled = true; note.textContent = "";
  try {
    // One passkey for one pairing: pressed again because an answer was lost, the same passkey is sent again, never a second
    // one, so that the phone and the Mac always mean the same key.
    let id = await store.get("passkeyID"), key = await store.get("passkeyKey");
    if (!id || !key) {
      const made = await withFace(() => navigator.credentials.create({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: "Swing", id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "Swing owner", displayName: "Swing owner" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }, timeout: 120000 } }));
      const publicKey = made.response.getPublicKey();
      if (!publicKey || made.response.getPublicKeyAlgorithm() !== -7) throw new Error("This phone gave no usable passkey.");
      id = web(made.rawId); key = web(publicKey);
      await store.set("passkeyID", id); await store.set("passkeyKey", key);
    }
    S.unlocking = true;
    if (!await send({ type: "setup", passkey: key, passkeyID: id })) throw new Error("The line to the Mac is closed. Try again in a moment.");
    note.textContent = "Waiting for the Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); }
  $("setup-go").disabled = false;
}

async function unlock() {
  const note = $("lock-note");
  if (!S.ask) { note.textContent = "Your Mac has not answered yet. It may be asleep or offline."; send({ type: "hello" }); return; }
  if (!await store.get("passkeyID")) { show("setup"); return; }
  $("unlock-go").disabled = true; note.textContent = "";
  try {
    const signed = await face("unlock|" + S.ask);
    S.unlocking = true;
    if (!await send({ type: "unlock", face: signed })) throw new Error("The line to the Mac is closed. Try again in a moment.");
    note.textContent = "Asking your Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); }
  $("unlock-go").disabled = false;
}

// A yes to a request: the passkey signs that very request, with the owner's face, and the Mac checks the signature.
async function approve(request, button) {
  const note = $("main-note");
  button.disabled = true; note.textContent = "";
  try {
    const signed = await face(`approve|${request.id}|${request.kind}|${request.title}|${request.ask}`);
    if (!await send({ type: "answer", id: request.id, yes: true, face: signed })) throw new Error("The line to the Mac is closed. Try again in a moment.");
    note.textContent = "Asking your Mac";
  } catch (e) { note.textContent = e.name === "NotAllowedError" ? "Face ID was cancelled. Try again." : String(e.message || e); button.disabled = false; }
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
    yes.className = "main"; yes.textContent = "Approve with Face ID"; yes.onclick = () => approve(request, yes);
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
    const why = { pin: "The Swing on your Mac is older than this page. Update Swing on the Mac.", word: "The Swing on your Mac is older than this page. Update Swing on the Mac.", face: "The passkey's signature did not pass.", session: "Swing is locked. Unlock it first.", off: "Commands from the phone are switched off on the Mac.", setup: "The Mac did not accept the setup. Check the PIN and password.", passkey: "The Mac did not accept the passkey." }[said.why] || "Refused.";
    const text = why + (said.left !== undefined ? " " + said.left + " tries left." : "");
    if (said.why === "pin" || said.why === "word" || said.why === "face") S.unlocking = false;
    for (const id of ["lock-note", "setup-note", "main-note"]) $(id).textContent = text;
    $("setup-go").disabled = false;
    return;
  }
  if (said.type === "frame") { view.frame(said); return; }
  if (said.type === "done") { $("main-note").textContent = ""; send({ type: "hello" }); return; }
  if (said.type === "state") {
    S.state = said; if (said.ask) S.ask = said.ask;
    if (!said.ready) { if (S.view !== "setup") show("setup"); return; }
    if (said.open && S.locked && S.unlocking) { S.locked = false; S.unlocking = false; }
    if (said.open && S.locked) { send({ type: "lock" }); said.open = false; S.state = {}; }
    if (said.open) {
      if (S.view !== "main") { show("main"); view.reset(); watch(true); bell(); }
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

// The Mac's screen, while the app is open and unlocked. `part` is the piece the phone is zoomed into, which the Mac then
// sends at full sharpness.
function watch(fresh) {
  if (S.view !== "main" || document.visibilityState !== "visible") return;
  const message = { type: "screen", on: true };
  if (fresh) message.fresh = true;
  const part = view.part(); if (part) message.part = part;
  send(message);
}

// The picture of the Mac's screen: it can be pinched, dragged and double-tapped, so that small text can be read on a phone
// held either way. The whole screen arrives at a moderate size; the piece being looked at arrives sharp and is laid over it.
const view = {
  box: $("screen-box"), canvas: $("canvas"), whole: $("screen"), sharp: $("part"),
  aspect: 1470 / 956, z: 1, x: 0, y: 0, touches: new Map(), asked: 0,
  size() { const bw = this.box.clientWidth, bh = this.box.clientHeight, cw = Math.min(bw, bh * this.aspect); return { bw, bh, cw, ch: cw / this.aspect }; },
  fit() { this.wide = false; this.z = 1; this.x = this.y = 0; this.sharp.classList.remove("on"); this.lay(); },
  // How the screen is first shown. Held upright, a whole Mac screen is far too small to read, so it starts at a readable
  // size at the top left and is dragged around; held sideways it starts whole.
  reset() { const { bw, bh, cw } = this.size(); this.fit(); this.upright = bh > bw * 0.8; this.wide = !this.upright; this.z = this.upright ? this.readable() : Math.max(1, bw / cw); this.x = this.y = 0; this.lay(); },
  // The most the picture may be moved: never so far that the box shows empty space where there is picture left.
  lay() {
    const { bw, bh, cw, ch } = this.size();
    // Held sideways and not yet touched, the picture keeps filling the width whatever else on the page takes room.
    if (this.wide) this.z = bw / cw;
    this.z = Math.min(Math.max(this.z, 1), 8);
    const w = cw * this.z, h = ch * this.z;
    this.x = w <= bw ? (bw - w) / 2 : Math.min(0, Math.max(bw - w, this.x));
    this.y = h <= bh ? (bh - h) / 2 : Math.min(0, Math.max(bh - h, this.y));
    this.canvas.style.width = cw + "px"; this.canvas.style.height = ch + "px";
    this.canvas.style.transform = `translate(${this.x}px,${this.y}px) scale(${this.z})`;
  },
  zoomAt(px, py, z) {
    this.wide = false;
    const before = this.z; z = Math.min(Math.max(z, 1), 8);
    this.x = px - (px - this.x) * z / before; this.y = py - (py - this.y) * z / before; this.z = z;
    this.lay(); this.changed();
  },
  // A size at which ordinary text on the Mac can be read: one point of the Mac's screen about 0.8 of a point here.
  readable() { const { cw } = this.size(); return Math.max(1.6, Math.min(8, 1470 * 0.8 / cw)); },
  part() {
    if (this.z < 1.25) return null;
    const { bw, bh, cw, ch } = this.size(), w = cw * this.z, h = ch * this.z;
    const x = Math.max(0, -this.x / w), y = Math.max(0, -this.y / h);
    return [x, y, Math.min(1 - x, bw / w), Math.min(1 - y, bh / h)].map(n => Math.round(n * 10000) / 10000);
  },
  changed() { clearTimeout(this.asked); this.asked = setTimeout(() => { if (!this.part()) this.sharp.classList.remove("on"); watch(); }, 250); },
  frame(said) {
    const img = said.part ? this.sharp : this.whole;
    img.onload = () => {
      if (said.part) { const [x, y, w, h] = said.part; Object.assign(img.style, { left: x * 100 + "%", top: y * 100 + "%", width: w * 100 + "%", height: h * 100 + "%" }); if (this.part()) img.classList.add("on"); }
      else { this.aspect = img.naturalWidth / img.naturalHeight; img.classList.add("on"); this.box.classList.add("on"); this.lay(); }
    };
    img.src = "data:image/jpeg;base64," + said.jpeg;
  },
  clear() { for (const img of [this.whole, this.sharp]) { img.classList.remove("on"); img.removeAttribute("src"); } this.box.classList.remove("on"); },
  start() {
    const at = e => { const r = this.box.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
    let lastTap = 0, moved = false, pinch = null;
    this.box.addEventListener("pointerdown", e => { if (e.target.closest("button")) return; this.box.setPointerCapture(e.pointerId); this.touches.set(e.pointerId, at(e)); moved = false;
      if (this.touches.size === 2) { const [a, b] = [...this.touches.values()]; pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), z: this.z }; } });
    this.box.addEventListener("pointermove", e => {
      const was = this.touches.get(e.pointerId); if (!was) return;
      const now = at(e); this.touches.set(e.pointerId, now);
      if (this.touches.size === 1) { if (Math.abs(now.x - was.x) + Math.abs(now.y - was.y) > 1) moved = true; this.x += now.x - was.x; this.y += now.y - was.y; this.lay(); this.changed(); }
      else if (this.touches.size === 2 && pinch) { const [a, b] = [...this.touches.values()]; moved = true; this.zoomAt((a.x + b.x) / 2, (a.y + b.y) / 2, pinch.z * Math.hypot(a.x - b.x, a.y - b.y) / pinch.d); }
    });
    const up = e => {
      if (!this.touches.has(e.pointerId)) return;
      const p = this.touches.get(e.pointerId); this.touches.delete(e.pointerId); pinch = null;
      if (!moved && this.touches.size === 0) { const now = Date.now(); if (now - lastTap < 320) { this.zoomAt(p.x, p.y, this.z > 1.2 ? 1 : this.readable()); lastTap = 0; } else lastTap = now; }
    };
    this.box.addEventListener("pointerup", up); this.box.addEventListener("pointercancel", up);
    $("fit").onclick = () => { this.fit(); this.changed(); };
    $("zoom").onclick = () => { const { bw, bh } = this.size(); this.zoomAt(bw / 2, bh / 2, this.z > 1.2 ? Math.min(8, this.z * 1.6) : this.readable()); };
    // Turning the phone starts the picture afresh for the new shape; the keyboard coming or going only lays it out again.
    new ResizeObserver(() => { const { bw, bh } = this.size(); if ((window.innerWidth > window.innerHeight) === this.upright && !document.body.classList.contains("keys")) this.reset(); else this.lay(); this.changed(); }).observe(this.box);
  }
};

// The page is kept exactly as tall as what the phone shows, so that with the keyboard up the Mac's screen and the prompt
// bar both stay in sight and nothing slides under the keys.
function fitPage() {
  const vv = window.visualViewport, tall = vv ? vv.height : window.innerHeight, top = vv ? vv.offsetTop : 0;
  document.documentElement.style.setProperty("--tall", tall + "px"); document.documentElement.style.setProperty("--top", top + "px");
  document.body.classList.toggle("keys", window.innerHeight - tall > 120);
  if (S.view === "main") window.scrollTo(0, 0);
}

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
    // A subscription belongs to the key of the Mac it was made for. After pairing again the Mac has a new key, and an old
    // subscription would take none of its notifications: it is given up and a new one made.
    let sub = await worker.pushManager.getSubscription();
    const madeFor = sub && sub.options && sub.options.applicationServerKey ? web(sub.options.applicationServerKey) : null;
    if (sub && madeFor !== vapid) { try { await sub.unsubscribe(); } catch (e) {} sub = null; }
    if (!sub) sub = await worker.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unweb(vapid) });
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
$("send").onclick = async () => { const text = $("say").value.trim(); if (text && await send({ type: "command", text })) { $("say").value = ""; $("say").blur(); } };
$("say").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("send").click(); } });
view.start();
if (window.visualViewport) { visualViewport.addEventListener("resize", fitPage); visualViewport.addEventListener("scroll", fitPage); }
window.addEventListener("resize", fitPage);
$("stop").onclick = () => send({ type: "stop" });
$("lock-now").onclick = () => { lock(); send({ type: "hello" }); };
$("bell").onclick = () => bell(true);
// For when the pairing was removed on the Mac: the phone forgets it too and pairs afresh. Two taps, so that it does not
// happen by accident; nothing on the Mac is touched.
$("forget").onclick = async () => {
  const button = $("forget");
  if (!button.classList.contains("sure")) {
    button.classList.add("sure"); button.textContent = "Tap again to forget this pairing";
    setTimeout(() => { button.classList.remove("sure"); button.textContent = "Pair with the Mac again"; }, 4000);
    return;
  }
  button.classList.remove("sure"); button.textContent = "Pair with the Mac again";
  await store.clear(); if (S.wire) S.wire.close(); S.wire = null; S.key = S.topic = null; S.ask = null; S.pairKey = null; $("pair-go").disabled = false; $("pair-note").textContent = ""; $("pair-number").hidden = true; $("code").value = ""; show("pair");
};
$("repair").onclick = async () => { await store.clear(); if (S.wire) S.wire.close(); S.key = S.topic = null; show("pair"); };
setInterval(() => { if (S.wire && document.visibilityState === "visible") { send({ type: "hello" }); watch(); } }, 9000);
// Leaving the app locks it: coming back needs the face again.
function lock() { S.locked = true; S.unlocking = false; if (!S.key || !S.topic) return; send({ type: "lock" }); if (S.view !== "main") return; S.state = {}; S.pending = null; view.clear(); $("asks").textContent = ""; $("reply").textContent = ""; $("heard").textContent = ""; show("lock"); }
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
