// Շավիղ · փոքր սերվեր՝ առանց արտաքին փաթեթների (Node 18+)
// Գործարկում՝  ADMIN_PASSWORD="քո-գաղտնաբառը" node server.js
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const root = __dirname;
const dataDir = process.env.DATA_DIR || path.join(root, "data");
const PORT = Number(process.env.PORT) || 4173;
const PROD = process.env.NODE_ENV === "production";
const HOST = process.env.HOST || (PROD ? "0.0.0.0" : "127.0.0.1");
const TRUST_PROXY = process.env.TRUST_PROXY === "1" || PROD;
fs.mkdirSync(dataDir, { recursive: true });

const types = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8", ".png": "image/png", ".jpg": "image/jpeg",
  ".svg": "image/svg+xml", ".ico": "image/x-icon",
};
const STATIONS = ["dimum", "chambar", "mijavayr", "parapunq", "plan", "stugum"];
const PROTECTED = new Set(STATIONS.map((x) => "/" + x + ".html"));

/* ---------- կարգավորում և գաղտնաբառ ---------- */
const cfgPath = path.join(dataDir, "config.json");
const scrypt = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString("hex");
let cfg = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {};
if (process.env.SESSION_SECRET) {
  if (process.env.SESSION_SECRET.length < 32) { console.error("SESSION_SECRET-ը պետք է լինի առնվազն 32 նիշ։"); process.exit(1); }
  cfg.secret = process.env.SESSION_SECRET;
} else if (!cfg.secret) cfg.secret = crypto.randomBytes(32).toString("hex");
if (PROD && !process.env.SESSION_SECRET) console.warn("Զգուշացում. SESSION_SECRET չի սահմանված, հոսթինգի վրա սեսիաները կկորչեն վերագործարկելիս։");
if (PROD && (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12)) { console.error("Production-ում պարտադիր է ADMIN_PASSWORD (առնվազն 12 նիշ)։"); process.exit(1); }
if (!cfg.salt) cfg.salt = crypto.randomBytes(16).toString("hex");
let printed = null;
if (process.env.ADMIN_PASSWORD) {
  cfg.adminHash = scrypt(process.env.ADMIN_PASSWORD, cfg.salt);
} else if (!cfg.adminHash) {
  printed = crypto.randomBytes(9).toString("base64url");
  cfg.adminHash = scrypt(printed, cfg.salt);
}
fs.writeFileSync(cfgPath, JSON.stringify(cfg), { mode: 0o600 });

/* ---------- տվյալների բազա (JSON ֆայլ) ---------- */
const dbPath = path.join(dataDir, "db.json");
let db = fs.existsSync(dbPath) ? JSON.parse(fs.readFileSync(dbPath, "utf8")) : { students: [] };
function save() {
  const tmp = dbPath + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, dbPath);
}
const ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function newCode() {
  let s = "";
  for (let i = 0; i < 8; i++) s += ALPHA[crypto.randomInt(ALPHA.length)];
  return s.slice(0, 4) + "-" + s.slice(4);
}
const normCode = (c) => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const codeHash = (c) => crypto.createHmac("sha256", cfg.secret).update(normCode(c)).digest("hex");
const DOMAINS = ["social", "social", "orient", "orient", "study", "mood"];
function summarize(c) {
  const a = c.answers, avg = a.reduce((x, y) => x + y, 0) / a.length;
  const dom = {}; DOMAINS.forEach((d, i) => { (dom[d] = dom[d] || []).push(a[i]); });
  Object.keys(dom).forEach((d) => { dom[d] = Math.round((dom[d].reduce((x, y) => x + y, 0) / dom[d].length) * 10) / 10; });
  const status = c.wantTalk || avg < 3 ? "help" : avg < 4 ? "watch" : "ok";
  return { ts: c.ts, avg: Math.round(avg * 10) / 10, dom, status, wantTalk: !!c.wantTalk, note: c.note || "" };
}
const publicStudent = (s) => ({ id: s.id, name: s.name, progress: s.progress, choice: s.choice || null, revoked: !!s.revoked, createdAt: s.createdAt, lastSeen: s.lastSeen || null, checkins: (s.checkins || []).slice(-8).map(summarize) });

/* ---------- սեսիաներ (ստորագրված քուքի) ---------- */
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const sig = (s) => crypto.createHmac("sha256", cfg.secret).update(s).digest("base64url");
function makeToken(payload, ttlMs) { const p = b64({ ...payload, exp: Date.now() + ttlMs }); return p + "." + sig(p); }
function readToken(t) {
  if (!t || !t.includes(".")) return null;
  const [p, s] = t.split(".");
  const a = Buffer.from(sig(p)), b = Buffer.from(s);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, "base64url").toString()); return o.exp > Date.now() ? o : null; } catch { return null; }
}
function cookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach((c) => { const i = c.indexOf("="); if (i > 0) out[c.slice(0, i).trim()] = c.slice(i + 1).trim(); });
  return out;
}
let secureReq = false;
const cookieStr = (name, val, maxAgeSec) => `${name}=${val}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}` + (PROD || secureReq ? "; Secure" : "");
function who(req) {
  const ck = cookies(req);
  const admin = readToken(ck.adm);
  if (admin && admin.role === "admin") return { role: "admin" };
  const st = readToken(ck.sid);
  if (st && st.role === "student") {
    const s = db.students.find((x) => x.id === st.id);
    if (s && !s.revoked) return { role: "student", student: s };
  }
  return null;
}

/* ---------- օգնական ֆունկցիաներ ---------- */
const fails = new Map();
function limited(ip) { const f = fails.get(ip); return f && f.n >= 10 && Date.now() - f.t < 15 * 60e3; }
setInterval(() => { for (const [k, v] of fails) if (Date.now() - v.t > 15 * 60e3) fails.delete(k); }, 10 * 60e3).unref();
function fail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t > 15 * 60e3) fails.set(ip, { n: 1, t: Date.now() }); else f.n++; }
function send(res, code, obj, headers = {}) {
  res.writeHead(code, { ...secHeaders(res.req), "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(JSON.stringify(obj));
}
function body(req) {
  return new Promise((ok, no) => {
    let d = "";
    req.on("data", (c) => { d += c; if (d.length > 20000) { no(new Error("big")); req.destroy(); } });
    req.on("end", () => { try { ok(d ? JSON.parse(d) : {}); } catch { no(new Error("json")); } });
  });
}
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}

const isHttps = (req) => !!req.socket.encrypted || (TRUST_PROXY && (req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https");
function clientIp(req) {
  if (TRUST_PROXY) { const x = (req.headers["x-forwarded-for"] || "").split(",").pop().trim(); if (x) return x; }
  return req.socket.remoteAddress;
}
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
function secHeaders(req) {
  const h = { "Content-Security-Policy": CSP, "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()", "Cross-Origin-Opener-Policy": "same-origin" };
  if (isHttps(req)) h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
  return h;
}

/* ---------- API ---------- */
async function api(req, res, url) {
  const ip = clientIp(req);
  secureReq = isHttps(req);
  const m = req.method;
  if (m !== "GET" && (!sameOrigin(req) || !(req.headers["content-type"] || "").startsWith("application/json"))) return send(res, 403, { error: "forbidden" });
  const me = who(req);
  let b = {};
  if (m !== "GET" && m !== "HEAD") { try { b = await body(req); } catch { return send(res, 400, { error: "bad" }); } }

  if (url === "/api/me" && m === "GET") {
    if (!me) return send(res, 200, { auth: false });
    if (me.role === "admin") return send(res, 200, { auth: true, role: "admin" });
    me.student.lastSeen = new Date().toISOString(); save();
    return send(res, 200, { auth: true, role: "student", name: me.student.name, progress: me.student.progress });
  }
  if (url === "/api/login" && m === "POST") {
    if (limited(ip)) return send(res, 429, { error: "Չափից շատ փորձ։ Փորձիր 15 րոպե հետո։" });
    const h = codeHash(b.code);
    const s = db.students.find((x) => x.codeHash === h && !x.revoked);
    if (!s) { fail(ip); return send(res, 401, { error: "Կոդը սխալ է կամ այլևս վավեր չէ։" }); }
    s.lastSeen = new Date().toISOString(); save();
    return send(res, 200, { ok: true, name: s.name }, { "Set-Cookie": cookieStr("sid", makeToken({ role: "student", id: s.id }, 30 * 864e5), 30 * 86400) });
  }
  if (url === "/api/logout" && m === "POST") return send(res, 200, { ok: true }, { "Set-Cookie": [cookieStr("sid", "", 0), cookieStr("adm", "", 0)] });
  if (url === "/api/progress" && m === "POST") {
    if (!me || me.role !== "student") return send(res, 401, { error: "auth" });
    if (!STATIONS.includes(b.station)) return send(res, 400, { error: "station" });
    me.student.progress[b.station] = me.student.progress[b.station] || new Date().toISOString();
    if (b.choice && typeof b.choice.school === "string") me.student.choice = { school: String(b.choice.school).slice(0, 20), pick: String(b.choice.pick || "").slice(0, 40) };
    save();
    return send(res, 200, { ok: true, progress: me.student.progress });
  }

  if (url === "/api/plan" && me && me.role === "student") {
    if (m === "GET") return send(res, 200, { plan: me.student.plan || { learn: "", strong: "", help: "" } });
    if (m === "POST") {
      const cut = (v) => String(v || "").slice(0, 600);
      me.student.plan = { learn: cut(b.learn), strong: cut(b.strong), help: cut(b.help), ts: new Date().toISOString() };
      me.student.progress.plan = me.student.progress.plan || new Date().toISOString();
      save(); return send(res, 200, { ok: true, progress: me.student.progress });
    }
  }
  if (url === "/api/checkin" && m === "POST") {
    if (!me || me.role !== "student") return send(res, 401, { error: "auth" });
    const a = Array.isArray(b.answers) ? b.answers.map(Number) : [];
    if (a.length !== 6 || a.some((x) => !(x >= 1 && x <= 5))) return send(res, 400, { error: "answers" });
    me.student.checkins = me.student.checkins || [];
    const last = me.student.checkins[me.student.checkins.length - 1];
    if (last && Date.now() - Date.parse(last.ts) < 60e3) return send(res, 429, { error: "Մի փոքր սպասիր և նորից փորձիր։" });
    const c = { ts: new Date().toISOString(), answers: a.map(Math.round), wantTalk: !!b.wantTalk, note: String(b.note || "").slice(0, 400) };
    me.student.checkins.push(c); if (me.student.checkins.length > 60) me.student.checkins.shift();
    me.student.progress.stugum = me.student.progress.stugum || c.ts;
    save(); return send(res, 200, { ok: true, status: summarize(c).status, progress: me.student.progress });
  }

  /* ադմին */
  if (url === "/api/admin/login" && m === "POST") {
    if (limited(ip)) return send(res, 429, { error: "Չափից շատ փորձ։ Փորձիր 15 րոպե հետո։" });
    const a = Buffer.from(scrypt(b.password || "", cfg.salt)), c = Buffer.from(cfg.adminHash);
    if (!crypto.timingSafeEqual(a, c)) { fail(ip); return send(res, 401, { error: "Գաղտնաբառը սխալ է։" }); }
    return send(res, 200, { ok: true }, { "Set-Cookie": cookieStr("adm", makeToken({ role: "admin" }, 8 * 3600e3), 8 * 3600) });
  }
  if (url.startsWith("/api/admin/")) {
    if (!me || me.role !== "admin") return send(res, 401, { error: "auth" });
    if (url === "/api/admin/students" && m === "GET") return send(res, 200, { students: db.students.map(publicStudent) });
    if (url === "/api/admin/students" && m === "POST") {
      const name = String(b.name || "").trim().slice(0, 80);
      if (!name) return send(res, 400, { error: "Գրիր անունը։" });
      const code = newCode();
      const s = { id: crypto.randomUUID(), name, codeHash: codeHash(code), progress: { dimum: null, chambar: null, mijavayr: null, parapunq: null, plan: null, stugum: null }, choice: null, revoked: false, createdAt: new Date().toISOString(), lastSeen: null };
      db.students.push(s); save();
      return send(res, 200, { student: publicStudent(s), code });
    }
    const mm = url.match(/^\/api\/admin\/students\/([\w-]+)(?:\/(code|progress|revoke))?$/);
    if (mm) {
      const s = db.students.find((x) => x.id === mm[1]);
      if (!s) return send(res, 404, { error: "not found" });
      if (!mm[2] && m === "DELETE") { db.students = db.students.filter((x) => x !== s); save(); return send(res, 200, { ok: true }); }
      if (mm[2] === "code" && m === "POST") { const code = newCode(); s.codeHash = codeHash(code); save(); return send(res, 200, { student: publicStudent(s), code }); }
      if (mm[2] === "progress" && m === "POST") {
        if (!STATIONS.includes(b.station)) return send(res, 400, { error: "station" });
        s.progress[b.station] = b.done ? (s.progress[b.station] || new Date().toISOString()) : null; save();
        return send(res, 200, { student: publicStudent(s) });
      }
      if (mm[2] === "revoke" && m === "POST") { s.revoked = !!b.revoked; save(); return send(res, 200, { student: publicStudent(s) }); }
    }
    return send(res, 404, { error: "not found" });
  }
  return send(res, 404, { error: "not found" });
}

/* ---------- ստատիկ ֆայլեր ---------- */
const server = http.createServer(async (req, res) => {
  try {
    if (!["GET", "HEAD", "POST", "DELETE"].includes(req.method)) { res.writeHead(405); return res.end(); }
    const url = decodeURIComponent(req.url.split("?")[0]);
    if (url === "/healthz") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("ok"); }
    if (url.startsWith("/api/")) return await api(req, res, url);
    const rel = url === "/" ? "/index.html" : url;
    if (PROTECTED.has(rel) && !who(req)) {
      res.writeHead(302, { ...secHeaders(req), Location: "/login.html?next=" + encodeURIComponent(rel + (req.url.includes("#") ? "" : "")) });
      return res.end();
    }
    const filePath = path.join(root, rel);
    const first = rel.split("/")[1] || "";
    if (!filePath.startsWith(root + path.sep) || first === "data" || first.startsWith(".") || rel === "/server.js" || rel === "/package.json" || first === "node_modules") { res.writeHead(404); return res.end("Not found"); }
    const type = types[path.extname(filePath)];
    if (!type) { res.writeHead(404); return res.end("Not found"); }
    fs.readFile(filePath, (err, data) => {
      if (err) { res.writeHead(404); return res.end("Not found"); }
      res.writeHead(200, { ...secHeaders(req), "Content-Type": type, "Cache-Control": PROTECTED.has(rel) ? "no-store" : "public, max-age=300" });
      res.end(data);
    });
  } catch (e) { res.writeHead(500); res.end("Error"); }
});
server.listen(PORT, HOST, () => {
  console.log(`Շավիղ՝ http://${HOST}:${PORT}/   ·   ադմին՝ http://${HOST}:${PORT}/admin.html`);
  if (printed && !PROD) console.log(`\nԱդմինի գաղտնաբառը (ցուցադրվում է մեկ անգամ)՝ ${printed}\nԿարող ես սահմանել քոնը՝ ADMIN_PASSWORD="..." node server.js\n`);
});
