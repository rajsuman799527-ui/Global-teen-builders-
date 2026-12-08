// Cloudflare Pages Function: /api/*  (Google login, profiles, communities, posts, chat, admin)
const enc = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function sign(env, d) {
  const k = await crypto.subtle.importKey("raw", enc.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(await crypto.subtle.sign("HMAC", k, enc.encode(d)));
}
const same = (a, b) => a.length === b.length && [...a].reduce((x, c, i) => x | (c.charCodeAt(0) ^ b.charCodeAt(i)), 0) === 0;
const T = (v, n) => String(v ?? "").trim().slice(0, n);
const IMG = /^data:image\/(jpeg|png|webp);base64,/;
const LEVELS = ["Just starting out", "Some experience (under 1 year)", "Experienced (1–3 years)", "Advanced (3+ years)"];
const HOURS = ["1–3 hours", "4–7 hours", "8–15 hours", "15+ hours"];
const STRENGTH = ["Creativity", "Leadership", "Problem solving", "Speed", "Attention to detail", "Teamwork"];

async function getUser(req, env) {
  const m = (req.headers.get("Cookie") || "").match(/gtb_s=([^;]+)/); if (!m) return null;
  const [p, s] = m[1].split("."); if (!p || !s || !same(s, await sign(env, p))) return null;
  let o; try { o = JSON.parse(atob(p)); } catch { return null; }
  if (!o.exp || o.exp < Date.now()) return null;
  return env.DB.prepare("SELECT id,email,name,picture,role FROM users WHERE id=?").bind(o.uid).first();
}
async function rate(DB, key, max, sec) {
  const now = Date.now();
  if (Math.random() < .05) await DB.prepare("DELETE FROM hits WHERE t<?").bind(now - 36e5).run();
  const r = await DB.prepare("SELECT COUNT(*) c FROM hits WHERE k=? AND t>?").bind(key, now - sec * 1000).first();
  if (r.c >= max) return false;
  await DB.prepare("INSERT INTO hits (k,t) VALUES (?,?)").bind(key, now).run(); return true;
}
async function access(DB, me, cid) {
  const c = await DB.prepare("SELECT id,leader_id FROM communities WHERE id=?").bind(cid).first(); if (!c) return {};
  if (me.role === "owner") return { c, r: "owner" };
  if (c.leader_id === me.id) return { c, r: "leader" };
  const x = await DB.prepare("SELECT 1 x FROM memberships WHERE user_id=? AND community_id=?").bind(me.id, cid).first();
  return { c, r: x ? "member" : null };
}

let colsDone = false;
async function ensureCols(DB) { if (colsDone) return; colsDone = true; try { await DB.prepare("ALTER TABLE profiles ADD COLUMN hidden INTEGER DEFAULT 0").run(); } catch {} }
export async function onRequest({ request: req, env, params }) {
  const path = "/" + (params.route || []).join("/"), m = req.method, url = new URL(req.url);
  const json = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...h } });
  const owners = (env.OWNER_EMAIL || "globalteenbuilders.official@gmail.com").toLowerCase().split(",").map(s => s.trim());
  const DB = env.DB; let mt;
    const imgRes = (d, cc) => { const x = d && d.match(/^data:(image\/(?:jpeg|png|webp));base64,(.+)$/); return x ? new Response(Uint8Array.from(atob(x[2]), c => c.charCodeAt(0)), { headers: { "Content-Type": x[1], "Cache-Control": cc } }) : new Response("", { status: 404 }); };
  try {
    if (path === "/config") return json({ clientId: env.GOOGLE_CLIENT_ID || "" });
    if ((mt = path.match(/^\/thumb\/(\d+)$/))) {
      const r = await DB.prepare("SELECT thumb FROM communities WHERE id=?").bind(+mt[1]).first();
      return imgRes(r && r.thumb, "public, max-age=31536000, immutable");
    }
    if (m !== "GET") { const o = req.headers.get("Origin"); if (o && new URL(o).host !== url.host) return json({ error: "Request not allowed." }, 403); }
    const ip = req.headers.get("CF-Connecting-IP") || "x";

    if (path === "/auth/google" && m === "POST") {
      if (!env.GOOGLE_CLIENT_ID || !env.SESSION_SECRET) return json({ error: "Login is not set up yet." }, 500);
      if (!await rate(DB, "auth:" + ip, 20, 600)) return json({ error: "Too many attempts. Try again later." }, 429);
      const { credential, agreed } = await req.json().catch(() => ({}));
      if (agreed !== true) return json({ error: "Please accept the Terms and Privacy Policy first." }, 400);
      const g = await (await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(credential || ""))).json();
      if (!g.email || g.aud !== env.GOOGLE_CLIENT_ID || g.email_verified !== "true") return json({ error: "Google sign-in failed." }, 401);
      const email = g.email.toLowerCase(), isO = owners.includes(email);
      await DB.prepare("INSERT INTO users (email,name,picture,role) VALUES (?,?,?,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name, picture=excluded.picture, role=CASE WHEN ?5='owner' THEN 'owner' ELSE users.role END")
        .bind(email, T(g.name, 80), T(g.picture, 300), isO ? "owner" : "member", isO ? "owner" : "x").run();
      const u = await DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
      await DB.prepare("CREATE TABLE IF NOT EXISTS consents (email TEXT, version TEXT, agreed_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (email, version))").run();
      await DB.prepare("INSERT OR IGNORE INTO consents (email,version) VALUES (?,?)").bind(email, "2026-12-08").run();
      const p = btoa(JSON.stringify({ uid: u.id, exp: Date.now() + 30 * 864e5 }));
      return json({ ok: true }, 200, { "Set-Cookie": `gtb_s=${p}.${await sign(env, p)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000` });
    }
    if (path === "/logout" && m === "POST") return json({ ok: true }, 200, { "Set-Cookie": "gtb_s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });

    await DB.prepare("CREATE TABLE IF NOT EXISTS parents (user_id INTEGER PRIMARY KEY, token TEXT UNIQUE, status TEXT, parent_name TEXT, parent_email TEXT, expires INTEGER, decided_at TEXT)").run();
    await DB.prepare("CREATE TABLE IF NOT EXISTS ideas (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, title TEXT, body TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    await DB.prepare("CREATE TABLE IF NOT EXISTS proofs (user_id INTEGER, task INTEGER, image TEXT, status TEXT, PRIMARY KEY (user_id, task))").run();
    if (path === "/parent/info" || path === "/parent/decide") {
      if (!await rate(DB, "parent:" + ip, 30, 600)) return json({ error: "Too many attempts. Try again later." }, 429);
      const b = m === "POST" ? await req.json().catch(() => ({})) : {};
      const t = T(m === "POST" ? b.t : url.searchParams.get("t"), 80);
      const x = t && await DB.prepare("SELECT p.*,u.name AS child,u.email AS child_email FROM parents p JOIN users u ON u.id=p.user_id WHERE p.token=?").bind(t).first();
      if (!x || (x.status === "pending" && x.expires < Date.now())) return json({ error: "This link is invalid or expired. Ask for a new one." }, 404);
      if (path === "/parent/info") return json({ child: x.child, status: x.status });
      if (m !== "POST" || typeof b.approve !== "boolean") return json({ error: "Bad request." }, 400);
      const g = await (await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(b.credential || ""))).json();
      if (!g.email || g.aud !== env.GOOGLE_CLIENT_ID || g.email_verified !== "true") return json({ error: "Google sign-in failed." }, 401);
      const pe = g.email.toLowerCase();
      if (pe === x.child_email) return json({ error: "A parent must use their own Google account, not the child's." }, 400);
      if (x.parent_email && x.parent_email !== pe) return json({ error: "Another parent account already answered this link." }, 403);
      const name = T(b.name, 80); if (name.length < 2) return json({ error: "Enter your name." }, 400);
      const status = b.approve ? "approved" : "denied";
      await DB.prepare("UPDATE parents SET status=?,parent_name=?,parent_email=?,decided_at=CURRENT_TIMESTAMP WHERE token=?").bind(status, name, pe, t).run();
      return json({ ok: true, status });
    }

    await ensureCols(DB);
    if (path.startsWith("/public/") || path.startsWith("/pimg/")) {   // public profiles (no login)
      if (!await rate(DB, "pub:" + (req.headers.get("CF-Connecting-IP") || "x"), 120, 60)) return json({ error: "Too many requests." }, 429);
      const okSQL = " p.hidden=0 AND p.age IS NOT NULL AND (p.age>=18 OR EXISTS(SELECT 1 FROM parents pa WHERE pa.user_id=u.id AND pa.status='approved'))", okAdult = " p.hidden=0 AND p.age>=18";
      const pn = n => { const a = String(n || "Builder").trim().split(/\s+/); return a[0] + (a[1] ? " " + a[1][0].toUpperCase() + "." : ""); };
      const tryq = async f => { try { return await f(okSQL); } catch { return await f(okAdult); } };
      if (path === "/public/builders" && m === "GET") {
        const q = "%" + T(url.searchParams.get("q"), 40).toLowerCase() + "%";
        const rows = await tryq(async c => (await DB.prepare(`SELECT u.id,u.name,u.picture,u.role,p.country,p.skills,p.level,p.strength FROM profiles p JOIN users u ON u.id=p.user_id WHERE ${c} AND (lower(u.name) LIKE ?1 OR lower(p.skills) LIKE ?1 OR lower(p.country) LIKE ?1) ORDER BY p.updated_at DESC LIMIT 60`).bind(q).all()).results);
        return json({ items: rows.map(x => ({ ...x, name: pn(x.name) })) });
      }
      let pm;
      if ((pm = path.match(/^\/public\/builder\/(\d+)$/)) && m === "GET") {
        const id = +pm[1];
        const u = await tryq(async c => await DB.prepare(`SELECT u.id,u.name,u.picture,u.role,p.country,p.skills,p.level,p.tools,p.hours,p.strength,p.goal FROM profiles p JOIN users u ON u.id=p.user_id WHERE u.id=? AND ${c}`).bind(id).first());
        if (!u) return json({ error: "This profile is private or does not exist." }, 404);
        const projects = (await DB.prepare("SELECT id,title,description,link,(image IS NOT NULL) AS has_image FROM projects WHERE user_id=? ORDER BY id DESC").bind(id).all()).results;
        const leads = (await DB.prepare("SELECT id,name FROM communities WHERE leader_id=?").bind(id).all()).results;
        return json({ user: { id: u.id, name: pn(u.name), picture: u.picture, role: u.role }, profile: { country: u.country, skills: u.skills, level: u.level, tools: u.tools, hours: u.hours, strength: u.strength, goal: u.goal }, projects, leads });
      }
      if ((pm = path.match(/^\/pimg\/(\d+)$/)) && m === "GET") {
        const row = await tryq(async c => await DB.prepare(`SELECT pr.image FROM projects pr JOIN profiles p ON p.user_id=pr.user_id JOIN users u ON u.id=pr.user_id WHERE pr.id=? AND ${c}`).bind(+pm[1]).first());
        const x = row && row.image && row.image.match(/^data:(image\/(?:jpeg|png|webp));base64,(.+)$/);
        return x ? new Response(Uint8Array.from(atob(x[2]), ch => ch.charCodeAt(0)), { headers: { "Content-Type": x[1], "Cache-Control": "public, max-age=3600" } }) : new Response("", { status: 404 });
      }
      return json({ error: "Not found." }, 404);
    }

    const me = await getUser(req, env); if (!me) return json({ error: "Please sign in." }, 401);
    const isO = me.role === "owner";
    me.hasProfile = isO || !!(await DB.prepare("SELECT 1 x FROM profiles WHERE user_id=?").bind(me.id).first());
    const age = isO ? null : await DB.prepare("SELECT age FROM profiles WHERE user_id=?").bind(me.id).first();
    const par = await DB.prepare("SELECT token,status,expires FROM parents WHERE user_id=?").bind(me.id).first();
    me.needsParent = !!(age && age.age < 18 && !(par && par.status === "approved"));
    if (path === "/parent/link" && m === "POST") {
      if (par && par.status !== "pending") return json({ token: par.token });
      if (par && par.expires > Date.now()) return json({ token: par.token });
      const token = crypto.randomUUID();
      await DB.prepare("INSERT OR REPLACE INTO parents (user_id,token,status,expires) VALUES (?,?,'pending',?)").bind(me.id, token, Date.now() + 7 * 864e5).run();
      return json({ token });
    }
    if (me.needsParent && path !== "/me" && path !== "/profile") return json({ error: "Waiting for your parent's approval.", code: "parent" }, 403);
    const gate = () => me.hasProfile ? null : json({ error: "Complete your profile first.", code: "profile" }, 403);
    if (path === "/ideas" && m === "POST") {
      const g = gate(); if (g) return g;
      if (!await rate(DB, "idea:" + me.id, 5, 3600)) return json({ error: "Slow down a little and try again." }, 429);
      const b = await req.json().catch(() => ({})), title = T(b.title, 100), text = T(b.body, 3000);
      if (title.length < 3 || text.length < 10) return json({ error: "Write a title and your idea." }, 400);
      await DB.prepare("INSERT INTO ideas (user_id,title,body) VALUES (?,?,?)").bind(me.id, title, text).run();
      let mailed = false;
      if (env.RESEND_API_KEY) try {
        const r = await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
          body: JSON.stringify({ from: env.MAIL_FROM || "onboarding@resend.dev", to: [owners[0]], subject: "New idea: " + title.replace(/[\r\n]+/g, " "), text: `From: ${me.name} <${me.email}>\n\n${text}` }) });
        mailed = r.ok;
      } catch {}
      return json({ ok: true, mailed });
    }
    if (path === "/ideas" && m === "GET") {
      if (!isO) return json({ error: "Owner only." }, 403);
      const { results } = await DB.prepare("SELECT i.title,i.body,i.created_at,u.name,u.email FROM ideas i JOIN users u ON u.id=i.user_id ORDER BY i.id DESC LIMIT 200").all();
      return json({ items: results });
    }
    if (path === "/tasks" && m === "GET") { const { results } = await DB.prepare("SELECT task,status FROM proofs WHERE user_id=?").bind(me.id).all(); return json({ items: results }); }
    if (path === "/tasks" && m === "POST") {
      const g = gate(); if (g) return g;
      const b = await req.json().catch(() => ({})), n = Number(b.task);
      if (![1, 2, 3].includes(n) || typeof b.image !== "string" || !IMG.test(b.image) || b.image.length >= 700000) return json({ error: "Add a smaller proof picture." }, 400);
      await DB.prepare("INSERT INTO proofs (user_id,task,image,status) VALUES (?,?,?,'pending') ON CONFLICT(user_id,task) DO UPDATE SET image=excluded.image,status='pending'").bind(me.id, n, b.image).run();
      return json({ ok: true });
    }
    if (path === "/proofs") {
      if (!isO) return json({ error: "Owner only." }, 403);
      if (m === "POST") { const b = await req.json().catch(() => ({}));
        await DB.prepare("UPDATE proofs SET status=? WHERE user_id=? AND task=?").bind(b.ok === true ? "approved" : "rejected", +b.user, +b.task).run(); return json({ ok: true }); }
      const { results } = await DB.prepare("SELECT p.user_id,p.task,p.image,p.status,u.name,u.email FROM proofs p JOIN users u ON u.id=p.user_id WHERE p.status='pending' LIMIT 20").all();
      return json({ items: results });
    }
    const slow = async (k, n, s) => (await rate(DB, k + ":" + me.id, n, s)) ? null : json({ error: "Slow down a little and try again." }, 429);
    const body = () => req.json().catch(() => ({}));

    if (path === "/me" && m === "GET") return json({ user: me });
    if (path === "/me" && m === "DELETE") {
      if (isO) return json({ error: "The owner account cannot be deleted here." }, 400);
      const o = await DB.prepare("SELECT id FROM users WHERE role='owner' LIMIT 1").first();
      await DB.batch([
        DB.prepare("UPDATE communities SET leader_id=? WHERE leader_id=?").bind(o ? o.id : me.id, me.id),
        ...["memberships", "messages", "posts", "projects", "profiles", "applications", "reports", "bans"].map(t => DB.prepare(`DELETE FROM ${t} WHERE user_id=?`).bind(me.id)),
        DB.prepare("DELETE FROM parents WHERE user_id=?").bind(me.id), DB.prepare("DELETE FROM ideas WHERE user_id=?").bind(me.id), DB.prepare("DELETE FROM proofs WHERE user_id=?").bind(me.id),
        DB.prepare("DELETE FROM registrations WHERE email=?").bind(me.email), DB.prepare("DELETE FROM users WHERE id=?").bind(me.id)]);
      return json({ ok: true }, 200, { "Set-Cookie": "gtb_s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
    }

    /* ---- profile + projects ---- */
    if (path === "/profile" && m === "GET") {
      const p = await DB.prepare("SELECT age,country,skills,level,tools,hours,strength,goal,hidden FROM profiles WHERE user_id=?").bind(me.id).first();
      const pre = p ? null : await DB.prepare("SELECT age,country,skills,level FROM registrations WHERE email=?").bind(me.email).first();
      const { results } = await DB.prepare("SELECT id,title,description,link,(image IS NOT NULL) AS has_image FROM projects WHERE user_id=? ORDER BY id DESC").bind(me.id).all();
      return json({ profile: p, prefill: pre, projects: results });
    }
    if (path === "/profile/visibility" && m === "POST") { const vb = await body(); await DB.prepare("UPDATE profiles SET hidden=? WHERE user_id=?").bind(vb.hidden ? 1 : 0, me.id).run(); return json({ ok: true }); }
    if (path === "/profile" && m === "PUT") {
      const l = await slow("prof", 15, 600); if (l) return l;
      const b = await body(), age = Number(b.age), skills = Array.isArray(b.skills) ? b.skills.map(s => T(s, 30)).filter(Boolean).join(", ").slice(0, 300) : T(b.skills, 300);
      if (!Number.isInteger(age) || age < 13 || age > 19) return json({ error: "Age must be between 13 and 19." }, 400);
      const old = await DB.prepare("SELECT age FROM profiles WHERE user_id=?").bind(me.id).first();
      if (old && old.age < 18 && age >= 18) return json({ error: "Email us to change your age to 18 or above." }, 400);
      if (age < 18 && b.parentOk !== true) return json({ error: "Please confirm that a parent or guardian knows you are joining." }, 400);
      if (T(b.country, 60).length < 2 || !skills || !LEVELS.includes(b.level) || !HOURS.includes(b.hours) || !STRENGTH.includes(b.strength) || T(b.goal, 600).length < 10) return json({ error: "Please answer all the questions." }, 400);
      await DB.prepare("INSERT INTO profiles (user_id,age,country,skills,level,tools,hours,strength,goal,parent_ok) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET age=excluded.age,country=excluded.country,skills=excluded.skills,level=excluded.level,tools=excluded.tools,hours=excluded.hours,strength=excluded.strength,goal=excluded.goal,parent_ok=excluded.parent_ok,updated_at=CURRENT_TIMESTAMP")
        .bind(me.id, age, T(b.country, 60), skills, b.level, T(b.tools, 200), b.hours, b.strength, T(b.goal, 600), age < 18 ? 1 : 0).run();
      return json({ ok: true });
    }
    if (path === "/projects" && m === "POST") {
      const g = gate(); if (g) return g; const l = await slow("proj", 6, 600); if (l) return l;
      const b = await body(), title = T(b.title, 80); if (title.length < 2) return json({ error: "Give your project a title." }, 400);
      const n = await DB.prepare("SELECT COUNT(*) c FROM projects WHERE user_id=?").bind(me.id).first(); if (n.c >= 3) return json({ error: "You can show up to 3 projects." }, 400);
      let link = T(b.link, 300); if (link && !/^https?:\/\//i.test(link)) link = "https://" + link;
      await DB.prepare("INSERT INTO projects (user_id,title,description,link,image) VALUES (?,?,?,?,?)").bind(me.id, title, T(b.description, 600), link, typeof b.image === "string" && IMG.test(b.image) && b.image.length < 700000 ? b.image : null).run();
      return json({ ok: true });
    }
    if ((mt = path.match(/^\/projects\/(\d+)$/)) && m === "DELETE") { await DB.prepare(isO ? "DELETE FROM projects WHERE id=?" : "DELETE FROM projects WHERE id=? AND user_id=?").bind(...(isO ? [+mt[1]] : [+mt[1], me.id])).run(); return json({ ok: true }); }
    if ((mt = path.match(/^\/img\/(post|project)\/(\d+)$/))) {
      const r = await DB.prepare(mt[1] === "post" ? "SELECT image FROM posts WHERE id=?" : "SELECT image FROM projects WHERE id=?").bind(+mt[2]).first();
      return imgRes(r && r.image, "private, max-age=86400");
    }
    if ((mt = path.match(/^\/profile\/(\d+)$/))) {   // leader / owner view a member's skills
      const uid = +mt[1];
      const ok = isO || uid === me.id || await DB.prepare("SELECT 1 x FROM memberships m JOIN communities c ON c.id=m.community_id WHERE m.user_id=? AND c.leader_id=?").bind(uid, me.id).first();
      if (!ok) return json({ error: "Not allowed." }, 403);
      const u = await DB.prepare("SELECT id,name,picture,email FROM users WHERE id=?").bind(uid).first(); if (!u) return json({ error: "Not found." }, 404);
      const p = await DB.prepare("SELECT age,country,skills,level,tools,hours,strength,goal FROM profiles WHERE user_id=?").bind(uid).first();
      const { results } = await DB.prepare("SELECT id,title,description,link,(image IS NOT NULL) AS has_image FROM projects WHERE user_id=? ORDER BY id DESC").bind(uid).all();
      if (!isO) delete u.email; return json({ user: u, profile: p, projects: results });
    }

    /* ---- communities ---- */
    if (path === "/communities" && m === "GET") {
      const { results } = await DB.prepare(`SELECT c.id,c.name,c.description,c.tone,c.updated,c.leader_id,u.name AS leader_name,u.picture AS leader_pic,(c.thumb IS NOT NULL) AS has_thumb,
        (SELECT COUNT(*) FROM memberships x WHERE x.community_id=c.id) AS members,(SELECT 1 FROM memberships x WHERE x.community_id=c.id AND x.user_id=?) AS joined
        FROM communities c JOIN users u ON u.id=c.leader_id ORDER BY c.id DESC`).bind(me.id).all();
      return json({ communities: results });
    }
    if (path === "/communities" && m === "POST") {
      if (me.role !== "leader" && !isO) return json({ error: "Only approved leaders can start a community." }, 403);
      const g = gate(); if (g) return g;
      const b = await body(); let leader = me.id;
      if (isO && b.leaderEmail) { const l = await DB.prepare("SELECT id FROM users WHERE email=?").bind(T(b.leaderEmail, 120).toLowerCase()).first(); if (!l) return json({ error: "That person must sign in once first." }, 400); leader = l.id; }
      if (!isO) { const c = await DB.prepare("SELECT COUNT(*) c FROM communities WHERE leader_id=?").bind(me.id).first(); if (c.c >= 1) return json({ error: "You already lead a community." }, 400); }
      const name = T(b.name, 60); if (name.length < 3) return json({ error: "Give your community a name." }, 400);
      const r = await DB.prepare("INSERT INTO communities (name,description,thumb,tone,leader_id,updated) VALUES (?,?,?,?,?,?)").bind(name, T(b.description, 400), typeof b.thumb === "string" && IMG.test(b.thumb) && b.thumb.length < 700000 ? b.thumb : null, Math.floor(Math.random() * 6), leader, Date.now()).run();
      await DB.prepare("INSERT INTO rooms (community_id,name) VALUES (?,?)").bind(r.meta.last_row_id, "General").run();
      return json({ ok: true, id: r.meta.last_row_id });
    }
    if ((mt = path.match(/^\/communities\/(\d+)(?:\/([a-z]+))?$/))) {
      const id = +mt[1], act = mt[2], { c, r } = await access(DB, me, id); if (!c) return json({ error: "Not found." }, 404);
      const can = r === "owner" || r === "leader";
      if (act === "join" && m === "POST") {
        const g = gate(); if (g) return g; const l = await slow("join", 10, 600); if (l) return l;
        if (await DB.prepare("SELECT 1 x FROM bans WHERE user_id=? AND community_id=?").bind(me.id, id).first()) return json({ error: "You cannot join this community." }, 403);
        await DB.prepare("INSERT OR IGNORE INTO memberships (user_id,community_id) VALUES (?,?)").bind(me.id, id).run(); return json({ ok: true });
      }
      if (act === "leave" && m === "POST") { await DB.prepare("DELETE FROM memberships WHERE user_id=? AND community_id=?").bind(me.id, id).run(); return json({ ok: true }); }
      if (!act && m === "PUT") { if (!can) return json({ error: "Not allowed." }, 403);
        const b = await body(), name = T(b.name, 60); if (name.length < 3) return json({ error: "Give your community a name." }, 400);
        let q = "UPDATE communities SET name=?, description=?, updated=?", a = [name, T(b.description, 400), Date.now()];
        if (typeof b.thumb === "string" && IMG.test(b.thumb) && b.thumb.length < 700000) { q += ", thumb=?"; a.push(b.thumb); }
        if (b.removeThumb) q += ", thumb=NULL";
        if (isO && b.leaderEmail) { const l = await DB.prepare("SELECT id FROM users WHERE email=?").bind(T(b.leaderEmail, 120).toLowerCase()).first(); if (!l) return json({ error: "That person must sign in once first." }, 400); q += ", leader_id=?"; a.push(l.id); }
        await DB.prepare(q + " WHERE id=?").bind(...a, id).run(); return json({ ok: true }); }
      if (!act && m === "DELETE") { if (!isO) return json({ error: "Only the owner can delete." }, 403);
        await DB.batch([DB.prepare("DELETE FROM messages WHERE room_id IN (SELECT id FROM rooms WHERE community_id=?)").bind(id), DB.prepare("DELETE FROM rooms WHERE community_id=?").bind(id), DB.prepare("DELETE FROM posts WHERE community_id=?").bind(id), DB.prepare("DELETE FROM memberships WHERE community_id=?").bind(id), DB.prepare("DELETE FROM communities WHERE id=?").bind(id)]); return json({ ok: true }); }
      if (!r) return json({ error: "Join this community first." }, 403);
      if (act === "members" && m === "GET") {
        const { results } = await DB.prepare("SELECT u.id,u.name,u.picture,u.email,p.age,p.country,p.level,p.skills FROM memberships x JOIN users u ON u.id=x.user_id LEFT JOIN profiles p ON p.user_id=u.id WHERE x.community_id=? ORDER BY x.created_at").bind(id).all();
        return json({ members: results.map(x => can ? { id: x.id, name: x.name, picture: x.picture, age: x.age, country: x.country, level: x.level, skills: x.skills, ...(isO ? { email: x.email } : {}) } : { id: x.id, name: x.name, picture: x.picture }) });
      }
      if (act === "kick" && m === "POST") { if (!can) return json({ error: "Not allowed." }, 403);
        const b = await body(), uid = +b.userId; if (uid === c.leader_id) return json({ error: "You cannot remove the leader." }, 400);
        await DB.batch([DB.prepare("DELETE FROM memberships WHERE user_id=? AND community_id=?").bind(uid, id), DB.prepare("INSERT OR IGNORE INTO bans (user_id,community_id) VALUES (?,?)").bind(uid, id)]); return json({ ok: true }); }
      if (act === "posts" && m === "GET") {
        const { results } = await DB.prepare("SELECT p.id,p.body,p.created_at,(p.image IS NOT NULL) AS has_image,u.name,u.picture FROM posts p JOIN users u ON u.id=p.user_id WHERE p.community_id=? ORDER BY p.id DESC LIMIT 50").bind(id).all(); return json({ posts: results });
      }
      if (act === "posts" && m === "POST") { if (!can) return json({ error: "Only the leader can post." }, 403);
        const l = await slow("post", 10, 300); if (l) return l;
        const b = await body(), text = T(b.body, 2000), img = typeof b.image === "string" && IMG.test(b.image) && b.image.length < 700000 ? b.image : null;
        if (!text && !img) return json({ error: "Write something first." }, 400);
        await DB.prepare("INSERT INTO posts (community_id,user_id,body,image) VALUES (?,?,?,?)").bind(id, me.id, text, img).run(); return json({ ok: true }); }
      if (act === "rooms" && m === "GET") {
        let { results } = await DB.prepare("SELECT id,name FROM rooms WHERE community_id=? ORDER BY id").bind(id).all();
        if (!results.length) { await DB.prepare("INSERT INTO rooms (community_id,name) VALUES (?,'General')").bind(id).run(); ({ results } = await DB.prepare("SELECT id,name FROM rooms WHERE community_id=? ORDER BY id").bind(id).all()); }
        return json({ rooms: results });
      }
      if (act === "rooms" && m === "POST") { if (!can) return json({ error: "Only the leader can create group chats." }, 403);
        const b = await body(), name = T(b.name, 40); if (name.length < 2) return json({ error: "Give the group a name." }, 400);
        const n = await DB.prepare("SELECT COUNT(*) c FROM rooms WHERE community_id=?").bind(id).first(); if (n.c >= 20) return json({ error: "Too many group chats." }, 400);
        await DB.prepare("INSERT INTO rooms (community_id,name) VALUES (?,?)").bind(id, name).run(); return json({ ok: true }); }
    }
    if ((mt = path.match(/^\/posts\/(\d+)$/)) && m === "DELETE") {
      const p = await DB.prepare("SELECT community_id FROM posts WHERE id=?").bind(+mt[1]).first(); if (!p) return json({ ok: true });
      const { r } = await access(DB, me, p.community_id); if (r !== "owner" && r !== "leader") return json({ error: "Not allowed." }, 403);
      await DB.prepare("DELETE FROM posts WHERE id=?").bind(+mt[1]).run(); return json({ ok: true });
    }
    if ((mt = path.match(/^\/rooms\/(\d+)(?:\/(messages))?$/))) {
      const rm = await DB.prepare("SELECT id,community_id FROM rooms WHERE id=?").bind(+mt[1]).first(); if (!rm) return json({ error: "Not found." }, 404);
      const { r } = await access(DB, me, rm.community_id); if (!r) return json({ error: "Join this community first." }, 403);
      const can = r === "owner" || r === "leader";
      if (!mt[2] && m === "DELETE") { if (!can) return json({ error: "Not allowed." }, 403);
        await DB.batch([DB.prepare("DELETE FROM messages WHERE room_id=?").bind(rm.id), DB.prepare("DELETE FROM rooms WHERE id=?").bind(rm.id)]); return json({ ok: true }); }
      if (mt[2] && m === "GET") {
        const after = Number(url.searchParams.get("after")) || 0;
        const sel = "SELECT m.id,m.body,m.created_at,m.user_id,u.name,u.picture,u.role FROM messages m JOIN users u ON u.id=m.user_id WHERE m.room_id=?";
        const { results } = after ? await DB.prepare(sel + " AND m.id>? ORDER BY m.id LIMIT 100").bind(rm.id, after).all()
          : await DB.prepare("SELECT * FROM (" + sel + " ORDER BY m.id DESC LIMIT 60) ORDER BY id").bind(rm.id).all();
        return json({ messages: results, me: me.id, can });
      }
      if (mt[2] && m === "POST") {
        const l = await slow("msg", 20, 60); if (l) return l;
        const text = T((await body()).body, 1000); if (!text) return json({ error: "Type a message." }, 400);
        const x = await DB.prepare("INSERT INTO messages (room_id,user_id,body) VALUES (?,?,?)").bind(rm.id, me.id, text).run(); return json({ ok: true, id: x.meta.last_row_id });
      }
    }
    if ((mt = path.match(/^\/messages\/(\d+)$/)) && m === "DELETE") {
      const x = await DB.prepare("SELECT m.user_id,r.community_id FROM messages m JOIN rooms r ON r.id=m.room_id WHERE m.id=?").bind(+mt[1]).first(); if (!x) return json({ ok: true });
      const { r } = await access(DB, me, x.community_id);
      if (x.user_id !== me.id && r !== "owner" && r !== "leader") return json({ error: "Not allowed." }, 403);
      await DB.prepare("DELETE FROM messages WHERE id=?").bind(+mt[1]).run(); return json({ ok: true });
    }
    if (path === "/report" && m === "POST") {
      const l = await slow("rep", 10, 600); if (l) return l;
      const b = await body(); if (!["message", "post", "user", "project"].includes(b.kind)) return json({ error: "Bad request." }, 400);
      await DB.prepare("INSERT INTO reports (user_id,kind,target_id,reason) VALUES (?,?,?,?)").bind(me.id, b.kind, +b.target || 0, T(b.reason, 300)).run(); return json({ ok: true });
    }
    if (path === "/apply") {
      if (m === "GET") return json({ application: await DB.prepare("SELECT status,about,created_at FROM applications WHERE user_id=? ORDER BY id DESC LIMIT 1").bind(me.id).first() });
      if (m === "POST") { const g = gate(); if (g) return g; const l = await slow("apply", 5, 3600); if (l) return l;
        const about = T((await body()).about, 600); if (about.length < 10) return json({ error: "Tell us a little more." }, 400);
        if (await DB.prepare("SELECT 1 x FROM applications WHERE user_id=? AND status='pending'").bind(me.id).first()) return json({ error: "Your application is already pending." }, 400);
        await DB.prepare("INSERT INTO applications (user_id,about) VALUES (?,?)").bind(me.id, about).run(); return json({ ok: true }); }
    }
    if (path.startsWith("/admin")) {
      if (!isO) return json({ error: "Owner only." }, 403);
      if (path === "/admin/stats") { const q = s => DB.prepare(s).first();
        const [a, b, c, d, e, f] = await Promise.all([q("SELECT COUNT(*) n FROM users"), q("SELECT COUNT(*) n FROM communities"), q("SELECT COUNT(*) n FROM memberships"), q("SELECT COUNT(*) n FROM applications WHERE status='pending'"), q("SELECT COUNT(*) n FROM registrations"), q("SELECT COUNT(*) n FROM reports WHERE status='open'")]);
        return json({ users: a.n, communities: b.n, memberships: c.n, pending: d.n, registrations: e.n, reports: f.n }); }
      if (path === "/admin/applications" && m === "GET") { const { results } = await DB.prepare("SELECT a.id,a.about,a.status,a.user_id,u.name,u.email,u.picture FROM applications a JOIN users u ON u.id=a.user_id ORDER BY (a.status='pending') DESC, a.id DESC LIMIT 200").all(); return json({ items: results }); }
      if ((mt = path.match(/^\/admin\/applications\/(\d+)$/)) && m === "POST") { const ok = (await body()).approve === true;
        const a = await DB.prepare("SELECT user_id FROM applications WHERE id=?").bind(+mt[1]).first(); if (!a) return json({ error: "Not found." }, 404);
        await DB.batch([DB.prepare("UPDATE applications SET status=? WHERE id=?").bind(ok ? "approved" : "rejected", +mt[1]), ...(ok ? [DB.prepare("UPDATE users SET role='leader' WHERE id=? AND role='member'").bind(a.user_id)] : [])]); return json({ ok: true }); }
      if (path === "/admin/users" && m === "GET") { const { results } = await DB.prepare("SELECT u.id,u.email,u.name,u.picture,u.role,COALESCE(p.hidden,0) AS hidden FROM users u LEFT JOIN profiles p ON p.user_id=u.id ORDER BY u.id DESC LIMIT 500").all(); return json({ items: results }); }
      if ((mt = path.match(/^\/admin\/users\/(\d+)\/role$/)) && m === "POST") { const b = await body();
        if (!["member", "leader"].includes(b.role)) return json({ error: "Bad role." }, 400);
        await DB.prepare("UPDATE users SET role=? WHERE id=? AND role!='owner'").bind(b.role, +mt[1]).run(); return json({ ok: true }); }
      if (path === "/admin/registrations" && m === "GET") { const { results } = await DB.prepare("SELECT id,full_name,age,email,country,city,social,skills,other_skills,level,interests,projects,reason,created_at FROM registrations ORDER BY id DESC LIMIT 500").all(); return json({ items: results }); }
      const hm = path.match(/^\/admin\/profile\/(\d+)\/hide$/);
      if (hm && m === "POST") { const hb = await body(); await DB.prepare("UPDATE profiles SET hidden=? WHERE user_id=?").bind(hb.hidden ? 1 : 0, +hm[1]).run(); return json({ ok: true }); }
      if (path === "/admin/reports" && m === "GET") { const { results } = await DB.prepare("SELECT r.id,r.kind,r.target_id,r.reason,r.status,r.created_at,u.name,u.email FROM reports r JOIN users u ON u.id=r.user_id ORDER BY (r.status='open') DESC, r.id DESC LIMIT 200").all(); return json({ items: results }); }
      if ((mt = path.match(/^\/admin\/reports\/(\d+)$/)) && m === "POST") { await DB.prepare("UPDATE reports SET status='done' WHERE id=?").bind(+mt[1]).run(); return json({ ok: true }); }
    }
    return json({ error: "Not found." }, 404);
  } catch (e) { return json({ error: "Server error. Please try again." }, 500); }
}
