const enc = new TextEncoder();
async function hash(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequest({ request: req, env }) {
  const allowed = env.ALLOWED_ORIGIN || "*";
  const cors = {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
  const json = (obj, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { ...cors, "Content-Type": "application/json" } });

  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  if (req.method !== "POST") return json({ error: "Not found." }, 404);

  const origin = req.headers.get("Origin");
  if (allowed !== "*" && origin && origin !== allowed) return json({ error: "Request not allowed." }, 403);

  let d;
  try {
    const raw = await req.text();
    if (raw.length > 8000) return json({ error: "Your answers are too long." }, 413);
    d = JSON.parse(raw);
  } catch { return json({ error: "Invalid request." }, 400); }

  if (d.website) return json({ ok: true });

  const s = (v, max) => String(v ?? "").trim().slice(0, max);
  const row = {
    name: s(d.fullName, 80), age: Number(d.age), email: s(d.email, 120).toLowerCase(),
    country: s(d.country, 60), city: s(d.city, 80), social: s(d.social, 200),
    skills: s(d.skills, 300), other: s(d.otherSkills, 150), level: s(d.level, 60),
    interests: s(d.interests, 200), projects: s(d.projects, 1000), reason: s(d.reason, 1000),
  };

  if (!row.name || !row.country || !row.reason || !row.level) return json({ error: "Please fill in all required fields." }, 400);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(row.email)) return json({ error: "Enter a valid email address." }, 400);
  if (!Number.isInteger(row.age) || row.age < 13 || row.age > 19) return json({ error: "Age must be between 13 and 19." }, 400);
  if (!row.skills && !row.other) return json({ error: "Please add at least one skill." }, 400);

  const ipHash = await hash((req.headers.get("CF-Connecting-IP") || "unknown") + (env.SALT || "gtb"));
  try {
    const { c } = await env.DB.prepare(
      "SELECT COUNT(*) AS c FROM registrations WHERE ip_hash = ? AND created_at > datetime('now','-1 hour')"
    ).bind(ipHash).first();
    if (c >= 5) return json({ error: "Too many attempts. Please try again later." }, 429);

    await env.DB.prepare(
      `INSERT INTO registrations (full_name, age, email, country, city, social, skills, other_skills, level, interests, projects, reason, ip_hash)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`
    ).bind(row.name, row.age, row.email, row.country, row.city, row.social, row.skills, row.other, row.level, row.interests, row.projects, row.reason, ipHash).run();
  } catch (e) {
    if (String(e).includes("UNIQUE")) return json({ error: "This email is already registered." }, 409);
    return json({ error: "Could not save your registration. Please try again." }, 500);
  }
  let stats = null;
  try {
    const t = await env.DB.prepare("SELECT COUNT(*) AS total, COUNT(DISTINCT country) AS countries FROM registrations").first();
    const { results } = await env.DB.prepare("SELECT level, COUNT(*) AS n FROM registrations GROUP BY level").all();
    stats = { total: t.total, countries: t.countries, levels: Object.fromEntries(results.map(x => [x.level, x.n])) };
  } catch {}
  return json({ ok: true, stats });
}
