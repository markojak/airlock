import type { Known, Session, SessionPackage } from "../src/core/api.ts";
import { type Report, VERDICTS } from "../src/core/report.ts";

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  /** The token of the trusted scanner. */
  SCANNER_TOKEN?: string;
}

const MAX_PACKAGES = 5000;
const MAX_BODY = 4 * 1024 * 1024;
/** D1 accepts at most 100 bound values in one statement. */
const CHUNK = 90;

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const json = (data: unknown, status = 200) => Response.json(data, { status });

async function body<T>(req: Request): Promise<T> {
  const text = await req.text();
  if (text.length > MAX_BODY) throw new HttpError(413, "The body is too large.");
  return JSON.parse(text) as T;
}

function checkPackages(value: unknown): SessionPackage[] {
  if (!Array.isArray(value) || value.length > MAX_PACKAGES)
    throw new HttpError(400, "Bad packages.");
  return value.map((p): SessionPackage => {
    const { name, version, integrity, verdict, source, tarball } = p ?? {};
    const ok =
      typeof name === "string" &&
      name.length <= 214 &&
      typeof version === "string" &&
      version.length <= 256 &&
      (integrity === undefined ||
        (typeof integrity === "string" && /^sha\d+-[\w+/=]{20,200}$/.test(integrity))) &&
      (verdict === undefined || VERDICTS.includes(verdict)) &&
      (source === undefined || source === "local" || source === "server") &&
      (tarball === undefined || (typeof tarball === "string" && /^[A-Za-z0-9+/=]*$/.test(tarball)));
    if (!ok) throw new HttpError(400, `Bad package: ${JSON.stringify(p).slice(0, 200)}`);
    return { name, version, integrity, verdict, source, tarball };
  });
}

function checkReport(value: unknown): Report {
  const r = value as Report;
  if (!VERDICTS.includes(r?.verdict) || !Array.isArray(r.packages))
    throw new HttpError(400, "Bad report.");
  return r;
}

async function authorize(req: Request, env: Env) {
  const given = new TextEncoder().encode(req.headers.get("authorization") ?? "");
  const wanted = new TextEncoder().encode(`Bearer ${env.SCANNER_TOKEN ?? ""}`);
  const same =
    given.byteLength === wanted.byteLength && crypto.subtle.timingSafeEqual(given, wanted);
  if (!env.SCANNER_TOKEN || !same) throw new HttpError(401, "Bad token.");
}

const chunks = <T>(list: T[]) =>
  Array.from({ length: Math.ceil(list.length / CHUNK) }, (_, i) =>
    list.slice(i * CHUNK, (i + 1) * CHUNK),
  );

async function lookup(env: Env, integrities: string[]) {
  const verdicts: Record<string, Known> = {};
  for (const part of chunks([...new Set(integrities)])) {
    const sql = `SELECT integrity, verdict, scanned_at FROM verdicts WHERE integrity IN (${part.map(() => "?").join(",")})`;
    const { results } = await env.DB.prepare(sql)
      .bind(...part)
      .all<{ integrity: string; verdict: Known["verdict"]; scanned_at: string }>();
    for (const r of results)
      verdicts[r.integrity] = { verdict: r.verdict, scannedAt: r.scanned_at };
  }
  return verdicts;
}

async function getSession(env: Env, id: string): Promise<Session> {
  const row = await env.DB.prepare("SELECT * FROM sessions WHERE id = ?")
    .bind(id)
    .first<{ id: string; packages: string; report: string | null; created_at: string }>();
  if (!row) throw new HttpError(404, "No such check.");
  return {
    id: row.id,
    packages: JSON.parse(row.packages),
    report: row.report ? JSON.parse(row.report) : null,
    createdAt: row.created_at,
  };
}

async function api(req: Request, env: Env, path: string): Promise<Response> {
  const now = new Date().toISOString();
  const session = /^\/api\/sessions\/([\w-]{36})(\/report)?$/.exec(path);

  if (req.method === "POST" && path === "/api/lookup") {
    const { integrities } = await body<{ integrities: unknown }>(req);
    if (
      !Array.isArray(integrities) ||
      integrities.length > MAX_PACKAGES ||
      !integrities.every((i) => typeof i === "string")
    )
      throw new HttpError(400, "Bad integrities.");
    return json({ verdicts: await lookup(env, integrities) });
  }
  if (req.method === "POST" && path === "/api/sessions") {
    const packages = checkPackages((await body<{ packages: unknown }>(req)).packages);
    const id = crypto.randomUUID();
    // The trusted scanner gets packages from the registry, so it cannot scan a local tarball.
    const queue = packages.filter((p) => p.integrity && !p.tarball && p.source !== "server");
    await env.DB.batch([
      env.DB.prepare("INSERT INTO sessions (id, packages, created_at) VALUES (?, ?, ?)").bind(
        id,
        JSON.stringify(packages),
        now,
      ),
      ...queue.map((p) =>
        env.DB.prepare(
          "INSERT OR IGNORE INTO queue (integrity, name, version, added_at) VALUES (?, ?, ?, ?)",
        ).bind(p.integrity, p.name, p.version, now),
      ),
    ]);
    return json({ id, packages, report: null, createdAt: now } satisfies Session, 201);
  }
  if (req.method === "GET" && session && !session[2])
    return json(await getSession(env, session[1] ?? ""));
  if (req.method === "POST" && session?.[2]) {
    const report = checkReport(await body(req));
    const { meta } = await env.DB.prepare(
      "UPDATE sessions SET report = ? WHERE id = ? AND report IS NULL",
    )
      .bind(JSON.stringify(report), session[1])
      .run();
    if (!meta.changes)
      throw new HttpError(409, "This check already has a report, or it does not exist.");
    return json({ ok: true });
  }
  if (req.method === "GET" && path === "/api/queue") {
    await authorize(req, env);
    const { results } = await env.DB.prepare(
      "SELECT name, version, integrity FROM queue ORDER BY added_at LIMIT 10",
    ).all<SessionPackage>();
    return json({ packages: results });
  }
  if (req.method === "POST" && path === "/api/queue/drop") {
    await authorize(req, env);
    const { integrities } = await body<{ integrities: string[] }>(req);
    await env.DB.batch(
      integrities.map((i) => env.DB.prepare("DELETE FROM queue WHERE integrity = ?").bind(i)),
    );
    return json({ dropped: integrities.length });
  }
  if (req.method === "POST" && path === "/api/verdicts") {
    await authorize(req, env);
    const report = checkReport(await body(req));
    const scanned = report.packages.filter((p) => p.integrity);
    await env.DB.batch(
      scanned.flatMap((p) => [
        env.DB.prepare(
          "INSERT OR REPLACE INTO verdicts (integrity, name, version, verdict, report, scanned_at) VALUES (?, ?, ?, ?, ?, ?)",
        ).bind(
          p.integrity,
          p.name,
          p.version,
          p.verdict,
          JSON.stringify({ ...p, days: report.days }),
          now,
        ),
        env.DB.prepare("DELETE FROM queue WHERE integrity = ?").bind(p.integrity),
      ]),
    );
    return json({ saved: scanned.length });
  }
  throw new HttpError(404, "No such API.");
}

/** The Alpine CDN sends no CORS headers, so the guest in a browser gets its packages through here. */
async function mirror(req: Request, path: string) {
  const headers = new Headers();
  const range = req.headers.get("range");
  if (range) headers.set("range", range);
  const res = await fetch(`https://dl-cdn.alpinelinux.org${path.slice("/mirror".length)}`, {
    headers,
    cf: { cacheEverything: true, cacheTtl: 86400 },
  });
  const out = new Response(res.body, res);
  out.headers.set("access-control-allow-origin", "*");
  return out;
}

export default {
  async fetch(req, env): Promise<Response> {
    const { pathname } = new URL(req.url);
    if (req.method === "GET" && pathname.startsWith("/mirror/alpine/"))
      return mirror(req, pathname);
    if (!pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    try {
      return await api(req, env, pathname);
    } catch (error) {
      const status =
        error instanceof HttpError ? error.status : error instanceof SyntaxError ? 400 : 500;
      return json({ error: error instanceof Error ? error.message : String(error) }, status);
    }
  },
} satisfies ExportedHandler<Env>;
