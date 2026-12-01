import { spawn, spawnSync } from "node:child_process";
import {
  accessSync,
  constants,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { api, type Known, type Session, type SessionPackage, scanInput } from "../core/api.ts";
import { type Verdict, worst } from "../core/report.ts";
import { scanHere } from "../node.ts";
import type { LockedPackage } from "./lockfiles.ts";
import { commandOf, MANAGERS, type ManagerName } from "./managers.ts";

export const HOME = process.env.AIRLOCK_HOME ?? join(homedir(), ".airlock");
export const SHIMS = join(HOME, "bin");
export const SERVER = process.env.AIRLOCK_SERVER ?? "http://localhost:8787";
const CACHE = join(HOME, "verdicts.json");
const OPEN = process.env.CI ? "never" : (process.env.AIRLOCK_OPEN ?? "always");
const BLOCK: Verdict[] = ["malicious", "suspicious"];
const WAIT_MS = 30 * 60_000;

const log = (msg: string) => console.error(`airlock: ${msg}`);

/** The real program, from PATH without the Airlock shims. */
export function findReal(name: string): string {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!dir || resolve(dir) === SHIMS) continue;
    try {
      accessSync(join(dir, name), constants.X_OK);
      return join(dir, name);
    } catch {}
  }
  throw new Error(`cannot find ${name} on PATH`);
}

const runReal = (pm: string, args: string[]) =>
  spawnSync(findReal(pm), args, { stdio: "inherit" }).status ?? 1;

type Cache = Record<string, { name: string; version: string; verdict: Verdict }>;

const readCache = (): Cache => (existsSync(CACHE) ? JSON.parse(readFileSync(CACHE, "utf8")) : {});

function openBrowser(url: string) {
  const opener = { darwin: "open", win32: "explorer" }[process.platform as string] ?? "xdg-open";
  spawn(opener, [url], { stdio: "ignore", detached: true }).unref();
}

async function registryIntegrity(p: LockedPackage) {
  const res = await fetch(`https://registry.npmjs.org/${p.name.replace("/", "%2f")}/${p.version}`);
  return res.ok
    ? (((await res.json()) as { dist?: { integrity?: string } }).dist?.integrity ?? "")
    : "";
}

/** Give each package a verdict: from the local cache, the server, or a new scan. */
export async function check(locked: LockedPackage[]): Promise<{ verdict: Verdict; url?: string }> {
  const cache = readCache();
  const packages: SessionPackage[] = locked.map(({ file, ...p }) => {
    const hit = cache[p.integrity];
    const local = file ? { ...p, tarball: readFileSync(file).toString("base64") } : p;
    return hit ? { ...local, verdict: hit.verdict, source: "local" } : local;
  });
  let session: Session | undefined;
  try {
    const wanted = packages.filter((p) => !p.verdict).map((p) => p.integrity);
    const { verdicts } = await api<{ verdicts: Record<string, Known> }>(SERVER, "/api/lookup", {
      integrities: wanted,
    });
    for (const p of packages) {
      const known = p.integrity ? verdicts[p.integrity] : undefined;
      if (known) Object.assign(p, { verdict: known.verdict, source: "server" });
    }
    session = await api<Session>(SERVER, "/api/sessions", { packages });
  } catch (error) {
    log(
      `The server is not available (${SERVER}). The scan runs here. ${error instanceof Error ? error.message : ""}`,
    );
  }
  const url = session && `${SERVER}/s/${session.id}`;
  const unknown = packages.filter((p) => !p.verdict);
  log(
    `${packages.length} packages. ${packages.length - unknown.length} known. ${unknown.length} to scan.`,
  );
  if (url && (OPEN === "always" || (OPEN === "needed" && unknown.length))) openBrowser(url);

  if (unknown.length) {
    let report = session && OPEN !== "never" ? await waitForReport(session.id, url ?? "") : null;
    if (!report) {
      report = await scanHere({ ...scanInput(unknown), onStep: log });
      if (session) await api(SERVER, `/api/sessions/${session.id}/report`, report).catch(() => {});
    }
    for (const r of report.packages) {
      const p = unknown.find((u) => u.name === r.name && u.version === r.version);
      if (p) p.verdict = r.verdict;
    }
  }

  for (const p of packages) {
    if (p.verdict && p.integrity) {
      cache[p.integrity] = { name: p.name, version: p.version, verdict: p.verdict };
    }
  }
  mkdirSync(dirname(CACHE), { recursive: true });
  writeFileSync(CACHE, JSON.stringify(cache, null, 2));
  for (const p of packages.filter((p) => p.verdict && p.verdict !== "clean")) {
    log(`${p.verdict?.toUpperCase()}  ${p.name}@${p.version}`);
  }
  return { verdict: worst(packages.map((p) => p.verdict ?? "review")), url };
}

async function waitForReport(id: string, url: string) {
  log(`Scanning in your browser: ${url}`);
  const end = Date.now() + WAIT_MS;
  while (Date.now() < end) {
    const s = await api<Session>(SERVER, `/api/sessions/${id}`).catch(() => undefined);
    if (s?.report) return s.report;
    await new Promise((r) => setTimeout(r, 1500));
  }
  log("The browser did not finish the scan. The scan runs here.");
  return null;
}

/** Check the packages that a package manager command will install, then run the command. */
export async function run(pm: ManagerName, args: string[]): Promise<number> {
  const m = MANAGERS[pm];
  const command = commandOf(args);
  if (!m.installs.has(command) || process.env.AIRLOCK_SKIP === "1") return runReal(pm, args);

  const lockPath = resolve(m.lockfile);
  const backup = [lockPath, resolve("package.json")].map((p) => ({
    p,
    data: existsSync(p) ? readFileSync(p) : undefined,
  }));
  const restore = () => {
    for (const { p, data } of backup) data ? writeFileSync(p, data) : rmSync(p, { force: true });
  };
  process.once("SIGINT", () => {
    restore();
    process.exit(130);
  });

  const extra = m.resolve(command, pm === "yarn" && existsSync(".yarnrc.yml"));
  if (extra) {
    log(`${pm} makes the lockfile. No package code runs.`);
    const r = spawnSync(findReal(pm), [...args, ...extra], {
      stdio: ["inherit", "ignore", "inherit"],
    });
    if (r.status !== 0) {
      restore();
      return r.status ?? 1;
    }
  }
  if (!existsSync(lockPath)) return runReal(pm, args);

  const locked = await Promise.all(
    m
      .parse(readFileSync(lockPath, "utf8"))
      .map(async (p) => (p.integrity ? p : { ...p, integrity: await registryIntegrity(p) })),
  );
  const { verdict, url } = await check(locked);
  log(`Verdict: ${verdict.toUpperCase()}${url ? `. Report: ${url}` : ""}`);
  if (BLOCK.includes(verdict) && process.env.AIRLOCK_FORCE !== "1") {
    restore();
    log(`Airlock stopped the ${pm} command. To run it anyway, set AIRLOCK_FORCE=1.`);
    return 1;
  }
  return runReal(pm, args);
}
