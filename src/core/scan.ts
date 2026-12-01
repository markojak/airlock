import type { ExecResult, KernelHandle, NetBackend } from "unkernel";
import { makeBait } from "./bait.ts";
import { PolicyNetwork } from "./network.ts";
import { buildFindings, type Finding, type PackageReport, type Report, worst } from "./report.ts";
import { DUMP_HEADER, parseDump, type Trace } from "./trace.ts";

/** A package to scan: `name@version`, or the path of a tarball in the guest. */
export interface ScanPackage {
  spec: string;
  /** The hash from the lockfile. The scan fails the package if the registry sends other bytes. */
  integrity?: string;
}

export interface ScanOptions {
  packages: ScanPackage[];
  /** Boots a guest that uses `net`. Node.js and the browser each give their own. */
  boot: (net: NetBackend) => Promise<KernelHandle>;
  /** Where allowed traffic goes. It must answer plain HTTP to the npm registry and the Alpine CDN. */
  upstream: NetBackend;
  /** More hosts that package code may reach. "*" allows all. */
  allow?: string[];
  /** Files to put in the guest before the scan, by absolute path. */
  files?: Record<string, string | Uint8Array>;
  /** How many days to move the clock before the second import. Default 30. */
  days?: number;
  onStep?: (step: string) => void;
  signal?: AbortSignal;
}

export const REGISTRY = "registry.npmjs.org";
export const ALPINE_CDN = "dl-cdn.alpinelinux.org";

const TRACE_DIR = "/tmp/airlock";
const STRACE = ["-f", "-ff", "-y", "-qq", "-s", "512"];
const STRACE_CALLS = "trace=execve,openat,renameat,renameat2,clone,clone3,fork,vfork";
const SETUP = [
  "v=$(cut -d. -f1,2 /etc/alpine-release)",
  `printf 'http://${ALPINE_CDN}/alpine/v%s/main\\nhttp://${ALPINE_CDN}/alpine/v%s/community\\n' $v $v > /etc/apk/repositories`,
  "apk add -q nodejs npm strace curl",
  `npm config set registry http://${REGISTRY}/ --location=global`,
  `mkdir -p ${TRACE_DIR}`,
].join(" && ");
const NPM_FLAGS = "--no-audit --no-fund";
const SETUP_TIMEOUT = 15 * 60_000;
const SCRIPT_TIMEOUT = 10 * 60_000;
const IMPORT_TIMEOUT = 2 * 60_000;

export const shQuote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;

const isFile = (spec: string) => spec.startsWith("/") || spec.startsWith(".");

/** The package name in `name@version`, or undefined for a file. */
export function nameOf(spec: string): string | undefined {
  if (isFile(spec)) return undefined;
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(0, at) : spec;
}

interface LockEntry {
  version?: string;
  resolved?: string;
  integrity?: string;
  hasInstallScript?: boolean;
}

interface Found extends ScanPackage {
  dir: string;
  project: string;
  name: string;
  version: string;
  got?: string;
  scripts: boolean;
  ours: Set<string>;
}

/** Put the packages in groups where each name occurs one time, because one project holds one version of a name. */
function rounds(packages: ScanPackage[]) {
  const out: ScanPackage[][] = [];
  for (const p of packages) {
    const name = nameOf(p.spec);
    const round = out.find((r) => !name || !r.some((q) => nameOf(q.spec) === name));
    if (round) round.push(p);
    else out.push([p]);
  }
  return out;
}

function findEntry(lock: { packages?: Record<string, LockEntry> }, spec: string) {
  const entries = Object.entries(lock.packages ?? {});
  const name = nameOf(spec);
  const base = spec.split("/").pop() ?? "";
  const hit = name
    ? entries.find(([key]) => key === `node_modules/${name}`)
    : entries.find(([key, e]) => key.startsWith("node_modules/") && e.resolved?.endsWith(base));
  if (!hit) return undefined;
  const [key, e] = hit;
  return {
    name: key.slice(key.lastIndexOf("node_modules/") + 13),
    version: e.version ?? "",
    got: e.integrity,
    scripts: Boolean(e.hasInstallScript),
  };
}

/** Scan npm packages in a new guest with fake secrets, and report what each one did. */
export async function scan(opts: ScanOptions): Promise<Report> {
  const startedAt = new Date();
  const days = opts.days ?? 30;
  const step = opts.onStep ?? (() => {});
  const bait = makeBait();
  const net = new PolicyNetwork(opts.upstream, bait.tokens);
  const signal = (ms: number) =>
    AbortSignal.any([AbortSignal.timeout(ms), ...(opts.signal ? [opts.signal] : [])]);

  step("Starting Linux");
  const vm = await opts.boot(net);
  try {
    const sh = async (what: string, cmd: string, input?: string | Uint8Array) => {
      const r = await vm.exec("sh", ["-c", cmd], {
        user: "root",
        input,
        signal: signal(SETUP_TIMEOUT),
      });
      if (r.exitCode !== 0) throw new Error(`${what} failed: ${r.stderr || r.stdout}`);
      return r;
    };
    const traced = async (f: Found, phase: string, cmd: string, timeout: number) => {
      net.phase = `${f.dir}/${phase}`;
      f.ours.add(cmd);
      const out = `${TRACE_DIR}/${f.dir}/${phase}`;
      const argv = [...STRACE, "-e", STRACE_CALLS, "-o", out, "sh", "-c", cmd];
      const env = { ...bait.env, NPM_CONFIG_USERCONFIG: "/dev/null" };
      try {
        await vm.exec("mkdir", ["-p", `${TRACE_DIR}/${f.dir}`], { user: "root" });
        return await vm.exec("strace", argv, { user: "root", env, signal: signal(timeout) });
      } catch (error) {
        opts.signal?.throwIfAborted();
        return { stdout: "", stderr: String(error), exitCode: null, signal: null } as ExecResult;
      }
    };

    step("Installing tools");
    await sh("Setup", SETUP);
    for (const [path, data] of Object.entries({ ...opts.files, ...bait.files })) {
      const q = shQuote(path);
      await sh(
        `Writing ${path}`,
        `mkdir -p "$(dirname ${q})" && cat > ${q} && chmod 600 ${q}`,
        data,
      );
    }

    const found: Found[] = [];
    let output = "";
    for (const [r, list] of rounds(opts.packages).entries()) {
      const project = `/root/project-${r}`;
      const specs = list.map((p) => shQuote(p.spec)).join(" ");
      step(`Downloading ${list.length} package${list.length === 1 ? "" : "s"} without scripts`);
      net.phase = "setup";
      const res = await sh(
        "Download",
        `mkdir -p ${project} && cd ${project} && echo '{"name":"airlock-probe","private":true}' > package.json && npm install --ignore-scripts ${NPM_FLAGS} ${specs}`,
      );
      output += res.stdout + res.stderr;
      const lock = JSON.parse((await sh("Lockfile", `cat ${project}/package-lock.json`)).stdout);
      for (const p of list) {
        const entry = findEntry(lock, p.spec);
        if (!entry) throw new Error(`npm did not install ${p.spec}`);
        found.push({ ...p, ...entry, dir: String(found.length), project, ours: new Set() });
      }
    }
    net.allow = new Set([REGISTRY, ...(opts.allow ?? [])]);

    for (const f of found.filter((f) => f.scripts)) {
      step(`Running the install scripts of ${f.name}`);
      const cmd = `cd ${f.project} && npm rebuild --foreground-scripts --dangerously-allow-all-scripts ${shQuote(f.name)}`;
      await traced(f, "install", cmd, SCRIPT_TIMEOUT);
    }
    const imports = async (phase: string, again = "") => {
      for (const f of found) {
        step(`Importing ${f.name}${again}`);
        const code = `await import(${JSON.stringify(f.name)})`;
        await traced(
          f,
          phase,
          `cd ${f.project} && node --input-type=module -e ${shQuote(code)}`,
          IMPORT_TIMEOUT,
        );
      }
    };
    await imports("load");
    step(`Moving the clock ${days} days forward`);
    await sh("Clock change", `date -s @$(( $(date +%s) + ${days * 86400} ))`);
    await imports("later", " again");

    step("Reading the traces");
    const dump = await sh(
      "Trace dump",
      `cd ${TRACE_DIR} && for f in */*; do echo "${DUMP_HEADER} $f"; cat "$f"; done`,
    );
    const trace = parseDump(dump.stdout);
    const packages = found.map((f): PackageReport => {
      const prefix = `${f.dir}/`;
      const mine = <T extends { phase: string }>(list: T[]) =>
        list
          .filter((e) => e.phase.startsWith(prefix))
          .map((e) => ({ ...e, phase: e.phase.slice(prefix.length) }));
      const own: Trace = {
        procs: mine(trace.procs),
        files: mine(trace.files),
        forks: mine(trace.forks),
      };
      const network = mine(net.events);
      const extra: Finding[] =
        f.integrity && f.integrity !== f.got
          ? [
              {
                severity: "critical",
                phase: "download",
                title: "The registry sent a file with a different hash",
                detail: `Expected ${f.integrity}. Got ${f.got}.`,
              },
            ]
          : [];
      return {
        spec: f.spec,
        name: f.name,
        version: f.version,
        integrity: f.got,
        ...buildFindings({ bait, network, trace: own, ours: f.ours, extra }),
        network,
      };
    });
    return {
      verdict: worst(packages.map((p) => p.verdict)),
      packages,
      bait: bait.tokens.map(({ label, where }) => ({ label, where })),
      days,
      startedAt: startedAt.toISOString(),
      seconds: Math.round((Date.now() - startedAt.getTime()) / 1000),
      output: output.slice(-4000),
    };
  } finally {
    vm.stop();
  }
}
