import type { KernelHandle, NetBackend } from "unkernel";
import { makeBait } from "./bait.ts";
import {
  CI_ENV,
  ENV_TRAP_DIR,
  HOME,
  HOME_FILES,
  LOCAL_DIR,
  PRELOAD,
  preloadScript,
  projectFiles,
  RUNNER,
  RUNNER_SCRIPT,
  STEP_DIR,
  stepEnv,
  TRACE_DIR,
  USER,
} from "./guest.ts";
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
  /**
   * Where allowed traffic goes. It must answer plain HTTP to the npm registry and the Alpine
   * CDN, and connect to the download hosts.
   */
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
/**
 * Hosts that install scripts often download from. Package code may reach them, so that a
 * downloaded program runs in the scan and not first on the computer of the user.
 */
export const DOWNLOAD_HOSTS = [
  "github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "raw.githubusercontent.com",
  "nodejs.org",
];

const SETUP = [
  "v=$(cut -d. -f1,2 /etc/alpine-release)",
  `printf 'http://${ALPINE_CDN}/alpine/v%s/main\\nhttp://${ALPINE_CDN}/alpine/v%s/community\\n' $v $v > /etc/apk/repositories`,
  "apk add -q nodejs nodejs-dev npm strace curl python3 su-exec",
  `npm config set registry http://${REGISTRY}/ --location=global`,
  `adduser -D -s /bin/sh -g 'Alex Rivera' ${USER}`,
  "hostname devbox && echo devbox > /etc/hostname",
  `mkdir -p ${TRACE_DIR} ${STEP_DIR} ${ENV_TRAP_DIR} && chmod 700 ${TRACE_DIR} && chmod 1777 ${STEP_DIR}`,
].join(" && ");
const NPM_FLAGS = "--no-audit --no-fund --force";
const SETUP_TIMEOUT = 15 * 60_000;
const SCRIPT_SECONDS = 600;
const IMPORT_SECONDS = 20;
const BIN_SECONDS = 20;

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
  bin?: Record<string, string>;
}

interface Found extends ScanPackage {
  dir: string;
  project: string;
  name: string;
  version: string;
  got?: string;
  scripts: boolean;
  bins: string[];
  error?: string;
  scriptResult?: StepResult;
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
    bins: Object.keys(e.bin ?? {}),
  };
}

/** The result of one traced step: the exit code ("timeout" when it did not stop), and its output. */
interface StepResult {
  exit: string;
  output: string;
}

/** A finding for the result of the install scripts, or undefined when they passed. */
function scriptFinding(result: StepResult | undefined): Finding | undefined {
  if (!result || result.exit === "0") return undefined;
  const output = result.output.trim().split("\n").slice(-6).join("\n").slice(-600);
  if (result.exit === "timeout") {
    return {
      severity: "medium",
      phase: "install",
      title: `The install script did not stop in ${SCRIPT_SECONDS} s`,
    };
  }
  if (/gyp ERR!|not found: make|g\+\+|cc: not found/.test(result.output)) {
    return {
      severity: "info",
      phase: "install",
      title: "Airlock cannot compile native code, thus the build stopped",
      detail: output,
    };
  }
  return {
    severity: "medium",
    phase: "install",
    title: "The install script failed in Airlock",
    detail: `Exit code ${result.exit}. ${output}`.trim(),
  };
}

/** Scan npm packages in a new guest with fake secrets, and report what each one did. */
export async function scan(opts: ScanOptions): Promise<Report> {
  const startedAt = new Date();
  const days = opts.days ?? 30;
  const step = opts.onStep ?? (() => {});
  const bait = makeBait(HOME);
  const net = new PolicyNetwork(opts.upstream, bait.tokens);
  const env = stepEnv(bait.env);
  const signal = (ms: number) =>
    AbortSignal.any([AbortSignal.timeout(ms), ...(opts.signal ? [opts.signal] : [])]);

  step("Starting Linux");
  const vm = await opts.boot(net);
  try {
    const sh = async (what: string, cmd: string, input?: string | Uint8Array, user = "root") => {
      const r = await vm.exec("sh", ["-c", cmd], { user, input, signal: signal(SETUP_TIMEOUT) });
      if (r.exitCode !== 0)
        throw new Error(`${what} failed: ${(r.stderr || r.stdout).slice(-2000)}`);
      return r;
    };
    const write = (path: string, data: string | Uint8Array, mode = "644") => {
      const q = shQuote(path);
      return sh(
        `Writing ${path}`,
        `mkdir -p "$(dirname ${q})" && cat > ${q} && chmod ${mode} ${q}`,
        data,
      );
    };
    /** Run one traced step as the user, and give its output with the exit code on the last line. */
    const traced = async (
      f: Found,
      phase: string,
      cmd: string,
      seconds: number,
      extra = {},
    ): Promise<StepResult> => {
      net.phase = `${f.dir}/${phase}`;
      const id = `${f.dir}-${phase}`;
      const script = `${STEP_DIR}/${id}.sh`;
      f.ours.add(script);
      await write(
        script,
        `cd ${shQuote(f.project)} || exit 1\n${cmd}\necho $? > ${STEP_DIR}/${id}.exit\n`,
      );
      await sh("Trace folder", `mkdir -p ${TRACE_DIR}/${f.dir}`);
      const args = [
        RUNNER,
        `${TRACE_DIR}/${f.dir}/${phase}`,
        script,
        `${STEP_DIR}/${id}.exit`,
        String(seconds),
      ];
      try {
        const r = await vm.exec("sh", args, {
          user: "root",
          env: { ...env, ...extra },
          signal: signal((seconds + 30) * 1000),
        });
        const lines = r.stdout.trimEnd().split("\n");
        const exit = lines.pop() ?? "timeout";
        return { exit, output: `${lines.join("\n")}\n${r.stderr}` };
      } catch (error) {
        opts.signal?.throwIfAborted();
        return { exit: "timeout", output: String(error) };
      } finally {
        net.phase = "idle";
      }
    };

    step("Installing tools");
    await sh("Setup", SETUP);
    await write(RUNNER, RUNNER_SCRIPT, "700");
    await write(PRELOAD, preloadScript(Object.keys(bait.env)));
    const rounds_ = rounds(opts.packages);
    const projects = rounds_.map((_, r) => `${HOME}/projects/app${r ? `-${r}` : ""}`);
    const homeFiles: Record<string, string> = Object.assign(
      {},
      HOME_FILES,
      ...projects.map(projectFiles),
    );
    for (const [path, data] of Object.entries({ ...homeFiles, ...opts.files }))
      await write(path, data);
    for (const [path, data] of Object.entries(bait.files)) await write(path, data, "600");
    await sh("Owner", `mkdir -p ${LOCAL_DIR} && chown -R ${USER}:${USER} ${HOME} ${LOCAL_DIR}`);

    const found: Found[] = [];
    let output = "";
    for (const [r, list] of rounds_.entries()) {
      const project = projects[r] ?? "";
      const install = (specs: string) =>
        vm.exec(
          "sh",
          ["-c", `cd ${shQuote(project)} && npm install --ignore-scripts ${NPM_FLAGS} ${specs}`],
          {
            user: USER,
            env: { HOME, NPM_CONFIG_USERCONFIG: "/dev/null" },
            signal: signal(SETUP_TIMEOUT),
          },
        );
      step(`Downloading ${list.length} package${list.length === 1 ? "" : "s"} without scripts`);
      net.phase = "setup";
      const all = await install(list.map((p) => shQuote(p.spec)).join(" "));
      output += all.stdout + all.stderr;
      const failed = new Map<string, string>();
      if (all.exitCode !== 0) {
        // One bad package stops the whole install. Try each package alone.
        for (const p of list) {
          const one = await install(shQuote(p.spec));
          if (one.exitCode !== 0)
            failed.set(p.spec, (one.stderr || one.stdout).trim().split("\n").slice(-3).join("\n"));
        }
      }
      const lockText = await vm.exec("cat", [`${project}/package-lock.json`], { user: "root" });
      const lock = lockText.exitCode === 0 ? JSON.parse(lockText.stdout) : {};
      for (const p of list) {
        const entry = failed.has(p.spec) ? undefined : findEntry(lock, p.spec);
        const name = entry?.name ?? nameOf(p.spec) ?? p.spec;
        found.push({
          ...p,
          name,
          version: entry?.version ?? p.spec.slice(name.length + 1),
          got: entry?.got,
          scripts: entry?.scripts ?? false,
          bins: entry?.bins ?? [],
          error: entry ? undefined : (failed.get(p.spec) ?? "npm did not install the package."),
          dir: String(found.length),
          project,
          ours: new Set(),
        });
      }
    }
    const scanned = found.filter((f) => !f.error);
    const gyp = await vm.exec(
      "sh",
      [
        "-c",
        scanned
          .map(
            (f) =>
              `[ -f ${shQuote(`${f.project}/node_modules/${f.name}/binding.gyp`)} ] && echo ${f.dir}`,
          )
          .join("; ") || "true",
      ],
      { user: "root" },
    );
    for (const dir of gyp.stdout.split("\n").filter(Boolean)) {
      const f = found.find((x) => x.dir === dir);
      if (f) f.scripts = true;
    }
    net.allow = new Set([REGISTRY, ...DOWNLOAD_HOSTS, ...(opts.allow ?? [])]);

    for (const f of scanned.filter((f) => f.scripts)) {
      step(`Running the install scripts of ${f.name}`);
      const cmd = `npm rebuild --foreground-scripts --dangerously-allow-all-scripts ${shQuote(f.name)}`;
      f.scriptResult = await traced(f, "install", cmd, SCRIPT_SECONDS);
    }
    const imports = async (phase: string, label: string, extra = {}) => {
      for (const f of scanned) {
        step(`${label} ${f.name}`);
        const code = `await import(${JSON.stringify(f.name)})`;
        await traced(
          f,
          phase,
          `node --input-type=module -e ${shQuote(code)}`,
          IMPORT_SECONDS,
          extra,
        );
      }
    };
    await imports("load", "Importing");
    for (const f of scanned) {
      for (const bin of f.bins) {
        step(`Running ${bin} --version`);
        await traced(f, "bin", `./node_modules/.bin/${shQuote(bin)} --version`, BIN_SECONDS);
      }
    }
    step(`Moving the clock ${days} days forward`);
    await sh("Clock change", `date -s @$(( $(date +%s) + ${days * 86400} ))`);
    await imports("later", "Importing again, as in CI:", CI_ENV);

    step("Reading the traces");
    const dump = await sh(
      "Trace dump",
      `cd ${TRACE_DIR} && for f in */*; do [ -f "$f" ] && echo "${DUMP_HEADER} $f" && cat "$f"; done; true`,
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
      const extra: Finding[] = [];
      if (f.error) {
        extra.push({
          severity: "medium",
          phase: "download",
          title: "Airlock could not scan this package",
          detail: f.error,
        });
      } else if (f.integrity && f.integrity !== f.got) {
        extra.push({
          severity: "critical",
          phase: "download",
          title: "The registry sent a file with a different hash",
          detail: `Expected ${f.integrity}. Got ${f.got}.`,
        });
      }
      const script = scriptFinding(f.scriptResult);
      if (script) extra.push(script);
      return {
        spec: f.spec,
        name: f.name,
        version: f.version,
        integrity: f.got,
        expected: f.integrity,
        ...(f.error && { error: f.error }),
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
