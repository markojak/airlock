import type { KernelHandle, NetBackend } from "unkernel";
import { makeBait } from "./bait.ts";
import { cargo, gem, go, shell, vsix } from "./ecosystems/more.ts";
import { npm } from "./ecosystems/npm.ts";
import { pypi } from "./ecosystems/pypi.ts";
import type { Ecosystem, EcosystemName, Item, ScanPackage } from "./ecosystems/types.ts";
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
  shQuote,
  stepEnv,
  TRACE_DIR,
  USER,
} from "./guest.ts";
import { PolicyNetwork } from "./network.ts";
import { buildFindings, type Finding, type PackageReport, type Report, worst } from "./report.ts";
import { ALPINE_CDN } from "./routes.ts";
import { DUMP_HEADER, parseDump, type Trace } from "./trace.ts";

export { nameOf, REGISTRY } from "./ecosystems/npm.ts";
export type { EcosystemName, ScanPackage } from "./ecosystems/types.ts";
export { ALPINE_CDN } from "./routes.ts";
export { shQuote };

export interface ScanOptions {
  packages: ScanPackage[];
  /** Boots a guest that uses `net`, with this much memory. Node.js and the browser each give their own. */
  boot: (net: NetBackend, memoryMiB: number) => Promise<KernelHandle>;
  /**
   * Where allowed traffic goes. It must answer `guestRoutes()` over plain HTTP, and connect to
   * the download hosts.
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

const ECOSYSTEMS: Record<EcosystemName, Ecosystem> = { npm, pypi, sh: shell, go, cargo, gem, vsix };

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

const SETUP_TIMEOUT = 15 * 60_000;
const SCRIPT_SECONDS = 600;
const IMPORT_SECONDS = 20;
const BIN_SECONDS = 20;

interface Found extends Item {
  dir: string;
  ours: Set<string>;
  scriptResult?: StepResult;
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

  // The root file system is in memory. The Go and Rust tool chains need more space.
  const big = opts.packages.some((p) => p.ecosystem === "go" || p.ecosystem === "cargo");
  step("Starting Linux");
  const vm = await opts.boot(net, big ? 3072 : 1024);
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

    const groups = new Map<EcosystemName, ScanPackage[]>();
    for (const p of opts.packages) {
      const name = p.ecosystem ?? "npm";
      groups.set(name, [...(groups.get(name) ?? []), p]);
    }
    const used = [...groups.keys()].map((n) => ECOSYSTEMS[n]);
    const apk = ["strace", "curl", "su-exec", ...new Set(used.flatMap((e) => e.apk))];
    step("Installing tools");
    await sh(
      "Setup",
      [
        "v=$(cut -d. -f1,2 /etc/alpine-release)",
        `printf 'http://${ALPINE_CDN}/alpine/v%s/main\\nhttp://${ALPINE_CDN}/alpine/v%s/community\\n' $v $v > /etc/apk/repositories`,
        `apk add -q ${apk.join(" ")}`,
        ...used.flatMap((e) => (e.setup ? [e.setup] : [])),
        `adduser -D -s /bin/sh -g 'Alex Rivera' ${USER}`,
        "hostname devbox && echo devbox > /etc/hostname",
        `mkdir -p ${TRACE_DIR} ${STEP_DIR} ${ENV_TRAP_DIR} ${LOCAL_DIR} && chmod 700 ${TRACE_DIR} && chmod 1777 ${STEP_DIR}`,
      ].join(" && "),
    );
    await write(RUNNER, RUNNER_SCRIPT, "700");
    await write(PRELOAD, preloadScript(Object.keys(bait.env)));
    for (const [path, data] of Object.entries({ ...HOME_FILES, ...opts.files }))
      await write(path, data);
    for (const [path, data] of Object.entries(bait.files)) await write(path, data, "600");
    await sh("Owner", `chown -R ${USER}:${USER} ${HOME} ${LOCAL_DIR}`);

    const guest = {
      sh,
      write: (path: string, data: string) => write(path, data),
      user: (cmd: string, extra: Record<string, string> = {}) =>
        vm.exec("sh", ["-c", cmd], {
          user: USER,
          env: { HOME, ...extra },
          signal: signal(SETUP_TIMEOUT),
        }),
      watched: Object.keys(bait.env),
      step,
      async project(name: string, files: Record<string, string> = {}) {
        const dir = `${HOME}/projects/${name}`;
        const extra = Object.fromEntries(Object.entries(files).map(([f, d]) => [`${dir}/${f}`, d]));
        for (const [path, data] of Object.entries({ ...projectFiles(dir), ...extra }))
          await write(path, data);
        await sh("Owner", `chown -R ${USER}:${USER} ${shQuote(dir)}`);
        return dir;
      },
    };
    const newFound = (item: Item): Found => ({
      ...item,
      dir: String(found.length),
      ours: new Set(),
    });
    const found: Found[] = [];
    net.allow = new Set([
      ...used.flatMap((e) => e.hosts),
      ...DOWNLOAD_HOSTS,
      ...(opts.allow ?? []),
    ]);
    for (const [name, list] of groups) {
      const eco = ECOSYSTEMS[name];
      let packages = list;
      const resolve = eco.resolve?.(list);
      if (resolve) {
        // Resolving can build source packages, which runs their code. Trace it as one step.
        step(`Resolving ${name} requirements`);
        const item = newFound({
          spec: "resolve",
          ecosystem: name,
          name: `${name} resolve`,
          version: list.map((p) => p.spec).join(" "),
          project: HOME,
          bins: [],
        });
        found.push(item);
        item.scriptResult = await traced(item, "install", resolve.cmd, SCRIPT_SECONDS);
        const text = await vm.exec("cat", [resolve.file], { user: "root" });
        const resolved = text.exitCode === 0 ? resolve.read(text.stdout) : [];
        // Keep the exact requirements, and add what the resolver chose for the others.
        const exact = list.filter((p) => p.spec.includes("==") || p.spec.startsWith("/"));
        packages = [...new Map([...exact, ...resolved].map((p) => [p.spec, p])).values()];
      }
      net.phase = "setup";
      for (const it of await eco.download(guest, packages)) found.push(newFound(it));
    }
    const scanned = found.filter((f) => !f.error && f.spec !== "resolve");

    for (const f of scanned.filter((f) => f.install)) {
      step(`Running the install step of ${f.name}`);
      f.scriptResult = await traced(f, "install", f.install ?? "", SCRIPT_SECONDS);
    }
    const imports = async (phase: string, label: string, extra = {}) => {
      for (const f of scanned.filter((f) => f.load)) {
        step(`${label} ${f.name}`);
        await traced(f, phase, f.load ?? "", IMPORT_SECONDS, extra);
      }
    };
    await imports("load", "Importing");
    for (const f of scanned) {
      for (const [i, bin] of f.bins.entries()) {
        step(`Running the programs of ${f.name}`);
        await traced(f, i ? `bin${i}` : "bin", bin, BIN_SECONDS);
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
        ecosystem: f.ecosystem,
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
      output: "",
    };
  } finally {
    vm.stop();
  }
}
