import type { ExecResult, KernelHandle, NetBackend } from "unkernel";
import { makeBait } from "./bait.ts";
import { PolicyNetwork } from "./network.ts";
import { buildReport, type Report } from "./report.ts";
import { parseTarget, shQuote } from "./target.ts";
import { DUMP_HEADER, parseDump } from "./trace.ts";

export interface DetonateOptions {
  /** `npm:<spec>`, `pypi:<spec>` or `sh:<https url>`. */
  target: string;
  /** Boots a guest that uses `net`. The CLI and the web page each give their own. */
  boot: (net: NetBackend) => Promise<KernelHandle>;
  /** Where allowed traffic goes. */
  upstream: NetBackend;
  /** More hosts the install may reach. "*" allows all. */
  allow?: string[];
  /** Files to put in the guest before the install, by absolute path. */
  files?: Record<string, string | Uint8Array>;
  /** How many days to move the clock before the second import. Default 30. */
  days?: number;
  onStep?: (step: string) => void;
  signal?: AbortSignal;
}

const TRACE_DIR = "/tmp/airlock";
const STRACE = [
  "-f",
  "-ff",
  "-y",
  "-qq",
  "-s",
  "512",
  "-e",
  "trace=execve,openat,renameat,renameat2",
];
const SETUP_TIMEOUT = 10 * 60_000;
const INSTALL_TIMEOUT = 15 * 60_000;
const LOAD_TIMEOUT = 2 * 60_000;

/** Run a target in a new guest with fake secrets, and report what it did. */
export async function detonate(opts: DetonateOptions): Promise<Report> {
  const startedAt = new Date();
  const plan = parseTarget(opts.target);
  const days = opts.days ?? 30;
  const step = opts.onStep ?? (() => {});
  const bait = makeBait();
  const net = new PolicyNetwork(opts.upstream, bait.tokens);
  const signal = (ms: number) =>
    AbortSignal.any([AbortSignal.timeout(ms), ...(opts.signal ? [opts.signal] : [])]);

  step("Starting Linux");
  const vm = await opts.boot(net);
  try {
    const run = async (what: string, cmd: string, input?: string | Uint8Array) => {
      const r = await vm.exec("sh", ["-c", cmd], {
        user: "root",
        input,
        signal: signal(SETUP_TIMEOUT),
      });
      if (r.exitCode !== 0) throw new Error(`${what} failed: ${r.stderr || r.stdout}`);
      return r;
    };
    const traced = async (phase: string, cmd: string, timeout: number): Promise<ExecResult> => {
      net.phase = phase;
      const argv = [...STRACE, "-o", `${TRACE_DIR}/${phase}`, "sh", "-c", cmd];
      const env = { ...bait.env, NPM_CONFIG_USERCONFIG: "/dev/null" };
      try {
        return await vm.exec("strace", argv, { user: "root", env, signal: signal(timeout) });
      } catch (error) {
        opts.signal?.throwIfAborted();
        return { stdout: "", stderr: String(error), exitCode: null, signal: null };
      }
    };

    step("Installing tools");
    await run("Setup", `${plan.setup} && mkdir -p ${TRACE_DIR}`);
    for (const [path, data] of Object.entries({ ...opts.files, ...bait.files })) {
      const q = shQuote(path);
      await run(
        `Writing ${path}`,
        `mkdir -p "$(dirname ${q})" && cat > ${q} && chmod 600 ${q}`,
        data,
      );
    }

    net.allow = new Set([...plan.hosts, ...(opts.allow ?? [])]);
    step(`Installing ${plan.spec}`);
    const install = await traced("install", plan.install, INSTALL_TIMEOUT);
    if (plan.load) {
      step("Importing the package");
      await traced("load", plan.load, LOAD_TIMEOUT);
      step(`Moving the clock ${days} days forward`);
      await run("Clock change", `date -s @$(( $(date +%s) + ${days * 86400} ))`);
      step("Importing the package again");
      await traced("later", plan.load, LOAD_TIMEOUT);
    }

    step("Reading the traces");
    const dump = await run(
      "Trace dump",
      `for f in ${TRACE_DIR}/*; do echo "${DUMP_HEADER} \${f##*/}"; cat "$f"; done`,
    );
    return buildReport({
      target: opts.target,
      plan,
      bait,
      network: net.events,
      trace: parseDump(dump.stdout),
      install: {
        exitCode: install.exitCode,
        output: (install.stdout + install.stderr).slice(-4000),
      },
      days,
      startedAt,
    });
  } finally {
    vm.stop();
  }
}
