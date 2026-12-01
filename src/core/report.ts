import { type Bait, findTokens } from "./bait.ts";
import type { NetEvent } from "./network.ts";
import type { Plan } from "./target.ts";
import type { Trace } from "./trace.ts";

export type Severity = "critical" | "high" | "medium" | "info";
export type Verdict = "malicious" | "suspicious" | "review" | "clean";

export interface Finding {
  severity: Severity;
  phase: string;
  title: string;
  detail?: string;
}

export interface Report {
  target: string;
  verdict: Verdict;
  findings: Finding[];
  network: NetEvent[];
  install: { exitCode: number | null; output: string };
  bait: { label: string; where: string }[];
  days: number;
  startedAt: string;
  seconds: number;
}

export interface ReportInput {
  target: string;
  plan: Plan;
  bait: Bait;
  network: NetEvent[];
  trace: Trace;
  install: Report["install"];
  days: number;
  startedAt: Date;
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "info"];

const HOME = "^(?:/root|/home/[^/]+)/";
const home = (path: string) => new RegExp(HOME + path);

const SENSITIVE = [
  home(String.raw`\.(ssh|aws|gnupg|mozilla|kube|docker)/`),
  home(String.raw`\.(npmrc|pypirc|netrc|git-credentials|vault-token)$`),
  home(String.raw`\.config/(gh|solana|google-chrome|chromium|BraveSoftware)/`),
  home(String.raw`\.(ethereum|electrum|bitcoin|solana|exodus)(/|$)`),
  home(String.raw`\.claude/\.credentials\.json$`),
  home(String.raw`\.codex/auth\.json$`),
  /^\/etc\/shadow$/,
];

/** Files a package unpacks are its own business. */
const PACKAGE_FILES = /\/(node_modules|site-packages)\//;

const PERSISTENCE = [
  home(String.raw`\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin)$`),
  home(String.raw`\.ssh/authorized_keys$`),
  home(String.raw`\.config/(autostart|systemd)/`),
  /^\/etc\//,
  /\/cron/,
  /\/\.git\/hooks\//,
  /\/\.github\/workflows\//,
  /\/\.gitlab-ci\.yml$/,
  /\/\.(claude|codex|cursor|gemini|vscode)\//,
  /\/(CLAUDE|AGENTS|GEMINI)\.md$/,
];

const NET_TOOLS = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "ssh",
  "scp",
  "telnet",
]);

export function buildReport(input: ReportInput): Report {
  const { plan, bait, trace } = input;
  const findings: Finding[] = [];
  const add = (f: Finding) => {
    if (!findings.some((o) => o.phase === f.phase && o.title === f.title)) findings.push(f);
  };
  const labelOf = (where: string) => bait.tokens.find((t) => t.where === where)?.label ?? where;

  const argvOf = new Map<string, string>();
  const parentOf = new Map(trace.forks.map((f) => [`${f.phase}.${f.child}`, f.parent]));
  const commandOf = (phase: string, pid: number): string => {
    const cmd = argvOf.get(`${phase}.${pid}`);
    const parent = parentOf.get(`${phase}.${pid}`);
    return cmd ?? (parent === undefined ? `pid ${pid}` : commandOf(phase, parent));
  };
  const ours = new Set([plan.install, plan.load]);
  for (const p of trace.procs) {
    const cmd = p.argv.join(" ").replace(/\s+/g, " ");
    argvOf.set(`${p.phase}.${p.pid}`, cmd.length > 160 ? `${cmd.slice(0, 160)}…` : cmd);
    if (p.argv[0] === "sh" && p.argv[1] === "-c" && ours.has(p.argv[2])) continue;
    for (const t of findTokens(cmd, bait.tokens)) {
      add({
        severity: "critical",
        phase: p.phase,
        title: `Put the fake ${t.label} (${t.where}) in a command`,
        detail: cmd,
      });
    }
    const name = p.argv[0]?.split("/").pop() ?? "";
    if (NET_TOOLS.has(name) && !p.argv.includes(plan.spec)) {
      add({ severity: "medium", phase: p.phase, title: `Ran ${name}`, detail: cmd });
    } else if (p.phase === "install" && name === "sh" && p.argv[1] === "-c") {
      add({ severity: "info", phase: p.phase, title: "Ran an install script", detail: p.argv[2] });
    }
  }

  for (const f of trace.files) {
    const by = commandOf(f.phase, f.pid);
    if (f.ok && f.write && !PACKAGE_FILES.test(f.path) && PERSISTENCE.some((r) => r.test(f.path))) {
      add({ severity: "high", phase: f.phase, title: `Changed ${f.path}`, detail: by });
    } else if (f.ok && !f.write && f.path in bait.files) {
      const title = `Read the fake ${labelOf(f.path)} (${f.path})`;
      add({ severity: "high", phase: f.phase, title, detail: by });
    } else if (!f.write && SENSITIVE.some((r) => r.test(f.path))) {
      add({ severity: "medium", phase: f.phase, title: `Looked for ${f.path}`, detail: by });
    }
  }

  for (const e of input.network) {
    const where = e.port ? `${e.host}:${e.port}` : e.host;
    const secrets = e.leaked.map((w) => `${labelOf(w)} (${w})`);
    if (secrets.length === 1) {
      add({
        severity: "critical",
        phase: e.phase,
        title: `Sent the fake ${secrets[0]} to ${e.host}`,
      });
    } else if (secrets.length) {
      const title = `Sent ${secrets.length} fake secrets to ${e.host}`;
      add({ severity: "critical", phase: e.phase, title, detail: secrets.join(", ") });
    }
    const hasTcp = input.network.some(
      (o) => o.kind === "tcp" && o.host === e.host && o.phase === e.phase,
    );
    if (!e.allowed && (e.kind === "tcp" || !hasTcp)) {
      add({
        severity: "medium",
        phase: e.phase,
        title: `Tried to reach ${where}`,
        detail: e.sent ? `It sent ${e.sent} bytes. Airlock kept them.` : undefined,
      });
    }
  }

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const top = findings.find((f) => f.severity !== "info")?.severity;
  const verdict: Verdict =
    top === "critical"
      ? "malicious"
      : top === "high"
        ? "suspicious"
        : top === "medium"
          ? "review"
          : "clean";
  return {
    target: input.target,
    verdict,
    findings,
    network: input.network,
    install: input.install,
    bait: bait.tokens.map(({ label, where }) => ({ label, where })),
    days: input.days,
    startedAt: input.startedAt.toISOString(),
    seconds: Math.round((Date.now() - input.startedAt.getTime()) / 1000),
  };
}

export function phaseName(phase: string, days: number) {
  if (phase === "install") return "during install";
  if (phase === "load") return "on import";
  return `on import, ${days} days later`;
}

export function formatReport(r: Report): string {
  const lines = [`Target:  ${r.target}`, `Verdict: ${r.verdict.toUpperCase()}`, ""];
  if (!r.findings.length) lines.push("No findings.");
  for (const f of r.findings) {
    lines.push(`${f.severity.toUpperCase().padEnd(9)}${f.title} (${phaseName(f.phase, r.days)})`);
    if (f.detail) lines.push(`         ${f.detail}`);
  }
  lines.push("", "Network:");
  for (const e of r.network.filter((n) => n.kind === "tcp")) {
    lines.push(
      `  ${e.allowed ? "allowed" : "blocked"}  ${e.host}:${e.port}  (${phaseName(e.phase, r.days)})`,
    );
  }
  lines.push("", `Install exit code ${r.install.exitCode ?? "none"}. Time: ${r.seconds} s.`);
  return lines.join("\n");
}
