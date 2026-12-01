import { type Bait, findTokens } from "./bait.ts";
import type { EcosystemName } from "./ecosystems/types.ts";
import { ENV_TRAP_DIR } from "./guest.ts";
import type { NetEvent } from "./network.ts";
import type { Trace } from "./trace.ts";

export type Severity = "critical" | "high" | "medium" | "info";
export type Verdict = "malicious" | "suspicious" | "review" | "clean";

export interface Finding {
  severity: Severity;
  phase: string;
  title: string;
  detail?: string;
}

export interface PackageReport {
  spec: string;
  ecosystem?: EcosystemName;
  name: string;
  version: string;
  /** The hash of the file that the scan got. */
  integrity?: string;
  /** The hash that the lockfile gave. */
  expected?: string;
  /** Why Airlock could not scan the package. */
  error?: string;
  verdict: Verdict;
  findings: Finding[];
  network: NetEvent[];
  /** The verdict came from a cache, not from this scan. */
  cached?: boolean;
}

export interface Report {
  verdict: Verdict;
  packages: PackageReport[];
  bait: { label: string; where: string }[];
  days: number;
  startedAt: string;
  seconds: number;
  /** Not used. Kept for old reports. */
  output: string;
}

export interface FindingsInput {
  bait: Bait;
  network: NetEvent[];
  trace: Trace;
  /** The step scripts that Airlock ran. A process with one of them in its arguments is not a finding. */
  ours: Set<string>;
  extra?: Finding[];
}

export const VERDICTS: Verdict[] = ["malicious", "suspicious", "review", "clean"];

/** Increase this when a rule changes. Verdicts from older rules are scanned again. */
export const RULES_VERSION = 2;

/** The worst of the verdicts. */
export const worst = (verdicts: Verdict[]): Verdict =>
  VERDICTS.find((v) => verdicts.includes(v)) ?? "clean";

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
const TOOLS = new Set(["su-exec", "strace"]);
const KB = (n: number) => `${Math.max(1, Math.round(n / 1024))} KB`;

export function buildFindings(input: FindingsInput): { verdict: Verdict; findings: Finding[] } {
  const { bait, trace, ours } = input;
  const findings: Finding[] = [...(input.extra ?? [])];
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
  for (const p of trace.procs) {
    const cmd = p.argv.join(" ").replace(/\s+/g, " ");
    argvOf.set(`${p.phase}.${p.pid}`, cmd.length > 160 ? `${cmd.slice(0, 160)}…` : cmd);
    if (TOOLS.has(p.argv[0] ?? "") || p.argv.some((a) => ours.has(a))) continue;
    for (const t of findTokens(cmd, bait.tokens)) {
      add({
        severity: "critical",
        phase: p.phase,
        title: `Put the fake ${t.label} (${t.where}) in a command`,
        detail: cmd,
      });
    }
    const name = p.argv[0]?.split("/").pop() ?? "";
    if (NET_TOOLS.has(name)) {
      add({ severity: "medium", phase: p.phase, title: `Ran ${name}`, detail: cmd });
    } else if ((name === "env" || name === "printenv") && p.argv.length === 1) {
      add({
        severity: "medium",
        phase: p.phase,
        title: "Listed all environment variables",
        detail: cmd,
      });
    } else if (p.phase === "install" && name === "sh" && p.argv[1] === "-c") {
      add({ severity: "info", phase: p.phase, title: "Ran an install script", detail: p.argv[2] });
    }
  }

  for (const f of trace.files) {
    const by = commandOf(f.phase, f.pid);
    if (f.path.startsWith(`${ENV_TRAP_DIR}/`)) {
      const where = `$${f.path.slice(ENV_TRAP_DIR.length + 1)}`;
      if (bait.env[where.slice(1)] !== undefined) {
        add({
          severity: "high",
          phase: f.phase,
          title: `Read the fake ${labelOf(where)} (${where})`,
          detail: by,
        });
      }
      continue;
    }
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
    if (e.allowed && e.kind === "tcp" && e.received && e.host !== "registry.npmjs.org") {
      add({
        severity: "info",
        phase: e.phase,
        title: `Downloaded ${KB(e.received)} from ${e.host}`,
      });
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
  return { verdict, findings };
}

export function phaseName(phase: string, days: number) {
  if (phase === "download") return "during download";
  if (phase === "install") return "in an install script";
  if (phase === "load") return "on import";
  if (phase.startsWith("bin")) return "when its program ran";
  return `on import, ${days} days later, as in CI`;
}

export function formatReport(r: Report): string {
  const lines = [`Verdict: ${r.verdict.toUpperCase()} (${r.packages.length} packages)`];
  for (const p of r.packages) {
    const from = p.cached ? " (from cache)" : "";
    lines.push("", `${p.name}@${p.version}  ${p.verdict.toUpperCase()}${from}`);
    for (const f of p.findings) {
      lines.push(
        `  ${f.severity.toUpperCase().padEnd(9)}${f.title} (${phaseName(f.phase, r.days)})`,
      );
      if (f.detail) lines.push(`           ${f.detail}`);
    }
  }
  lines.push("", `Time: ${r.seconds} s.`);
  return lines.join("\n");
}
