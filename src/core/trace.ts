export interface ProcEvent {
  phase: string;
  pid: number;
  argv: string[];
}

export interface FileEvent {
  phase: string;
  pid: number;
  path: string;
  write: boolean;
  ok: boolean;
}

/** A new process or thread, from clone, fork or vfork. */
export interface ForkEvent {
  phase: string;
  parent: number;
  child: number;
}

export interface Trace {
  procs: ProcEvent[];
  files: FileEvent[];
  forks: ForkEvent[];
}

/** The line that starts each trace file in the dump: `@@airlock <phase>.<pid>`. */
export const DUMP_HEADER = "@@airlock";

const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", v: "\v", f: "\f" };
const WRITE_FLAGS = /O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND/;

const unquote = (s: string) =>
  s.replace(/\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)/g, (_, e: string) => {
    if (e[0] === "x") return String.fromCharCode(Number.parseInt(e.slice(1), 16));
    if (/^[0-7]/.test(e)) return String.fromCharCode(Number.parseInt(e, 8));
    return ESCAPES[e] ?? e;
  });

function resolve(dir: string | undefined, path: string) {
  const parts: string[] = [];
  for (const part of (path.startsWith("/") || !dir ? path : `${dir}/${path}`).split("/")) {
    if (part === "..") parts.pop();
    else if (part && part !== ".") parts.push(part);
  }
  return `/${parts.join("/")}`;
}

/**
 * Parse the output of `strace -ff -y -qq -e trace=execve,openat,renameat,renameat2,clone,clone3,fork,vfork`
 * for one process. Calls that fail are kept for openat (a failed open is a probe),
 * and dropped for the others.
 */
export function parseTrace(phase: string, pid: number, text: string, into: Trace) {
  for (const line of text.split("\n")) {
    const m = /^(execve|openat|renameat2?|clone3?|v?fork)\((.*)\) = (-?\d+)/.exec(line);
    if (!m) continue;
    const [, call, args = "", ret] = m;
    const strings: string[] = [];
    const rest = args.replace(/"((?:[^"\\]|\\.)*)"(?:\.\.\.)?/g, (_, s: string) => {
      strings.push(unquote(s));
      return '""';
    });
    const dirs = Array.from(rest.matchAll(/(?:AT_FDCWD|\d+)<([^>]*)>/g), (d) => d[1]);
    const ok = ret !== "-1";
    if (call?.includes("fork") || call?.startsWith("clone")) {
      if (ok) into.forks.push({ phase, parent: pid, child: Number(ret) });
    } else if (call === "execve") {
      if (ok) into.procs.push({ phase, pid, argv: strings.slice(1) });
    } else if (call === "openat") {
      const path = resolve(dirs[0], strings[0] ?? "");
      into.files.push({ phase, pid, path, write: WRITE_FLAGS.test(rest), ok });
    } else if (ok && strings[1] !== undefined) {
      into.files.push({ phase, pid, path: resolve(dirs[1], strings[1]), write: true, ok });
    }
  }
}

/** Parse a dump of many trace files, each after a `DUMP_HEADER <phase>.<pid>` line. */
export function parseDump(dump: string): Trace {
  const trace: Trace = { procs: [], files: [], forks: [] };
  for (const chunk of dump.split(`${DUMP_HEADER} `).slice(1)) {
    const newline = chunk.indexOf("\n");
    const [phase = "", pid = "0"] = chunk.slice(0, newline).trim().split(".");
    parseTrace(phase, Number(pid), chunk.slice(newline + 1), trace);
  }
  return trace;
}
