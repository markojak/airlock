import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { MANAGERS, type ManagerName } from "./managers.ts";

/** A program that the shims cover. */
export type Tool = ManagerName | "npx" | "bunx";
export const TOOLS: Tool[] = ["npm", "pnpm", "yarn", "bun", "npx", "bunx"];

export type Plan =
  /** No package gets installed or run. */
  | { kind: "pass"; note?: string }
  /** An install in a project: check its lockfile. */
  | { kind: "project"; root: string; base: string; lockfile?: string; resolve?: string[] }
  /** A global install, or a package that runs at once: resolve the specs in a temporary project. */
  | { kind: "specs"; specs: string[] };

/** Options that take a value in the next argument. */
const VALUE_FLAGS = new Set([
  "--registry",
  "--prefix",
  "-C",
  "--dir",
  "--cwd",
  "--filter",
  "-F",
  "--workspace",
  "-w",
  "--tag",
  "--omit",
  "--include",
  "--userconfig",
  "--cache",
  "--package",
  "-p",
  "--call",
  "-c",
  "--location",
  "--loglevel",
  "--save-prefix",
]);

/** The arguments that are not options or option values. Everything after `--` is positional. */
export function positionals(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === "--") return [...out, ...args.slice(i + 1)];
    if (!a.startsWith("-")) out.push(a);
    else if (!a.includes("=") && VALUE_FLAGS.has(a)) i++;
  }
  return out;
}

/** The values of an option, as `--name value` or `--name=value`. */
function values(args: string[], names: string[]): string[] {
  return args.flatMap((a, i) => {
    if (names.includes(a)) return args[i + 1] ? [args[i + 1] as string] : [];
    const name = names.find((n) => a.startsWith(`${n}=`));
    return name ? [a.slice(name.length + 1)] : [];
  });
}

/** `npm create vite@latest` runs `create-vite@latest`. `@scope` runs `@scope/create`. */
export function createName(spec: string) {
  const at = spec.lastIndexOf("@");
  const [name, version] = at > 0 ? [spec.slice(0, at), spec.slice(at)] : [spec, ""];
  if (!name.startsWith("@")) return `create-${name}${version}`;
  const [scope, rest] = name.split("/");
  return `${scope}/create${rest ? `-${rest}` : ""}${version}`;
}

/** The nearest file with one of these names, in `dir` or a parent directory. */
export function findUp(dir: string, names: string[]): string | undefined {
  for (let d = resolve(dir); ; d = dirname(d)) {
    for (const name of names) if (existsSync(join(d, name))) return join(d, name);
    if (dirname(d) === d) return undefined;
  }
}

/** What Airlock must check before the command runs. */
export function plan(tool: Tool, args: string[], cwd: string): Plan {
  const words = positionals(args);
  const [sub = "", ...rest] = words;
  const packages = values(args, ["--package", "-p"]);
  const specs = (list: string[]): Plan => ({
    kind: "specs",
    specs: list.map((s) => (/^\.{0,2}\//.test(s) ? resolve(cwd, s) : s)),
  });
  const first = (list: string[]) => specs(packages.length ? packages : list.slice(0, 1));

  if (tool === "npx" || tool === "bunx") return first(words);
  if ((tool === "npm" && (sub === "exec" || sub === "x")) || (tool === "bun" && sub === "x"))
    return first(rest);
  if ((tool === "pnpm" || tool === "yarn") && sub === "dlx") return first(rest);
  if (sub === "create" || (tool === "npm" && sub === "init" && rest[0])) {
    const target = rest[0];
    if (!target) return { kind: "pass" };
    if (tool === "bun" && target.includes("/") && !target.startsWith("@")) {
      return { kind: "pass", note: "Airlock does not check templates from GitHub." };
    }
    return specs([createName(target)]);
  }
  if (tool === "yarn" && sub === "global" && rest[0] === "add") return specs(rest.slice(1));

  const m = MANAGERS[tool];
  if (!m.installs.has(sub)) return { kind: "pass" };
  if (args.includes("-g") || args.includes("--global") || args.includes("--location=global")) {
    return rest.length
      ? specs(rest)
      : { kind: "pass", note: "Airlock checks only named global packages." };
  }
  const base = resolve(cwd, values(args, ["--prefix", "-C", "--dir", "--cwd"])[0] ?? ".");
  const lockfile = findUp(
    base,
    tool === "npm" ? ["npm-shrinkwrap.json", m.lockfile] : [m.lockfile],
  );
  const root = lockfile ? dirname(lockfile) : base;
  const berry = tool === "yarn" && existsSync(join(root, ".yarnrc.yml"));
  // yarn 1 cannot update only the lockfile, thus Airlock resolves the new packages itself.
  if (tool === "yarn" && !berry && sub === "add") return specs(rest);
  return { kind: "project", root, base, lockfile, resolve: m.resolve(sub, berry) };
}
