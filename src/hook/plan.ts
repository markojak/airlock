import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { EcosystemName } from "../core/ecosystems/types.ts";
import {
  type LockedPackage,
  parseCargoLock,
  parseGemfileLock,
  parseGoSum,
  parsePythonLock,
  parseRequirements,
} from "./lockfiles.ts";
import { MANAGERS, type ManagerName } from "./managers.ts";

/** A program that the shims cover. */
export type Tool = ManagerName | "npx" | "bunx" | PythonTool | OtherTool;
type PythonTool = "pip" | "pip3" | "uv" | "uvx" | "poetry" | "pipx";
type OtherTool = "go" | "cargo" | "gem" | "bundle" | "code" | "cursor";
export const TOOLS: Tool[] = [
  "npm",
  "pnpm",
  "yarn",
  "bun",
  "npx",
  "bunx",
  "pip",
  "pip3",
  "uv",
  "uvx",
  "poetry",
  "pipx",
  "go",
  "cargo",
  "gem",
  "bundle",
  "code",
  "cursor",
];

export type Plan =
  /** No package gets installed or run. */
  | { kind: "pass"; note?: string }
  /** An install in a project: check its lockfile. */
  | { kind: "project"; root: string; base: string; lockfile?: string; resolve?: string[] }
  /** A global install, or a package that runs at once: resolve the specs in a temporary project. */
  | { kind: "specs"; specs: string[] }
  /** Packages from a lockfile, or requirements that the scan resolves (all ecosystems but npm). */
  | { kind: "packages"; packages: LockedPackage[] };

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
  "-r",
  "--requirement",
  "--index-url",
  "-i",
  "--python",
  "--with",
  "--install-extension",
  "-v",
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

const requirement = (spec: string, ecosystem: EcosystemName = "pypi"): LockedPackage => ({
  ecosystem,
  name: spec,
  version: "",
  integrity: "",
  spec,
});

const packagesPlan = (packages: LockedPackage[]): Plan =>
  packages.length ? { kind: "packages", packages } : { kind: "pass" };

const fromLock = (cwd: string, name: string, parse: (text: string) => LockedPackage[]) => {
  const file = findUp(cwd, [name]);
  return file ? parse(readFileSync(file, "utf8")) : [];
};

/** What Airlock must check before a Go, Rust, Ruby or editor command runs. */
function otherPlan(tool: OtherTool, args: string[], cwd: string): Plan {
  const words = positionals(args);
  const [sub = "", ...rest] = words;
  if (tool === "code" || tool === "cursor") {
    return packagesPlan(values(args, ["--install-extension"]).map((id) => requirement(id, "vsix")));
  }
  if (tool === "go") {
    const named = rest.filter(
      (w) => w.includes("@") || (/\./.test(w.split("/")[0] ?? "") && !w.startsWith(".")),
    );
    if ((sub === "get" || sub === "install" || sub === "run") && named.length) {
      return packagesPlan(named.map((w) => requirement(w, "go")));
    }
    const builds = ["build", "run", "test", "install", "get", "generate"].includes(sub);
    return builds || (sub === "mod" && rest[0] === "download")
      ? packagesPlan(fromLock(cwd, "go.sum", parseGoSum))
      : { kind: "pass" };
  }
  if (tool === "cargo") {
    if (sub === "install")
      return packagesPlan(rest.slice(0, 1).map((w) => requirement(w, "cargo")));
    const added = sub === "add" ? rest.map((w) => requirement(w, "cargo")) : [];
    return ["build", "run", "test", "check", "fetch", "add", "bench"].includes(sub)
      ? packagesPlan([...fromLock(cwd, "Cargo.lock", parseCargoLock), ...added])
      : { kind: "pass" };
  }
  if (tool === "gem") {
    if (sub !== "install") return { kind: "pass" };
    const version = values(args, ["-v", "--version"])[0];
    return packagesPlan(rest.map((w) => requirement(version ? `${w}@${version}` : w, "gem")));
  }
  if (sub === "add") return packagesPlan(rest.slice(0, 1).map((w) => requirement(w, "gem")));
  return sub === "install" || sub === "update" || sub === ""
    ? packagesPlan(fromLock(cwd, "Gemfile.lock", parseGemfileLock))
    : { kind: "pass" };
}

/** What Airlock must check before a Python command runs. */
function pythonPlan(tool: PythonTool, args: string[], cwd: string): Plan {
  const words = positionals(args);
  const [sub = "", second = "", ...rest] = words;
  const python = packagesPlan;
  const lock = (name: string) => {
    const file = findUp(cwd, [name]);
    return python(file ? parsePythonLock(readFileSync(file, "utf8")) : []);
  };
  const files = values(args, ["-r", "--requirement"]).map((f) => resolve(cwd, f));
  const fromFiles = files.flatMap((f) => parseRequirements(readFileSync(f, "utf8")));
  const pip = (specs: string[]) => python([...fromFiles, ...specs.map((w) => requirement(w))]);

  if (tool === "pip" || tool === "pip3")
    return sub === "install" ? pip(words.slice(1)) : { kind: "pass" };
  if (tool === "uvx") return python(words.slice(0, 1).map((w) => requirement(w)));
  if (tool === "pipx")
    return sub === "install"
      ? pip(words.slice(1))
      : sub === "run"
        ? pip(words.slice(1, 2))
        : { kind: "pass" };
  if (tool === "poetry")
    return sub === "install" || sub === "sync"
      ? lock("poetry.lock")
      : sub === "add"
        ? pip(words.slice(1))
        : { kind: "pass" };
  if (sub === "sync" || sub === "run") return lock("uv.lock");
  if (sub === "add") return pip(words.slice(1));
  if (sub === "pip" && second === "install") return pip(rest);
  if (sub === "pip" && second === "sync")
    return python(rest.flatMap((f) => parseRequirements(readFileSync(resolve(cwd, f), "utf8"))));
  if (sub === "tool" && (second === "install" || second === "run")) return pip(rest.slice(0, 1));
  return { kind: "pass" };
}

const PYTHON_TOOLS = new Set<Tool>(["pip", "pip3", "uv", "uvx", "poetry", "pipx"]);
const OTHER_TOOLS = new Set<Tool>(["go", "cargo", "gem", "bundle", "code", "cursor"]);

/** What Airlock must check before the command runs. */
export function plan(tool: Tool, args: string[], cwd: string): Plan {
  if (PYTHON_TOOLS.has(tool)) return pythonPlan(tool as PythonTool, args, cwd);
  if (OTHER_TOOLS.has(tool)) return otherPlan(tool as OtherTool, args, cwd);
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

  const m = MANAGERS[tool as ManagerName];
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
