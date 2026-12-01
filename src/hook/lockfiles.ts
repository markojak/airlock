/** A package in a lockfile. */
export interface LockedPackage {
  name: string;
  version: string;
  /** The npm hash. Empty when the lockfile has none (yarn berry): Airlock asks the registry. */
  integrity: string;
  /** For a local tarball: its path, from the directory of the lockfile. */
  file?: string;
  /** Set when Airlock cannot scan the package: it comes from Git or from a URL that is not the registry. */
  unchecked?: "git" | "url";
}

const REGISTRIES = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;

const splitSpec = (spec: string) => {
  const at = spec.lastIndexOf("@");
  return at > 0 ? { name: spec.slice(0, at), version: spec.slice(at + 1) } : undefined;
};

/** What kind of source a resolved URL or version is. */
function sourceOf(ref = ""): Pick<LockedPackage, "file" | "unchecked"> {
  if (ref.startsWith("file:")) return { file: ref.slice(5) };
  if (
    /^(git\+|git:|github:|gitlab:|bitbucket:)|\.git(#|$)|^https:\/\/codeload\.github\.com\//.test(
      ref,
    )
  )
    return { unchecked: "git" };
  if (/^https?:\/\//.test(ref) && !REGISTRIES.test(ref)) return { unchecked: "url" };
  return {};
}

function unique(list: LockedPackage[]) {
  const seen = new Map<string, LockedPackage>();
  for (const p of list) seen.set(`${p.name}@${p.version}`, p);
  return [...seen.values()];
}

interface NpmEntry {
  name?: string;
  version?: string;
  integrity?: string;
  resolved?: string;
  link?: boolean;
  dependencies?: Record<string, NpmEntry>;
}

/** package-lock.json or npm-shrinkwrap.json, versions 1, 2 and 3. */
export function parseNpmLock(text: string): LockedPackage[] {
  const lock = JSON.parse(text) as {
    packages?: Record<string, NpmEntry>;
    dependencies?: Record<string, NpmEntry>;
  };
  const out: LockedPackage[] = [];
  const add = (name: string, e: NpmEntry) => {
    if (e.link || !e.version) return;
    const source = sourceOf(e.resolved ?? e.version);
    if (!e.integrity && !source.unchecked) return;
    out.push({ name: e.name ?? name, version: e.version, integrity: e.integrity ?? "", ...source });
  };
  if (lock.packages) {
    for (const [key, e] of Object.entries(lock.packages)) {
      const at = key.lastIndexOf("node_modules/");
      if (at >= 0) add(key.slice(at + 13), e);
    }
  } else {
    const walk = (deps: Record<string, NpmEntry> = {}) => {
      for (const [name, e] of Object.entries(deps)) {
        add(name, e);
        walk(e.dependencies);
      }
    };
    walk(lock.dependencies);
  }
  return unique(out);
}

/** pnpm-lock.yaml, versions 5, 6 and 9. */
export function parsePnpmLock(text: string): LockedPackage[] {
  const section = /^packages:\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m.exec(text)?.[1] ?? "";
  return unique(
    section.split(/\n\s*\n/).flatMap((block) => {
      const key = /^ {2}'?\/?((?:@[^/\s]+\/)?[^@/'\s]+)[@/]([^'(\s]+)(?:\(.*\))?'?:\s*$/m.exec(
        block,
      );
      if (!key) return [];
      const [, name = "", ref = ""] = key;
      const integrity = /integrity: ([^,}\s]+)/.exec(block)?.[1] ?? "";
      const tarball = /tarball: ([^,}\s]+)/.exec(block)?.[1];
      const source = /type: git|repo:/.test(block)
        ? { unchecked: "git" as const }
        : sourceOf(tarball ?? ref);
      if (source.file) {
        const version = /^\s+version: '?([^'\s]+)/m.exec(block)?.[1] ?? "local";
        return integrity ? [{ name, version, integrity, file: source.file }] : [];
      }
      if (source.unchecked) return [{ name, version: ref, integrity, ...source }];
      return /^\d/.test(ref) && integrity ? [{ name, version: ref, integrity }] : [];
    }),
  );
}

/** bun.lock (text, JSON with trailing commas). */
export function parseBunLock(text: string): LockedPackage[] {
  const lock = JSON.parse(text.replace(/,(\s*[}\]])/g, "$1")) as {
    packages?: Record<string, unknown[]>;
  };
  return unique(
    Object.values(lock.packages ?? {}).flatMap((entry) => {
      const spec = typeof entry[0] === "string" ? splitSpec(entry[0]) : undefined;
      if (!spec || spec.version.startsWith("workspace:")) return [];
      const integrity =
        entry.find((v): v is string => typeof v === "string" && /^sha\d+-/.test(v)) ?? "";
      const source = sourceOf(spec.version);
      if (source.unchecked) return [{ ...spec, integrity, ...source }];
      if (!integrity || spec.version.includes(":")) return [];
      if (!/[/\\]|\.t?gz$/.test(spec.version)) return [{ ...spec, integrity }];
      return [{ name: spec.name, version: "local", integrity, file: spec.version }];
    }),
  );
}

/** yarn.lock, classic (v1) or berry (v2 and later). */
export function parseYarnLock(text: string): LockedPackage[] {
  return unique(
    text.split(/\n\s*\n/).flatMap((block): LockedPackage[] => {
      const resolution = /^\s+resolution: "?((?:@[^/\s]+\/)?[^@\s"]+)@([^"\s]+)"?$/m.exec(block);
      if (resolution) {
        const [, name = "", ref = ""] = resolution;
        if (ref.startsWith("npm:")) return [{ name, version: ref.slice(4), integrity: "" }];
        const source = sourceOf(ref.replace(/^(https?:)/, "$1"));
        return source.unchecked ? [{ name, version: ref, integrity: "", ...source }] : [];
      }
      const key = /^"?((?:@[^/\s"]+\/)?[^@\s"]+)@/.exec(block);
      const version = /^\s+version "([^"]+)"$/m.exec(block);
      const resolved = /^\s+resolved "([^"]+)"$/m.exec(block)?.[1];
      const integrity = /^\s+integrity (\S+)$/m.exec(block)?.[1] ?? "";
      if (!key || !version) return [];
      const source = sourceOf(resolved);
      if (!integrity && !source.unchecked) return [];
      return [{ name: key[1] ?? "", version: version[1] ?? "", integrity, ...source }];
    }),
  );
}
