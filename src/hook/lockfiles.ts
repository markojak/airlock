/** A registry package in a lockfile. `integrity` is empty when the lockfile has no npm hash (yarn berry). */
export interface LockedPackage {
  name: string;
  version: string;
  integrity: string;
  /** For a local tarball: its path, from the directory of the lockfile. */
  file?: string;
}

const splitSpec = (spec: string) => {
  const at = spec.lastIndexOf("@");
  return at > 0 ? { name: spec.slice(0, at), version: spec.slice(at + 1) } : undefined;
};

function unique(list: LockedPackage[]) {
  const seen = new Map<string, LockedPackage>();
  for (const p of list) seen.set(`${p.name}@${p.version}`, p);
  return [...seen.values()];
}

/** package-lock.json, version 2 or 3. */
export function parseNpmLock(text: string): LockedPackage[] {
  const lock = JSON.parse(text) as {
    packages?: Record<
      string,
      { version?: string; integrity?: string; link?: boolean; resolved?: string }
    >;
  };
  return unique(
    Object.entries(lock.packages ?? {}).flatMap(([key, e]) => {
      const at = key.lastIndexOf("node_modules/");
      if (at < 0 || e.link || !e.version || !e.integrity) return [];
      const file = e.resolved?.startsWith("file:") ? e.resolved.slice(5) : undefined;
      return [
        {
          name: key.slice(at + 13),
          version: e.version,
          integrity: e.integrity,
          ...(file && { file }),
        },
      ];
    }),
  );
}

/** pnpm-lock.yaml, version 9. */
export function parsePnpmLock(text: string): LockedPackage[] {
  const section = /^packages:\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m.exec(text)?.[1] ?? "";
  return unique(
    section.split(/\n\s*\n/).flatMap((block) => {
      const key = /^ {2}'?((?:@[^/\s]+\/)?[^@'\s]+)@([^'(\s]+)(?:\(.*\))?'?:\s*$/m.exec(block);
      const integrity = /integrity: ([^,}\s]+)/.exec(block)?.[1];
      if (!key || !integrity) return [];
      const [, name = "", ref = ""] = key;
      if (ref.startsWith("file:")) {
        const version = /^\s+version: '?([^'\s]+)/m.exec(block)?.[1] ?? "local";
        return [{ name, version, integrity, file: ref.slice(5) }];
      }
      return /^\d/.test(ref) ? [{ name, version: ref, integrity }] : [];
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
      const integrity = entry.find((v): v is string => typeof v === "string" && /^sha\d+-/.test(v));
      if (!spec || !integrity || spec.version.includes(":")) return [];
      if (!/[/\\]|\.t?gz$/.test(spec.version)) return [{ ...spec, integrity }];
      return [{ name: spec.name, version: "local", integrity, file: spec.version }];
    }),
  );
}

/** yarn.lock, classic (v1) or berry (v2 and later). */
export function parseYarnLock(text: string): LockedPackage[] {
  return unique(
    text.split(/\n\s*\n/).flatMap((block) => {
      const resolution = /^\s+resolution: "?((?:@[^/\s]+\/)?[^@\s"]+)@npm:([^"\s]+)"?$/m.exec(
        block,
      );
      if (resolution)
        return [{ name: resolution[1] ?? "", version: resolution[2] ?? "", integrity: "" }];
      const key = /^"?((?:@[^/\s]+\/)?[^@\s"]+)@/.exec(block);
      const version = /^\s+version "([^"]+)"$/m.exec(block);
      const integrity = /^\s+integrity (\S+)$/m.exec(block);
      return key && version && integrity
        ? [{ name: key[1] ?? "", version: version[1] ?? "", integrity: integrity[1] ?? "" }]
        : [];
    }),
  );
}
