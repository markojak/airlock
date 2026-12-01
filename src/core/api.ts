import type { Report, Verdict } from "./report.ts";

/** A package in a check. It has a verdict when a cache knows its hash. */
export interface SessionPackage {
  name: string;
  version: string;
  integrity?: string;
  verdict?: Verdict;
  /** Where the verdict came from. */
  source?: "local" | "server";
  /** A local tarball, in base64. The scan uses it in place of the registry. */
  tarball?: string;
}

export interface Session {
  id: string;
  packages: SessionPackage[];
  /** The scan of the packages that had no verdict. */
  report: Report | null;
  createdAt: string;
}

export interface Known {
  verdict: Verdict;
  scannedAt: string;
}

/** Call the Airlock server. With `body`, it is a POST of JSON. */
export async function api<T>(
  server: string,
  path: string,
  body?: unknown,
  token?: string,
): Promise<T> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(new URL(path, server), {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status} ${await res.text()}`);
  return (await res.json()) as T;
}

/** What `scan` needs for these packages: a spec for each, and the local tarballs as files. */
export function scanInput(packages: SessionPackage[]) {
  const files: Record<string, Uint8Array> = {};
  const list = packages.map((p, i) => {
    if (!p.tarball) return { spec: `${p.name}@${p.version}`, integrity: p.integrity };
    const spec = `/root/local/${i}.tgz`;
    files[spec] = Uint8Array.from(atob(p.tarball), (c) => c.charCodeAt(0));
    return { spec, integrity: p.integrity };
  });
  return { packages: list, files };
}
