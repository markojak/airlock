import { createKernel, directBackend, fetchDistro, fetchRoutes } from "unkernel";
import { ALPINE_CDN, REGISTRY, type ScanOptions, scan } from "./core/scan.ts";

/** Scan in this Node.js process, with no browser. */
export async function scanHere(opts: Omit<ScanOptions, "boot" | "upstream">) {
  const distro = await fetchDistro("alpine");
  return scan({
    ...opts,
    boot: (net) => createKernel({ distro, net, memoryMiB: 1024 }),
    upstream: fetchRoutes(directBackend(), {
      [REGISTRY]: `https://${REGISTRY}`,
      [ALPINE_CDN]: `https://${ALPINE_CDN}`,
    }),
  });
}
