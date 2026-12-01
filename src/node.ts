import { createKernel, directBackend, fetchDistro, fetchRoutes } from "unkernel";
import { guestRoutes } from "./core/routes.ts";
import { ALPINE_CDN, type ScanOptions, scan } from "./core/scan.ts";

/** Scan in this Node.js process, with no browser. */
export async function scanHere(opts: Omit<ScanOptions, "boot" | "upstream">) {
  const distro = await fetchDistro("alpine");
  return scan({
    ...opts,
    boot: (net) => createKernel({ distro, net, memoryMiB: 1024 }),
    upstream: fetchRoutes(directBackend(), guestRoutes(`https://${ALPINE_CDN}`)),
  });
}
