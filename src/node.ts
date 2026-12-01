import { createKernel, directBackend, fetchDistro, fetchRoutes } from "unkernel";
import { guestRoutes } from "./core/routes.ts";
import { type ScanOptions, scan } from "./core/scan.ts";

/** Scan in this Node.js process, with no browser. */
export async function scanHere(opts: Omit<ScanOptions, "boot" | "upstream">) {
  const distro = await fetchDistro("alpine");
  return scan({
    ...opts,
    boot: (net, memoryMiB) => createKernel({ distro, net, memoryMiB }),
    upstream: fetchRoutes(directBackend(), guestRoutes()),
  });
}
