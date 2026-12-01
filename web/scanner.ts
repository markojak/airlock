import { type BlockDevice, checkSupport, createKernel, fetchRoutes, wispBackend } from "unkernel";
import { type SessionPackage, scanPackage } from "../src/core/api.ts";
import { guestRoutes } from "../src/core/routes.ts";
import { scan } from "../src/core/scan.ts";

/** The distro image in memory. A disk over HTTP needs Range requests, and not all servers give them. */
async function distro(): Promise<BlockDevice> {
  const res = await fetch("/alpine.erofs");
  if (!res.ok) throw new Error(`Cannot get the Linux image: HTTP ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  return {
    size: bytes.length,
    readOnly: true,
    read(offset, views) {
      for (const view of views) {
        view.set(bytes.subarray(offset, offset + view.length));
        offset += view.length;
      }
    },
    write() {
      throw new Error("The distro image is read-only.");
    },
  };
}

/** Scan the packages in this tab. This module is large, so the page loads it only for a scan. */
export async function scanInTab(packages: SessionPackage[], onStep: (step: string) => void) {
  if (!(await checkSupport()).ok) {
    throw new Error(
      "This browser cannot run the scan. Use Chrome 137, Firefox 153 or Safari 27, or later.",
    );
  }
  const relay = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/relay`;
  return scan({
    packages: packages.map(scanPackage),
    boot: async (net, memoryMiB) => createKernel({ distro: await distro(), net, memoryMiB }),
    // The registry answers fetch() from any page. The download hosts go through the relay of the server.
    upstream: fetchRoutes(wispBackend(relay), guestRoutes(`${location.origin}/mirror`)),
    onStep,
  });
}
