import { copyFileSync, mkdirSync } from "node:fs";
import { fetchDistro } from "unkernel";

mkdirSync("web/public", { recursive: true });
copyFileSync(await fetchDistro("alpine"), "web/public/alpine.erofs");
console.log("Wrote web/public/alpine.erofs");
