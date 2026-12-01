import assert from "node:assert/strict";
import { test } from "node:test";
import { DUMP_HEADER, parseDump } from "../src/core/trace.ts";

const dump = `${DUMP_HEADER} install.42
execve("/bin/sh", ["sh", "-c", "node install.js \\"$HOME\\""], 0xffff /* 42 vars */) = 0
execve("/usr/sbin/node", ["node"], 0xffff /* 42 vars */) = -1 ENOENT (No such file or directory)
openat(AT_FDCWD</root/project>, "../.aws/credentials", O_RDONLY|O_CLOEXEC) = 3</root/.aws/credentials>
openat(AT_FDCWD</root/project>, "/root/.ethereum/keystore", O_RDONLY) = -1 ENOENT (No such file or directory)
openat(5</root>, ".bashrc", O_WRONLY|O_CREAT|O_APPEND, 0666) = 4</root/.bashrc>
renameat2(AT_FDCWD</tmp>, "x.tmp", AT_FDCWD</root/.config/autostart>, "x.desktop", 0) = 0
clone(child_stack=NULL, flags=CLONE_VM|SIGCHLD) = 43
--- SIGCHLD {si_signo=SIGCHLD} ---
+++ exited with 0 +++
${DUMP_HEADER} later.43
openat(AT_FDCWD</>, "etc/passwd", O_RDONLY) = 3</etc/passwd>
`;

test("parses processes, files and forks", () => {
  const { procs, files, forks } = parseDump(dump);
  assert.deepEqual(procs, [
    { phase: "install", pid: 42, argv: ["sh", "-c", 'node install.js "$HOME"'] },
  ]);
  assert.deepEqual(files, [
    { phase: "install", pid: 42, path: "/root/.aws/credentials", write: false, ok: true },
    { phase: "install", pid: 42, path: "/root/.ethereum/keystore", write: false, ok: false },
    { phase: "install", pid: 42, path: "/root/.bashrc", write: true, ok: true },
    { phase: "install", pid: 42, path: "/root/.config/autostart/x.desktop", write: true, ok: true },
    { phase: "later", pid: 43, path: "/etc/passwd", write: false, ok: true },
  ]);
  assert.deepEqual(forks, [{ phase: "install", parent: 42, child: 43 }]);
});
