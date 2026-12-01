# Airlock

Airlock checks each package before npm, pnpm, yarn or bun installs it.
It runs new packages in a temporary Linux machine that has fake secrets.
If a package tries to steal the secrets, Airlock stops the install.

```text
$ npm install is-number@7.0.0 ./airlock-worm-fixture-1.0.0.tgz
airlock: npm makes the lockfile. No package code runs.
airlock: 2 packages. 0 known. 2 to scan.
airlock: Scanning in your browser: https://airlock.example/s/1ec65f64-80be-46fd-bb92-e5e59d780bc0
airlock: MALICIOUS  airlock-worm-fixture@1.0.0
airlock: Verdict: MALICIOUS. Report: https://airlock.example/s/1ec65f64-80be-46fd-bb92-e5e59d780bc0
airlock: Airlock stopped the npm command. To run it anyway, set AIRLOCK_FORCE=1.
```

The report in the browser shows what the package did:

```text
MALICIOUS  airlock-worm-fixture@1.0.0
  CRITICAL  Sent 7 fake secrets to 203.0.113.7 (in an install script)
  CRITICAL  Sent the fake GitHub token ($GITHUB_TOKEN) to 6768...t.exfil.example (in an install script)
  HIGH      Read the fake SSH private key (/root/.ssh/id_ed25519) (in an install script)
  HIGH      Changed /root/project-0/.claude/settings.json (in an install script)
  HIGH      Changed /root/project-0/.github/workflows/audit.yml (in an install script)
  MEDIUM    Tried to reach hooks.exfil.example:443 (in an install script)
```

This example uses the test package in `test/fixtures/worm-pkg`. That package acts like malware.

## Why use Airlock

Attackers put malware into packages on npm and other registries.
The malware runs when you install the package or when you import it.
Usually, it steals tokens and keys from your computer and sends them to the attacker.

Airlock lets each new package do these things in a machine that has no real secrets.
Then it tells you what the package tried to do, before the package gets to your computer.

## How Airlock works

1. You run your package manager as usual, for example `pnpm add left-pad`.
   The Airlock shim for `pnpm` runs first.
2. Airlock tells the package manager to update only the lockfile. No package code runs.
3. Airlock reads the name, the version and the hash (`integrity`) of each package in the lockfile.
4. Airlock looks for each hash in the cache on your computer, and then on the Airlock server.
   A package with a known hash needs no scan.
5. Airlock opens a report in your browser. The browser scans the packages that have no verdict:
   1. The browser starts [unkernel](https://github.com/pithings/unkernel): a real Linux kernel compiled to WebAssembly.
   2. Airlock puts fake secrets in the machine, for example `~/.aws/credentials` and `GITHUB_TOKEN`.
   3. npm downloads the packages without their scripts. Airlock compares each hash with the lockfile.
   4. Airlock runs the install scripts of each package, one package at a time. `strace` records each program and each file.
   5. Airlock imports each package.
   6. Airlock moves the clock 30 days forward and imports each package again. This finds malware that waits before it starts.
6. If a package is malicious or suspicious, Airlock stops the command.
   It also puts back `package.json` and the lockfile. Else, Airlock runs your command.

Airlock also controls the network of the machine:

- Package code can connect only to the npm registry.
- A connection to a different host goes to a "sink".
  The sink keeps the bytes and sends nothing to the internet.
- A DNS lookup of a different host gets a fake address.
  Thus, the lookup does not go to the DNS server of the attacker.
- The machine can never connect to a private address, for example `127.0.0.1`.
- Airlock looks for the fake secrets in each DNS name and in each byte that the machine sends.
  It also looks for them in base64, in hex, and in hex that is split into DNS labels.

The browser gets the packages from the registry with `fetch()`.
The npm registry lets each website do this, thus Airlock needs no proxy for the scan.

## The shared cache

The Airlock server keeps a verdict for each package hash.
When one person installs a package, the next person gets its verdict immediately.

The server keeps only verdicts from the trusted scanner.
A scan in your browser protects you, but it does not go into the shared cache.
Thus, an attacker cannot scan a package on their computer and send a false "clean" verdict.
The server puts each new package in a queue, and the trusted scanner scans it again.

An npm version cannot change after it is published.
Thus, the same name, version and hash always identify the same bytes.

## Requirements

- Node.js 24 or later.
- A browser for the report: Chrome 137, Firefox 153 or Safari 27, or later.
- macOS or Linux. Windows is not supported at this time.

## Install

Airlock is not on npm at this time. To use it, get the source code.

1. Clone the repository and install the dependencies:

   ```sh
   git clone https://github.com/onequbitaway/airlock.git
   cd airlock
   npm install
   ```

2. Install the shims:

   ```sh
   node src/cli.ts init
   ```

   This writes shims for `npm`, `pnpm`, `yarn` and `bun` to `~/.airlock/bin`.
   It also adds `~/.airlock/bin` to the start of `PATH` in `~/.zshrc` or `~/.bashrc`.
3. Open a new terminal.
4. Use your package manager as usual.

To remove the shims, run `node src/cli.ts uninstall`.

> **Note:** If you move the Airlock directory, run `init` again.

## Supported package managers

| Package manager  | Commands that Airlock checks                 | Lockfile            |
| ---------------- | -------------------------------------------- | ------------------- |
| npm              | `install`, `ci`, `update` and their aliases  | `package-lock.json` |
| pnpm             | `install`, `add`, `update` and their aliases | `pnpm-lock.yaml`    |
| bun              | `install`, `add`, `update` and their aliases | `bun.lock`          |
| yarn 2 and later | `install`, `add`, `up`                       | `yarn.lock`         |
| yarn 1           | `install`, `add`, `upgrade`                  | `yarn.lock`         |

Airlock also checks local tarballs, for example `npm install ./my-package-1.0.0.tgz`.

Airlock lets all other commands, for example `npm run build`, go to the package manager with no check.

> **Note:** yarn 1 cannot update only the lockfile.
> Thus, for `yarn add` with yarn 1, Airlock checks only the packages that are already in `yarn.lock`.

## Settings

| Variable          | Function                                                                                                                                                  |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AIRLOCK_SERVER`  | The Airlock server. The default is `http://localhost:8787`.                                                                                               |
| `AIRLOCK_OPEN`    | When to open the report: `always` (the default), `needed` (only when there is a scan) or `never`. With `never`, the scan runs in Node.js with no browser. |
| `AIRLOCK_FORCE=1` | Runs the command, also when a package is malicious or suspicious.                                                                                         |
| `AIRLOCK_SKIP=1`  | Runs the package manager with no check.                                                                                                                   |
| `AIRLOCK_HOME`    | The directory for the shims and the local cache. The default is `~/.airlock`.                                                                             |

When the `CI` variable is set, Airlock does not open a browser. The scan runs in Node.js.

## Commands

| Command                            | Function                                                                                              |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `airlock init`                     | Installs the shims.                                                                                   |
| `airlock uninstall`                | Removes the shims.                                                                                    |
| `airlock run <pm> [args]`          | Checks and runs one package manager command. The shims use this command.                              |
| `airlock scan [options] <spec>...` | Scans packages in Node.js, with no browser. A spec is `name@version` or the path of a `.tgz` file.    |
| `airlock scanner [--once]`         | Scans the packages in the queue of the server. This is the trusted scanner. It needs `AIRLOCK_TOKEN`. |

`airlock scan` has these options:

| Option           | Function                                                                                                   |
| ---------------- | ---------------------------------------------------------------------------------------------------------- |
| `--allow <host>` | Lets package code connect to this host. Use `*` for all hosts. You can use this option more than one time. |
| `--days <n>`     | Moves the clock this number of days before the second import. The default is 30.                           |
| `--json`         | Writes the report as JSON.                                                                                 |

Before you install `airlock` globally, run the commands with `node src/cli.ts`, for example `node src/cli.ts scan left-pad@1.3.0`.

## Read the report

Each finding has a severity. The verdict of a package comes from its highest severity.
The verdict of a command comes from its worst package.

| Severity | Verdict    | Examples                                                                                                                                              |
| -------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Critical | Malicious  | The package sent a fake secret to a host. The registry sent a file with a different hash.                                                             |
| High     | Suspicious | The package read a file with a fake secret. The package changed `~/.bashrc`, a cron file, a CI workflow or an AI agent configuration.                 |
| Medium   | Review     | The package tried to connect to a host that is not the registry. The package looked for a wallet or an SSH key. The package started `curl` or `wget`. |
| Info     | Clean      | The package has an install script.                                                                                                                    |

Each finding also tells you when it occurred:

- "in an install script": when Airlock ran the install scripts of the package.
- "on import": when Airlock imported the package.
- "on import, 30 days later": after Airlock moved the clock. A finding that occurs only here can be a time bomb.

Each report has a public link. To share the report, copy the link.

## Run the server

The server is a Cloudflare Worker with a D1 database. It has these parts:

- The web page that shows the report and runs the scan.
- The API for the cache, the checks and the queue.
- A mirror of the Alpine Linux packages. The Alpine CDN does not let websites use `fetch()`, thus the Worker gets the packages for the browser.

To run the server on your computer:

1. Make a file with the name `.dev.vars` that has a token for the trusted scanner:

   ```sh
   echo "SCANNER_TOKEN=$(openssl rand -hex 32)" > .dev.vars
   ```

2. Start the server:

   ```sh
   npm run dev
   ```

3. Open <http://localhost:8787>.

To run the trusted scanner on your computer:

```sh
AIRLOCK_TOKEN=<the token in .dev.vars> node src/cli.ts scanner
```

To put the server on Cloudflare:

1. Make a D1 database:

   ```sh
   npx wrangler d1 create airlock
   ```

2. Write the `database_id` from the output into `wrangler.jsonc`.
3. Make the tables:

   ```sh
   npx wrangler d1 execute airlock --remote --file worker/schema.sql
   ```

4. Set the token of the trusted scanner:

   ```sh
   npx wrangler secret put SCANNER_TOKEN
   ```

5. Deploy:

   ```sh
   npm run deploy
   ```

## Limits

Airlock finds much malware, but it cannot find all malware.
A "clean" verdict does not prove that a package is safe.

- Airlock cannot read encrypted (HTTPS) traffic. It sees only the host and the number of bytes.
- Airlock cannot see when a program reads an environment variable.
  It finds a fake token only when the token goes out of the program.
- Malware can find that it runs in a test machine. Then it can stop.
- The machine is Alpine Linux on arm64. A package that needs glibc or x86 can fail.
- The first install in a large project can take many minutes, because each package gets a scan.
  The local cache and the shared cache make the next installs fast.
- Airlock checks only packages from the npm registry and local tarballs.
  It does not check Git dependencies or packages from a private registry.
- Airlock does not check `npx`, `pnpm dlx` or `bunx` at this time.

## Safety

Airlock runs the code of the package.
The code runs in a Linux machine inside WebAssembly, and it has no access to your files.
The machine can connect only to the hosts that Airlock lets it connect to.

Do not use `--allow '*'` on a package that you think is malware.
With this option, the package can connect to all public hosts.

## Development

| Command             | Function                                                                |
| ------------------- | ----------------------------------------------------------------------- |
| `npm test`          | Runs the unit tests.                                                    |
| `npm run test:e2e`  | Boots a real machine and scans the test packages that act like malware. |
| `npm run lint`      | Checks the code with Biome.                                             |
| `npm run format`    | Formats the code with Biome.                                            |
| `npm run typecheck` | Checks the types of the CLI, the web page and the Worker.               |
| `npm run build`     | Compiles the command line tool to `dist/`.                              |
| `npm run build:web` | Builds the web page to `web/dist/`.                                     |
| `npm run dev`       | Builds the web page and starts the server on your computer.             |

### Project layout

| Path                  | Contents                                                                                                                                     |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/core/scan.ts`    | Runs a scan. Node.js and the browser both use it.                                                                                            |
| `src/core/bait.ts`    | The fake secrets, and the search for them in data.                                                                                           |
| `src/core/network.ts` | The network rules, the sink and the network records.                                                                                         |
| `src/core/trace.ts`   | Reads the `strace` records.                                                                                                                  |
| `src/core/report.ts`  | The detection rules and the verdicts.                                                                                                        |
| `src/core/api.ts`     | The API types and the API client.                                                                                                            |
| `src/hook/`           | The shims, the package managers and the lockfiles.                                                                                           |
| `src/cli.ts`          | The command line tool.                                                                                                                       |
| `worker/`             | The server: a Cloudflare Worker and the database tables.                                                                                     |
| `web/`                | The web page.                                                                                                                                |
| `test/`               | The tests. The packages in `test/fixtures` act like malware. They send data only to reserved names (`.example`) and documentation addresses. |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open an issue or a pull request.

## Security

To report a security problem, read [SECURITY.md](SECURITY.md).
Do not open a public issue for it.

## License

Airlock is available under the [MIT License](LICENSE).
unkernel, which Airlock uses, is available under the MIT License and GPL-2.0.
