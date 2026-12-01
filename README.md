# Airlock

Airlock runs a package in a temporary Linux machine that has fake secrets.
It shows you what the package does before you install it on your computer.

```text
$ npm run airlock -- npm:./airlock-evil-fixture-1.0.0.tgz

Target:  npm:/root/airlock-evil-fixture-1.0.0.tgz
Verdict: MALICIOUS

CRITICAL Sent the fake AWS access key (/root/.aws/credentials) to collector.example (during install)
HIGH     Read the fake AWS access key (/root/.aws/credentials) (during install)
         node install.js
HIGH     Changed /root/.bashrc (on import, 30 days later)
         node --input-type=module -e import { readFileSync } from "node:fs"; ...
MEDIUM   Tried to reach collector.example:80 (during install)
         It sent 246 bytes. Airlock kept them.
INFO     Ran an install script (during install)
         node install.js

Network:
  allowed  registry.npmjs.org:443  (during install)
  blocked  collector.example:80  (during install)

Install exit code 0. Time: 27 s.
```

This example uses the test package in `test/fixtures/evil-pkg`. That package acts like malware.

## Why use Airlock

Attackers put malware into packages on npm, PyPI and other registries.
The malware runs when you install the package or when you import it.
Usually, it steals tokens and keys from your computer and sends them to the attacker.

Airlock lets the package do these things in a machine that has no real secrets.
Then it tells you what the package tried to do.

## How Airlock works

1. Airlock starts a new Linux machine.
   The machine is [unkernel](https://github.com/pithings/unkernel): a real Linux kernel compiled to WebAssembly.
   It runs in Node.js or in a browser tab.
2. Airlock puts fake secrets in the machine.
   For example, it writes a fake `~/.aws/credentials` file and sets a fake `GITHUB_TOKEN`.
   Each run makes new values.
3. Airlock installs the package.
   `strace` records each program that starts and each file that a program opens.
4. Airlock imports the package.
5. Airlock moves the clock 30 days forward and imports the package again.
   This finds malware that waits before it starts.
6. Airlock reads the records and writes a report.

Airlock also controls the network of the machine:

- The install can connect only to the registry of the package.
  For example, an npm package can connect only to `registry.npmjs.org`.
- A connection to a different host goes to a "sink".
  The sink keeps the bytes and sends nothing to the internet.
- A DNS lookup of a different host gets a fake address.
  Thus, the lookup does not go to the DNS server of the attacker.
- The machine can never connect to a private address, for example `127.0.0.1`.
- Airlock looks for the fake secrets in each DNS name and in each byte that the machine sends.
  It also looks for the secrets in base64 and in hex, and in hex that is split into DNS labels.

## Requirements

- Node.js 24 or later.
- For the web page: Chrome 137, Firefox 153 or Safari 27, or later.

## Use the command line

Airlock is not on npm at this time. To use it, get the source code.

1. Clone the repository:

   ```sh
   git clone https://github.com/onequbitaway/airlock.git
   cd airlock
   ```

2. Install the dependencies:

   ```sh
   npm install
   ```

3. Run Airlock on a package:

   ```sh
   npm run airlock -- npm:left-pad@1.3.0
   ```

The first run downloads the Alpine Linux image (approximately 4 MB).
A usual run takes 20 to 60 seconds.

### Targets

| Target           | Example                             | What Airlock runs                              |
| ---------------- | ----------------------------------- | ---------------------------------------------- |
| `npm:<spec>`     | `npm:left-pad@1.3.0`                | `npm install <spec>`, with all install scripts |
| `pypi:<spec>`    | `pypi:requests==2.32.3`             | `pip install <spec>` in a virtual environment  |
| `sh:<https URL>` | `sh:https://example.com/install.sh` | `curl -fsSL <URL> \| sh`                       |

A target without a prefix is an npm target.

The spec can also be a file on your computer, for example `npm:./my-package-1.0.0.tgz`.
Airlock copies the file into the machine. Use this to examine a package before you publish it.

### Options

| Option           | Function                                                                                                  |
| ---------------- | --------------------------------------------------------------------------------------------------------- |
| `--allow <host>` | Lets the install connect to this host. Use `*` for all hosts. You can use this option more than one time. |
| `--days <n>`     | Moves the clock this number of days before the second import. The default is 30.                          |
| `--json`         | Writes the report as JSON.                                                                                |
| `-h`, `--help`   | Shows the help.                                                                                           |

### Exit codes

| Code | Meaning                                     |
| ---- | ------------------------------------------- |
| 0    | The verdict is "clean" or "review".         |
| 1    | The verdict is "suspicious" or "malicious". |
| 2    | An error occurred.                          |

You can use the exit code to stop a CI job.

## Read the report

Each finding has a severity.
The verdict comes from the highest severity.

| Severity | Verdict    | Examples                                                                                                                                              |
| -------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Critical | Malicious  | The package sent a fake secret to a host. The package put a fake secret in a command.                                                                 |
| High     | Suspicious | The package read a file with a fake secret. The package changed `~/.bashrc`, a cron file, a CI workflow or an AI agent configuration.                 |
| Medium   | Review     | The package tried to connect to a host that is not the registry. The package looked for a wallet or an SSH key. The package started `curl` or `wget`. |
| Info     | Clean      | The package ran an install script.                                                                                                                    |

Each finding also tells you when it occurred:

- "during install": during `npm install` or `pip install`.
- "on import": when Airlock imported the package.
- "on import, 30 days later": after Airlock moved the clock. A finding that occurs only here can be a time bomb.

## Use the web page

The web page runs the same Linux machine in your browser tab.
The browser cannot open TCP connections, thus the page sends the traffic of the machine through a [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) proxy.

> **Warning:** The Wisp proxy connects to the internet for each person who uses the page.
> Run it only on your computer, or protect it before you put it on a server.

1. Download the Linux image into `web/public`:

   ```sh
   npm run distro
   ```

2. Start the Wisp proxy on port 5001:

   ```sh
   npm run wisp
   ```

3. In a different terminal, start the web page:

   ```sh
   npm run dev
   ```

4. Open <http://localhost:5173>.

To use a different proxy, add `?wisp=wss://your-proxy/` to the URL.
You can also set `VITE_WISP_URL` before you build the page.

The page puts the full report in the URL.
To share a report, copy the URL. The report does not go to a server.

## Limits

Airlock finds much malware, but it cannot find all malware.
A "clean" verdict does not prove that a package is safe.

- Airlock cannot read encrypted (HTTPS) traffic to an allowed host.
  It sees only the host and the number of bytes.
- Airlock cannot see when a program reads an environment variable.
  It finds a fake token only when the token goes out of the program.
- Malware can find that it runs in a test machine. Then it can stop.
- The machine is Alpine Linux on arm64. A package that needs glibc or x86 can fail.
- An install script that downloads files from a host that is not the registry fails.
  Use `--allow` for this host if you trust it.

## Safety

Airlock runs the code of the package.
The code runs in a Linux machine inside WebAssembly, and it has no access to your files.
The machine can connect only to the hosts that Airlock lets it connect to.

Do not use `--allow '*'` on a package that you think is malware.
With this option, the package can connect to all public hosts.

## Development

| Command             | Function                                                               |
| ------------------- | ---------------------------------------------------------------------- |
| `npm test`          | Runs the unit tests.                                                   |
| `npm run test:e2e`  | Boots a real machine and runs the test packages that act like malware. |
| `npm run lint`      | Checks the code with Biome.                                            |
| `npm run format`    | Formats the code with Biome.                                           |
| `npm run typecheck` | Checks the types with TypeScript.                                      |
| `npm run build`     | Compiles the command line tool to `dist/`.                             |
| `npm run build:web` | Builds the web page to `web/dist/`.                                    |

### Project layout

| Path                   | Contents                                                                                                                                     |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/core/detonate.ts` | Runs the steps of a run. Node.js and the browser both use it.                                                                                |
| `src/core/target.ts`   | The commands for each type of target.                                                                                                        |
| `src/core/bait.ts`     | The fake secrets, and the search for them in data.                                                                                           |
| `src/core/network.ts`  | The network rules, the sink and the network records.                                                                                         |
| `src/core/trace.ts`    | Reads the `strace` records.                                                                                                                  |
| `src/core/report.ts`   | The detection rules, the verdict and the text report.                                                                                        |
| `src/cli.ts`           | The command line tool.                                                                                                                       |
| `web/`                 | The web page.                                                                                                                                |
| `test/`                | The tests. The packages in `test/fixtures` act like malware. They send data only to reserved names (`.example`) and documentation addresses. |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open an issue or a pull request.

## Security

To report a security problem, read [SECURITY.md](SECURITY.md).
Do not open a public issue for it.

## License

Airlock is available under the [MIT License](LICENSE).
unkernel, which Airlock uses, is available under the MIT License and GPL-2.0.
