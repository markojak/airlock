# Security policy

Airlock runs code that can be malware. Thus, we take security problems in Airlock seriously.

## Supported versions

We fix security problems only in the latest version on the `main` branch.

## Report a problem

> **Warning:** Do not report a security problem in a public issue, a discussion or a pull request.

1. Go to the [Security tab](https://github.com/onequbitaway/airlock/security) of the repository.
2. Click "Report a vulnerability".
3. Tell us:
   - What the problem is.
   - How to cause the problem. Give the steps and the commands.
   - What an attacker can do with the problem.

We will reply in 3 working days. We will tell you when we fix the problem.
We will give you credit in the release notes, if you agree.

## Problems that are security problems

- Code in the machine gets access to a file, a process or a network on the host.
- Code in the machine connects to a host that Airlock did not let it connect to.
- Code in the machine connects to a private address on the host network.
- A report link causes code to run in the browser of a person who opens it.
- A person without the scanner token puts a verdict into the shared cache.
- A request makes the trusted scanner save a verdict for a package that it did not scan.
- A person without the key of a check changes its progress or its report.
- A false verdict passes the signature check of the CLI.
- The relay connects to a host that is not a download host.
- Package code reads or changes the records of the scan.
- The shim runs package code before Airlock gives a verdict.

## Problems that are not security problems

These are bugs. Report them in a public issue.

- Airlock does not find a type of malware.
- Malware finds that it runs in Airlock and stops.
- Airlock gives a finding for a package that is not malware.

The [Limits](README.md#limits) section of the README tells you what Airlock cannot do.

## Malware samples

Do not attach malware to an issue or a report. Give the name and the version of the package.
If the registry removed the package, tell us in the private report. We will ask you for a sample.
