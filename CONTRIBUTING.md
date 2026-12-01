# Contributing to Airlock

Thank you for your help. This file tells you how to report problems and how to change the code.

All people in this project must obey the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report a problem

1. Search the [issues](https://github.com/onequbitaway/airlock/issues) for the same problem.
2. If you find no issue, open a new issue. Use the "Bug report" form.
3. Give the package manager, the command and the full output.

If Airlock did not find malware in a package, open a "Bug report" too.
Give the name and the version of the package. Do not attach the malware.

> **Warning:** Do not report a security problem in a public issue. Read [SECURITY.md](SECURITY.md).

## Ask for a new function

Open an issue with the "Feature request" form before you write code.
Tell us the problem that the function solves.
Thus, we can agree on the solution before you do the work.

## Prepare your computer

1. Install Node.js 24 or later.
2. Fork the repository and clone your fork.
3. Install the dependencies:

   ```sh
   npm install
   ```

4. Make sure that the checks pass:

   ```sh
   npm run lint
   npm run typecheck
   npm test
   ```

## Change the code

1. Make a branch from `main`.
2. Make your change. Keep it small. Do one thing in each pull request.
3. Add or change a test for your change.
4. Run the checks:

   ```sh
   npm run format
   npm run typecheck
   npm test
   npm run test:e2e
   ```

   `npm run test:e2e` boots a real machine. It needs an internet connection and takes approximately two minutes.
5. Push your branch and open a pull request. Complete the pull request form.

## Rules for code

- Keep the code lean. Write the smallest code that solves the problem.
- Do not add a dependency if a short function can do the same work.
- If you must add a dependency, use a version that is 7 days old or older.
- Use the code that is in the project before you write new code.
- Do not add comments that tell what the code does. Add a comment only to tell why.
- `src/core` must run in Node.js, in a browser and in the Worker. Do not use `node:` modules in `src/core`.

## Add a detection rule

1. Add the rule to `buildReport` in `src/core/report.ts`.
2. Give it the correct severity. The table in [README.md](README.md#read-the-report) tells you the meaning of each severity.
3. Add a test in `test/report.test.ts`.
4. Run `npm run test:e2e`. Make sure that `is-number` has no findings.

A rule that gives a finding for a usual package is a bad rule.
Before you add a rule, run it on some popular packages.

## Add a package manager

1. Add a lockfile parser to `src/hook/lockfiles.ts`.
2. Add the package manager to `MANAGERS` in `src/hook/managers.ts`.
   Give the commands that install packages, and the arguments that update only the lockfile.
3. Add tests in `test/lockfiles.test.ts` and `test/managers.test.ts`. Use a real lockfile.
4. Add the package manager to the "Supported package managers" table in [README.md](README.md#supported-package-managers).

## Write documentation

Write the documentation in [ASD Simplified Technical English (STE100)](https://www.asd-ste100.org/).
The most important rules are:

- Write short sentences. Use a maximum of 20 words in an instruction and 25 words in a description.
- Write one instruction in each sentence.
- Use the active voice.
- Use the imperative in instructions. For example, write "Install the dependencies".
- Use one word for one meaning.

## Make a release

Only maintainers make releases.

1. Add the changes to [CHANGELOG.md](CHANGELOG.md).
2. Change the version in `package.json`.
3. Make a tag with the same version, for example `v0.2.0`.
