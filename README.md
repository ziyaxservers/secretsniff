# secretsniff

Git-aware secret scanner for pre-commit use. Written in TypeScript.

## Features

- detects AWS/GitHub/Slack/Stripe/Google/OpenAI/npm/SendGrid keys, private keys, JWTs, generic secrets
- Shannon-entropy filter, redacted output
- `--staged` mode scans only staged files — drop-in pre-commit hook
- usable as a library: `scanTree`, `scanStaged`, `scanText`

## Build

```
npm install && npm run build
```

## Usage

```
node dist/cli.js .
node dist/cli.js --staged
node dist/cli.js -f json .
```

## Requirements

Node.js 18+ and npm.

## Tests

```
npm test
```

CI runs the build and tests on Node 18, 20 and 22 for every push and pull request.

## Scope / ethics

A security tool — only use it against systems you own or are explicitly authorised to test.

## Credits & license

Reworked from [adnxy/rnsec](https://github.com/adnxy/rnsec) by adnxy,
used under the MIT License (kept in `LICENSE`). This version is a substantial
rewrite — restructured into multiple files/packages with new features — and significant
new code is Copyright (c) 2026, released under the same MIT License.
