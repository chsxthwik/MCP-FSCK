# Contributing

The most useful thing you can send is a config that mcp-fsck gets wrong. Remove the secrets first.

For code:

1. Open an issue before a large change.
2. Add a test. Rules live in `src/rules` and their tests are tables in `test/rules.test.ts`, so one line is often enough.
3. Run `npm run typecheck && npm test`.
4. Commit `dist/cli.js` too. `npm test` rebuilds it, and it is what people install from GitHub.

A new rule should come with a real config that triggers it and a common one that does not. False alarms cost more than missed findings, because people stop reading the report.

## Releasing

Set the version in `package.json`, run `npm install --package-lock-only` and `npm test`, and commit. Then push a tag named after the version:

```bash
git tag v0.5.0 && git push origin v0.5.0
```

The release workflow tests that commit and attaches `mcp-fsck.js` to a GitHub release. Nothing is published to npm.
