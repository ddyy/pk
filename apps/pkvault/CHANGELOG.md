# Changelog

## 0.1.1 (pre-release)

- **Security: the agent no longer releases the identity scalar.** The unix
  socket now answers `op:"unseal"` (file-key unwrap performed inside the
  agent) and `op:"recipient"`; `op:"identity"` is refused. A same-uid
  process can use the unlocked identity but can no longer silently copy
  the long-term key.
- **Security: `pkvault run` strips `PKVAULT_IDENTITY` /
  `PKVAULT_IDENTITY_FILE` from the child environment** — arbitrary child
  processes no longer inherit the machine identity.
- **Fix: `export` to stdout no longer corrupts trailing whitespace** in the
  final value (it previously `trimEnd()`-ed the whole output).
- The npm package now includes `web/_headers` and `wrangler.jsonc`, so a
  package install carries the deployment config for the unlock page.
- CI added (GitHub Actions, Node 18 + 22).

- **Repository moved.** pkvault now lives in the [`ddyy/pk`](https://github.com/ddyy/pk)
  monorepo at `apps/pkvault`; the full commit history was imported via
  `git subtree`, so pre-move commit SHAs are unchanged and remain auditable.
  The original `ddyy/pkvault` repo is archived as a pointer. Releases from
  this point on are tagged `pkvault-v<version>` in `ddyy/pk`; earlier release
  pages and their published digests remain valid at the archived repo. If you
  pin `verify:page` digests, future digests come from `ddyy/pk` release pages.
  No code or wire-format changes in this move.
