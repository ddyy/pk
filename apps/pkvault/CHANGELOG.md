# Changelog

## Unreleased

- **Repository moved.** pkvault now lives in the [`ddyy/pk`](https://github.com/ddyy/pk)
  monorepo at `apps/pkvault`; the full commit history was imported via
  `git subtree`, so pre-move commit SHAs are unchanged and remain auditable.
  The original `ddyy/pkvault` repo is archived as a pointer. Releases from
  this point on are tagged `pkvault-v<version>` in `ddyy/pk`; earlier release
  pages and their published digests remain valid at the archived repo. If you
  pin `verify:page` digests, future digests come from `ddyy/pk` release pages.
  No code or wire-format changes in this move.
