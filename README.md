# pk

Your keys, your infra, verifiable pages.

A suite of self-deployed products built on one identity: a single age keypair
wrapped by your passkey, one wire format, and web pages you can verify before
trusting them with key material. Everything deploys to your own Cloudflare
account — there is no hosted service to trust.

## Products

| Product | Status | What it is |
|---|---|---|
| [pkvault](apps/pkvault) | shipped | Passkey-encrypted `.env` files for teams |
| pknotes | separate repo, import planned | Encrypted notes; optional pklinks integration |
| pklinks | planned | Write-only encrypted link saver with its own reader (extension → your Worker) |
| pkshare | planned | Self-deployed E2E file sharing (`npm create pkshare`) |

## Principles

- **One identity.** Every product derives its keys from the same
  passkey-wrapped age identity via HKDF. No per-product accounts.
- **Verifiable pages.** Any page that touches key material is digest-pinned in
  GitHub Releases with human-gated deploys. If you can't verify it, it doesn't
  ship.
- **Operator-owned infra.** Deployments run in your Cloudflare account
  (Workers + D1 + R2). We publish software, not services.
- **One derivation registry.** Every HKDF `info` string in the suite is
  documented in [spec/derivation-registry.md](spec/derivation-registry.md)
  before it is used. No exceptions.

## Repository layout

- `apps/` — deployable products (imported with full history; pkvault's
  pre-monorepo commits are preserved from `ddyy/pkvault`)
- `packages/` — shared libraries (`@pksuite/crypto` lands here)
- `spec/` — cross-product specifications

## Releases

Per-product tags: `pkvault-v0.2.0`, `pklinks-v0.1.0`, … Release pages carry
the digests for that product's verifiable pages. Releases prior to the
monorepo move remain valid at the archived original repos.
