# AGENTS.md

## Philosophy

Feron ID welcomes the use of AI-assisted development. We care about the quality, integrity, and maintainability of our work, not how it was produced.

AI is a tool, not a substitute for ownership. Human contributors are responsible for the work they submit, regardless of how much of it was generated.

## Ownership

Contributors are expected to:

- Review and understand the changes they submit.
- Understand the architectural decisions and tradeoffs made.
- Be able to explain, defend, and maintain their contributions.
- Verify correctness rather than assume it.
- Acknowledge uncertainty and raise concerns openly.

These expectations apply equally to AI-generated and handwritten code.

## Engineering Principles

- Prefer simplicity over cleverness.
- Favor open standards and interoperability.
- Treat privacy and security as foundational requirements.
- Avoid unnecessary dependencies and abstractions.
- Make changes that are focused, intentional, and easy to review.
- Document non-obvious decisions and their rationale.
- Test behavior, not just implementation details.

## Working with Agents

When contributing through an AI agent:

- Read and understand the existing code before making changes.
- Respect established conventions and architectural boundaries.
- Do not silently introduce dependencies or significant architectural changes.
- Do not conceal failing tests, incomplete implementations, or known limitations.
- Communicate assumptions, uncertainties, and meaningful tradeoffs.
- Leave the codebase in a state that another contributor can understand and maintain.

Agents should support informed human decisions, not make consequential decisions on behalf of contributors or the cooperative.

## Repository-Specific Guidance

### What Feron ID does

Feron ID is an early-stage mobile credential wallet. The current Android
flows enroll a phone for a DID on Anchor, receive credential JWTs from Charter
claim QR codes, and store credentials on the device. The wallet verifies
credentials against Anchor and can refresh the status of saved credentials.

### Where to work

The app uses React, TypeScript, and Vite in a Tauri 2 shell, with a Rust backend
and native Android integration.

| Path | Responsibility |
| --- | --- |
| `frontend/main.tsx`, `frontend/wallet.ts` | Onboarding UI and typed wallet command calls |
| `frontend/credentials.tsx`, `frontend/style.css` | Credential UI and shared styles |
| `src-tauri/src/lib.rs`, `src-tauri/src/onboarding.rs` | Tauri command registration, Android key handling, and wallet enrollment |
| `src-tauri/src/receive.rs`, `src-tauri/src/credential.rs` | Claim download, JWT verification, on-device storage, and status checks |
| `src-tauri/build.rs`, `src-tauri/tauri.conf.json` | Bundled Anchor trust configuration and Tauri build settings |
| `src-tauri/gen/android/app/src/main/` | Android manifest, resources, and native Kotlin code, including the QR scanner |

When changing a Tauri command, check its Rust registration, TypeScript caller,
and serialized field names together. The wallet and credential command modules
are compiled for Android.

### Develop and verify

- Run `devenv shell` and `npm install` from the repository root. Use
  `npm run typecheck` for TypeScript and `npm run build` to type-check and
  bundle the frontend into `dist/`. Check Rust formatting with
  `cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check`.
- Follow the [README](README.md) for the on-device workflow. Start the sibling
  Anchor devnet, connect an Android device over USB, reverse ports 26657
  (Anchor RPC) and 3000 (Charter), then run `npm run android:dev`. Start the
  sibling Charter server to exercise QR claims. The Android build exercises
  code behind Android target gates that desktop checks skip.
- Debug builds default to the sibling Anchor devnet's genesis and loopback
  RPC. Override them at build time with `FERON_ANCHOR_GENESIS` (a file path)
  and `FERON_ANCHOR_RPC_URL`. Android release builds require both settings
  and an HTTPS RPC URL. Anchor crates are pinned to a Git revision in
  [the Rust manifest](src-tauri/Cargo.toml).

### Wallet and verification invariants

- Preserve the distinction between staged onboarding, pending enrollment,
  and a wallet whose enrollment is confirmed on Anchor. Keep device key
  operations in the Android secure-element integration. Keep recovery
  phrases, claim tokens, and credential JWTs out of logs.
- Keep claim URL validation and download limits in the Rust backend. Claims
  require HTTPS, with loopback HTTP allowed in debug builds for local
  development. Preserve the expected Charter claim path and the policy
  against following redirects.
- On import, verify the JWT recipient against the enrolled DID and check the
  hash of the exact JWT against the configured trusted Anchor chain. Verify
  the signature using the issuer state returned by Anchor. Preserve
  verification when scanning and again before saving. A saved credential's
  status check queries Anchor for that credential's hash.
