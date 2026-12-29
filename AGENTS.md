# Repository Agent Guide

Before making changes, read [docs/continuation.md](docs/continuation.md), then [docs/roadmap.md](docs/roadmap.md) and the relevant design/security documents. The continuation note is the handoff record for future maintainers and assistant sessions; update it whenever a material implementation, test, platform-scope, or workflow change lands.

## Project guardrails

- Work directly on the default branch only when the owner explicitly requests it. Use small, coherent commits and an expected-head/lease check so concurrent changes are not overwritten.
- Do not create new Alpha/version milestone labels. Track work in the roadmap with planned / in progress / completed / blocked status.
- macOS is explicitly out of scope. Do not add macOS CI, compatibility work, or support claims. Current automated matrix is Ubuntu and Windows. Android Termux remains planned for real-device validation only.
- NXC is experimental, unaudited, and its candidate format is not frozen. Never describe it as production-secure or recommend it for real secrets/irreplaceable data.
- Never claim race-free filesystem behavior. Windows traversal remains path-based with static reparse-point checks. POSIX directory-handle protections narrow races but do not create a complete sandbox.
- Do not invent test results. Distinguish local/static reasoning from CI evidence; link the exact run and report skips.
- Keep the format specification, implementation, tests, README, CLI guide, threat model, roadmap, and changelog aligned.
- Use established cryptographic primitives and libraries. Do not invent cryptography or weaken authentication, KDF, or resource limits for convenience.
- Preserve the no-password-CLI-argument and no-credential-storage behavior.
- Do not add broad features before closing active filesystem, parser, decompression, durability, and independent-review work.

## Working sequence

1. Read docs/continuation.md and inspect the live default-branch head and recent Actions runs.
2. Read the exact source and tests involved. Treat the live repository as authoritative if this note is stale.
3. Pick the highest-priority unblocked item in docs/roadmap.md; prefer a small implementation plus adversarial regression tests.
4. Update relevant documentation and CHANGELOG.md in a separate coherent commit when practical.
5. Push only with a fresh expected-head check. Never force-push or overwrite concurrent work.
6. Verify the new commit's Ubuntu and Windows CI results before marking work completed.
7. Update docs/continuation.md with commit IDs, test evidence, remaining risks, and the next concrete task.

## Scope exclusions

- macOS development and support.
- GPU cryptography/compression, LZMA2, password rotation, and speculative acceleration unless the roadmap is deliberately revised with evidence.
- Any claim that a passing CI run is a security audit.
