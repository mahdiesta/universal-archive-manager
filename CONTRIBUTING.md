# Contributing to Universal Archive Manager (UAM)

Thanks for your interest in improving UAM.

## Quick start

1. Fork and clone.
2. Make your changes in `universal-archive-manager.sh`.
3. Run the self-test:
   ```bash
   ./universal-archive-manager.sh --doctor
   ```
   It must pass (ZipCrypto, WinZip-AES, 7z) before you submit.
4. Lint:
   ```bash
   shellcheck universal-archive-manager.sh
   bash -n universal-archive-manager.sh
   ```
5. Add a CHANGELOG entry under `## [Unreleased]`.
6. Open a PR with a clear title and what / why in the body.

## What we welcome

- **New format support** — additional `*2john` helpers, hashcat mode mappings, archive types in `extract_archive` / `detect_by_magic`.
- **Bug fixes** with a reproducer (a small fixture file + exact command + expected vs actual).
- **Hardening** — escaping fixes, race conditions, error-path robustness.
- **Documentation** — README clarifications, troubleshooting entries built from real failures you hit.
- **Tests** — bats / shellspec / pytest cases that exercise the crack pipeline against built-on-the-fly fixtures.

## What we'd rather not see

- **Aggressive refactors** that touch many files for stylistic reasons. UAM is a single-file Bash tool by design.
- **New runtime dependencies** without a clear justification and a graceful fallback when the dep is missing.
- **Breaking CLI changes** without a deprecation cycle (env vars / flags from v2.x must keep working in 2.x).
- **Features that obscure what the tool is doing** — UAM's value is that you can read the script and understand exactly what's being run.

## Style

- Bash 4+. `set -euo pipefail` is set; respect it.
- Two-space indent.
- Function names: `lower_snake_case`.
- Error messages via `msg_error` (stderr); status via `msg_info` / `msg_ok` (stderr); never use bare `echo` for status.
- Anything that returns data via stdout (e.g., functions captured with `$(...)`) must NOT call `msg_info` / `msg_ok` to stdout — they're already on stderr, so call them freely.
- For new env vars, document them in: (a) help text, (b) README env-var table, (c) CHANGELOG.

## Security notes

This is a security tool. Treat it that way:

- Don't commit real password hashes, wordlists, or cracked passwords (see `.gitignore`).
- Don't add network calls that exfiltrate any user data.
- New dependencies that download anything at runtime (like `try_philsmd_7z2hashcat`) must use a pinned URL, fail gracefully when offline, and cache locally.
- If you find a security issue, please disclose privately first (open a draft security advisory on GitHub) before filing a public issue.

## License

By contributing, you agree your contribution is licensed under the MIT License (see `LICENSE`).
