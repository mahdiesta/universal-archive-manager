# Changelog

All notable changes to Universal Archive Manager (UAM) are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.1.0] — 2026-05-24

Major release: end-to-end automated cracking. Verified against 21 of 22 challenge fixtures spanning every common archive encryption variant.

### Added

- **`-pa` / `--auto-crack`** — end-to-end pipeline that extracts the hash, looks it up in the pot file, runs an escalation ladder (wordlist → rules → bigrules → masks → bkcrack), and extracts the archive with the recovered password.
- **`--doctor`** — self-test that builds throwaway fixtures (ZipCrypto, WinZip-AES, 7z) and verifies the full pipeline.
- **`--bootstrap`** — toolchain verification / install helper.
- **Hashcat mode auto-dispatch** keyed on hash prefix. Supports modes 9400/9500/9600 (Office), 10400/10500/10600/10700 (PDF), 11600 (7z), 12500/13000/23700/23800 (RAR), 13400 (KeePass), 13600 (WinZip-AES), 17010 (GPG), 17200/17210/17220/17225 (PKZIP variants), 22921 (SSH).
- **Embedded `py7z2hashcat.py`** — pure-Python 7z hash extractor (writes to `$UAM_STATE_DIR/tools/`) used when `7z2john.pl` fails on missing `Compress::Raw::Lzma`. Supports AES + LZMA1/LZMA2/PPMd/BCJ/BCJ2/Bzip2/Deflate post-codecs and the encrypted-headers (`-mhe=on`) path via raw `EncodedHeader` parsing.
- **SFX (PE/ELF) carving** — auto-detects executable wrappers around `PK\x03\x04` / `Rar!\x1a\x07` / `7z\xbc\xaf\x27\x1c` and slices the embedded archive before cracking.
- **Nested archive recursion** via `UAM_RECURSE_DEPTH=N`.
- **Persistent state directory** (`$UAM_STATE_DIR`, default `~/.cache/uam/`) holding pinned `john.pot`, `hashcat.potfile`, normalized wordlist cache, and bundled tools.
- **Wordlist normalization** — automatic decompression of `.gz` / `.bz2` / `.xz` / `.tar.gz`, CRLF stripping, content-hash caching.
- **Extended `*2john` dispatch** — adds SSH keys, PDF, MS Office, KeePass, GPG, BitLocker, TrueCrypt.
- **Secondary format detection** for files where magic-byte detection fails or returns an MIME type (OLE office documents `d0cf11e0`, KeePass `03d9a29a67fb4bb5`, PEM/OpenSSH private keys, PE/ELF SFX wrappers, etc.).
- **bkcrack stage** for ZipCrypto known-plaintext attack via `UAM_PLAINTEXT`.
- **Attack escalation ladder** controlled by `UAM_CRACK_STRATEGY` — `show`, `wordlist`, `rules`, `bigrules`, `mask4d`, `mask6d`, `mask8d`, `mask_la`, `bkcrack`, `all`.
- 13 new environment variables for fine-tuning the crack pipeline (see README).
- Verified challenge matrix (21/22 fixtures) and Troubleshooting table in README.
- `LICENSE` (MIT) and `CHANGELOG.md`.

### Changed

- `msg_info` and `msg_ok` now write to stderr (previously stdout), so they no longer contaminate command substitutions used to capture recovered passwords.
- `detect_by_magic` now recognises OLE compound documents (`d0cf11e0a1b11ae1`), KeePass KDBX magic, and PEM/OpenSSH headers directly — previously these fell through to the "ask 7z if it can list it" fallback which mis-classified MS Office docs as `7z-generic`.
- `pick_john_helper` now routes via a new `normalize_fmt` step that maps `file --mime-type` outputs (`application/encrypted`, `application/x-pem-file`, `application/x-dosexec`, etc.) to internal labels.
- All `xxd`-based magic reads replaced with `od` (`file_magic_hex` helper) — `xxd` is not present on minimal Kali installs and the prior magic checks silently no-op'd.
- `batch_extract` strips compound archive suffixes properly (`foo.tar.gz` → `foo`, not `foo.tar`) and now honors `UAM_PASSWORD`.
- `create_archive` for `cpio` uses `find -print0 | cpio -o0 -H newc` (handles filenames with newlines, picks an explicit portable format).
- Help text expanded to include all 13 new auto-crack env vars + `--doctor` / `--bootstrap`.
- README rewritten end-to-end.

### Fixed

- **RAR4 vs RAR5 magic bytes were swapped** — `Rar!\x1a\x07\x00` is RAR4, `\x01` is RAR5. The previous code had them inverted.
- **`repair_archive`: `zip -FF` was hanging forever on interactive split-archive prompts**, capable of filling disks with multi-GB log output. Now feeds `printf 'y\nq\n'` on stdin and closes stdin on `-F` fallback.
- **`repair_archive`: zip path produced a fixed `.zip` blob but never extracted its contents**, so callers got an archive they had to manually unzip. Now auto-extracts to `EXTRACTED_*/`.
- **`repair_archive`: RAR path only tried `unrar -kb` and `rar r`** — both require recovery records or working headers. Added 7z-partial fallback that pulls members out of truncated RARs.
- **`repair_archive`: no support for zips with prepended garbage / SFX stubs / polyglot files**. Added PK-magic offset scanner + `dd` carve + re-extract fallback.
- Removed dead code (`MAX_PATH_DEPTH`, unused `pw_opts` array).

### Known limitations

- **7z with BZip2 / PPMd post-codec**: requires `john` rebuilt with `libbz2`; hashcat mode 11600 also lacks BZip2 support. Stock Kali `john` 1.9.0-jumbo-1 omits the dep. uam dispatches the hash correctly; the failure is in the cracker.
- **KeePass KDBX v4 (Argon2)**: `keepass2john` from john 1.9.0 only supports v3. Modern jumbo builds add v4 support; uam will use whichever is in `PATH`.
- **MS Office 2016+ AES-256/SHA-512**: no public crack path in hashcat 9600 family. Office 97-2013 is fully supported.

---

## [2.0.0] — initial public release

- Unified extract / create / list / test / repair / forensic-info / batch / crack-guide CLI for ~40 archive formats.
- Magic-byte + extension format detection.
- Path traversal protection.
- Manual password-cracking *guide* generator (`-p`) — no automation.

[2.1.0]: https://github.com/mahdiesta/universal-archive-manager/releases/tag/v2.1.0
[2.0.0]: https://github.com/mahdiesta/universal-archive-manager/releases/tag/v2.0.0
