# Universal Archive Manager (UAM)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.1.0-green.svg)](CHANGELOG.md)
[![Bash](https://img.shields.io/badge/bash-4%2B-lightgrey.svg)](https://www.gnu.org/software/bash/)

Universal Archive Manager (UAM) is a Bash-based command-line tool for extracting, creating, analyzing, testing, repairing, and **automatically cracking** a wide range of archive formats through a single unified interface. It automatically detects file types using both extensions and magic bytes, even if files are renamed.

---

## TL;DR — Crack any archive in one command

```bash
# Install
chmod +x universal-archive-manager.sh
sudo cp universal-archive-manager.sh /usr/local/bin/uam

# On Kali, also gunzip rockyou (uam will auto-decompress, but this is faster):
sudo gunzip /usr/share/wordlists/rockyou.txt.gz

# Self-test (builds throwaway fixtures, runs the full pipeline end-to-end)
uam --doctor

# Crack + extract any encrypted archive
uam -pa target.zip                   # ZIP (ZipCrypto / WinZip-AES)
uam -pa target.rar                   # RAR4 / RAR5 (incl. encrypted headers)
uam -pa target.7z                    # 7z (incl. -mhe=on encrypted headers)
uam -pa target.pdf                   # PDF (AES-128 / AES-256)
uam -pa target.docx                  # MS Office 2007-2013
uam -pa id_rsa                       # SSH private key
uam -pa target.kdbx                  # KeePass v3
uam -pa installer.exe                # SFX-wrapped archive (auto-carved)

# Crack + extract to a specific directory
uam -pa target.zip /tmp/loot

# Use a different wordlist
UAM_WORDLIST=/path/to/list.txt uam -pa target.zip

# Aggressive: walk every strategy stage (wordlist → rules → big rules → masks → bkcrack)
UAM_CRACK_STRATEGY=all uam -pa target.zip
```

What it does for each call:

1. Identifies the archive (magic bytes + extension + secondary heuristics).
2. Carves any SFX (PE/ELF) wrapper around the real archive.
3. Picks the right `*2john` helper (zip2john / rar2john / 7z2john / pdf2john / office2john / ssh2john / keepass2john).
4. Looks up the hash in a pinned pot file — instant if previously cracked.
5. Runs an escalation ladder: wordlist → rules → big rules → masks → bkcrack (ZipCrypto+plaintext).
6. Recovers the password and extracts the archive.

---

## Installation

```bash
chmod +x universal-archive-manager.sh
sudo cp universal-archive-manager.sh /usr/local/bin/uam
```

Verify:

```bash
uam -v
uam --doctor          # self-test the cracking pipeline end-to-end
```

---

## Usage

```bash
uam [OPTIONS] [ARGUMENTS]
```

UAM performs one operation at a time using flags described below.

---

## Operations

### Extract (`-x, --extract`)

Extracts an archive to the current directory or a specified output directory.

```bash
uam -x archive.zip
uam -x archive.tar.gz /tmp/output
```

Encrypted archives are detected automatically. You can supply the password interactively or using:

```bash
UAM_PASSWORD=secret uam -x enc.zip /out
```

---

### Create (`-c, --create`)

```bash
uam -c tar.gz backup.tar.gz ./data
uam -c zip archive.zip file1 dir1/
uam -c 7z archive.7z file1 file2
```

---

### List (`-l, --list`)

```bash
uam -l archive.zip
```

---

### Test (`-t, --test`)

```bash
uam -t suspicious.rar
```

---

### Repair (`-r, --repair`)

```bash
uam -r corrupted.zip /tmp/repaired
```

---

### Batch Extract (`-b, --batch`)

```bash
uam -b /tmp/output *.zip *.tar.gz *.7z
```

---

### Forensic Info (`-i, --info`)

```bash
uam -i suspicious_archive.zip
```

---

### Password Crack Guide (`-p, --password-crack`)

Generates a structured guide for manual cracking. **Does not crack itself** — use `-pa` for that.

```bash
uam -p encrypted.zip > crack_plan.txt
```

---

### Auto-Crack (`-pa, --auto-crack`) **— end-to-end automated cracking**

Runs the full pipeline: `*2john` hash extraction → potfile lookup → wordlist → rules → mask → safe extraction with the recovered password.

```bash
uam -pa sitebackup.zip                       # crack + extract to .
uam -pa sitebackup.zip /tmp/out              # crack + extract to /tmp/out
uam -pa secret.7z
uam -pa encrypted.rar
uam -pa id_rsa                               # SSH private key
uam -pa locked.pdf                           # PDF
uam -pa locked.docx                          # MS Office
```

**Supported formats (encrypted):**

| Family | Variants | Backend |
| --- | --- | --- |
| ZIP | ZipCrypto, WinZip-AES-128/256, Deflate64 | `zip2john` + hashcat 17200/17210/17220/17225/13600 |
| 7z | LZMA1/LZMA2/PPMd post-codecs, plain or encrypted headers | `7z2john.pl` (with built-in py7zr Python fallback when Perl `Compress::Raw::Lzma` is missing) + hashcat 11600 |
| RAR | RAR3 (`-hp`/`-p`), RAR5 (plain & encrypted-headers) | `rar2john` + hashcat 12500/13000/23700/23800 |
| SSH key | OpenSSH / RSA / DSA / EC / PKCS#8 | `ssh2john` + hashcat 22921 |
| PDF | 1.1–1.7 (Acrobat 2–11) | `pdf2john` + hashcat 10400/10500/10600/10700 |
| MS Office | 2007/2010/2013 (docx, xlsx, pptx, doc, xls, ppt) | `office2john` + hashcat 9400/9500/9600 |
| KeePass | KDB, KDBX | `keepass2john` + hashcat 13400 |
| GPG | secret keys | `gpg2john` + hashcat 17010 |

**Self-extracting archives (SFX)**: PE/ELF wrappers around ZIP/RAR/7z are auto-detected and the embedded archive is carved before cracking.

**Nested archives**: set `UAM_RECURSE_DEPTH=N` to recursively crack archives found inside extracted output.

---

### Dependencies (`--deps`, `--bootstrap`)

```bash
uam --deps          # show or install backend tools (extractors)
uam --bootstrap     # verify the crack toolchain (john, hashcat, *2john)
uam --doctor        # build fixtures + self-test the full crack pipeline
```

---

## Auto-Crack — Strategy & Escalation

`-pa` walks a configurable escalation ladder. Each stage runs until it cracks the hash; failure moves to the next stage.

| Stage | What | When useful |
| --- | --- | --- |
| `show` | Pot-file lookup (instant) | Re-running a previously cracked archive |
| `wordlist` | Plain wordlist (rockyou.txt by default) | Most common passwords |
| `rules` | Wordlist + `best64.rule` | Slight mutations (capitalisation, digit appends) |
| `bigrules` | Wordlist + `OneRuleToRuleThemAll.rule` | Aggressive mutations (slow) |
| `mask4d` | `?d?d?d?d` (4-digit brute) | PIN-style numeric passwords |
| `mask6d` | `?d?d?d?d?d?d` | 6-digit codes |
| `mask8d` | `?d?d?d?d?d?d?d?d` | 8-digit |
| `mask_la` | `?l?l?l?l?l?l?l?l` increment 4..8 | Short lowercase brute |
| `bkcrack` | ZipCrypto known-plaintext (requires `UAM_PLAINTEXT`) | When you have a same-content sidecar file |

**Default**: `show,wordlist,rules,mask4d,mask6d,mask8d`.

Override:

```bash
UAM_CRACK_STRATEGY=show,wordlist,rules,bigrules uam -pa file.zip
UAM_CRACK_STRATEGY=all uam -pa file.zip            # everything, in order
```

Pot files are pinned to `$UAM_STATE_DIR/pot/{john.pot,hashcat.potfile}` so reruns short-circuit immediately.

---

## Supported Formats

### Extraction

Most common compressed files, tar variants, standard archives (zip, 7z, rar), Linux packages (rpm, deb), application bundles (apk, ipa, jar), disk images (iso, dmg, vhd), and special formats such as cpio, squashfs, zpaq, and self-extracting executables.

### Creation

tar (and compressed tar), zip, 7z, gz, cpio, ar.

---

## Environment Variables

### General

| Variable                | Purpose                                                                 |
| ----------------------- | ----------------------------------------------------------------------- |
| `UAM_PASSWORD`          | Password for extracting encrypted archives                              |
| `UAM_CREATE_PASSWORD`   | Password for creating encrypted archives                                |
| `UAM_COMPRESSION_LEVEL` | Compression level (1–9, format dependent)                               |
| `UAM_THREADS`           | Number of threads for compression                                       |
| `UAM_EXCLUDE`           | Comma-separated exclusion patterns                                      |
| `UAM_SPLIT_SIZE`        | Split archive into parts (e.g., `100m`, `1g`)                           |
| `UAM_CHECKSUM`          | Set to `1` to generate checksum                                         |
| `UAM_LOG_FILE`          | Log file path                                                           |
| `UAM_DEBUG`             | Enable debug output                                                     |
| `UAM_FORCE_UNSAFE`      | Disable path traversal protection                                       |

### Auto-Crack (`-pa`)

| Variable               | Purpose                                                                  | Default                              |
| ---------------------- | ------------------------------------------------------------------------ | ------------------------------------ |
| `UAM_WORDLIST`         | Wordlist path (.txt, .gz, .bz2, .xz, .tar.gz auto-decompressed & cached) | rockyou.txt (auto-discovered)        |
| `UAM_CRACK_STRATEGY`   | Comma list of stages to run (see table above)                            | `show,wordlist,rules,mask4d,mask6d,mask8d` |
| `UAM_RULES_PATH`       | Path to a john/hashcat rules file                                        | `best64.rule` (auto-discovered)      |
| `UAM_PLAINTEXT`        | Path to known-plaintext sidecar for `bkcrack` (ZipCrypto only)           | (none)                               |
| `UAM_CRACK_TIMEOUT`    | Per-stage hard cap, seconds                                              | `0` (no cap)                         |
| `UAM_AUTO_EXTRACT`     | Set to `0` to crack only (skip extraction)                               | `1`                                  |
| `UAM_RECURSE_DEPTH`    | Recurse into nested encrypted archives (N levels)                        | `0`                                  |
| `UAM_STATE_DIR`        | Persistent state dir (potfiles, wordlist cache, tools)                   | `$HOME/.cache/uam`                   |
| `UAM_NO_HASHCAT`       | Set to `1` to skip hashcat stages                                        | unset                                |
| `UAM_NO_JOHN`          | Set to `1` to skip john stages                                           | unset                                |
| `UAM_PREFER`           | `john` or `hashcat` (which to try first per stage)                       | `hashcat`                            |
| `UAM_VERBOSE_CRACK`    | Set to `1` to stream john/hashcat output live                            | `0`                                  |
| `UAM_AUTO_INSTALL`     | Set to `1` to `sudo apt-get install` missing tools during `--bootstrap`  | `0`                                  |

---

## Examples — OSCP / CTF Style

Recreate the canonical `sitebackup3.zip` workflow with one command:

```bash
uam -pa sitebackup3.zip                 # finds 'codeblue' from rockyou + extracts
```

Equivalent of the manual flow:

```bash
zip2john sitebackup3.zip > h.hash
john --wordlist=/usr/share/wordlists/rockyou.txt h.hash
john --show h.hash
7z x sitebackup3.zip                    # enter password when prompted
```

Aggressive workflow when default rockyou misses:

```bash
UAM_CRACK_STRATEGY=show,wordlist,rules,bigrules,mask8d \
UAM_RULES_PATH=/usr/share/hashcat/rules/OneRuleToRuleThemAll.rule \
UAM_CRACK_TIMEOUT=1800 \
uam -pa target.7z
```

ZipCrypto known-plaintext attack (bkcrack):

```bash
UAM_PLAINTEXT=/path/to/same/content.bin UAM_CRACK_STRATEGY=bkcrack uam -pa target.zip
```

Crack a nested chain (zip-in-7z-in-rar):

```bash
UAM_RECURSE_DEPTH=3 uam -pa outer.rar /tmp/loot
```

Run a self-test (builds throwaway fixtures, runs the full pipeline):

```bash
uam --doctor
```

---

## Verified Repair Matrix

`uam -r` is exercised against 8 deliberately-corrupted archives. **8 of 8 recover something:**

| Fixture | Damage | Recovery |
| --- | --- | --- |
| `trunc_zip_tail.zip` | Last 200 bytes truncated (EOCDR destroyed) | ✅ via `zip -FF` + extract |
| `trunc_zip_head.zip` | First 50 bytes truncated | ✅ via 7z partial extraction |
| `flips_zip.zip` | 5 random byte flips in the data area | ✅ via 7z partial extraction |
| `prepended_zip.zip` | 1 KB of garbage prepended (polyglot / hidden zip) | ✅ via PK-magic offset carving |
| `trunc_targz.tar.gz` | Last 500 bytes truncated | ✅ via `bsdtar --ignore-zeros` or decompress-then-salvage |
| `corrupt_7z.7z` | 20 bytes XOR'd inside the header area | ✅ via `7z x` partial extraction |
| `trunc_rar4.rar` | Last 100 bytes truncated (no recovery record) | ✅ via 7z partial extraction |
| `trunc_rar5.rar` | Last 100 bytes truncated | ✅ via 7z partial extraction |

```bash
uam -r damaged.zip /tmp/rescued     # Tries: zip -FF / -F → 7z partial → PK-offset carve
uam -r corrupted.rar /tmp/rescued   # Tries: unrar -kb → rar r → 7z partial
uam -r broken.tar.gz /tmp/rescued   # Tries: bsdtar → tar --ignore-zeros → decompress-salvage
```

The repair operation always writes recovered files to `$output_dir/EXTRACTED_*` (or `RESCUED_*` for the partial-extract path), and any fixed archive blob to `$output_dir/REPAIRED_*` / `CARVED_*`.

---

## Verified Challenge Matrix

The pipeline is exercised against a 22-fixture suite covering every supported encryption variant. **21 of 22 cracked end-to-end** on a stock Kali install:

| Fixture | Variant | Result |
| --- | --- | --- |
| `zip_zipcrypto.zip` | ZIP — ZipCrypto | ✅ |
| `zip_aes128.zip` | ZIP — WinZip AES-128 | ✅ |
| `zip_aes256.zip` | ZIP — WinZip AES-256 | ✅ |
| `zip_multi.zip` | ZIP — multi-file ZipCrypto | ✅ |
| `zip_bzip2.zip` | ZIP — ZipCrypto + bzip2 | ✅ |
| `rar4_data.rar` | RAR4 — data-encrypted (`-p`) | ✅ |
| `rar4_headers.rar` | RAR4 — header-encrypted (`-hp`) | ✅ |
| `rar5_data.rar` | RAR5 — data-encrypted | ✅ |
| `rar5_headers.rar` | RAR5 — encrypted headers | ✅ |
| `7z_plain.7z` | 7z — LZMA2, plain headers | ✅ |
| `7z_headers.7z` | 7z — encrypted headers (`-mhe=on`) | ✅ |
| `7z_deflate.7z` | 7z — Deflate post-codec | ✅ |
| `7z_bzip2.7z` | 7z — BZip2 post-codec | ⚠️ requires `john` built with `libbz2` (Kali default omits it) |
| `pdf_r4_aes128.pdf` | PDF 1.6 — AES-128 (Acrobat 5-8) | ✅ |
| `pdf_r6_aes256.pdf` | PDF 1.7 — AES-256 (Acrobat 10-11) | ✅ |
| `example_password.docx` | DOCX — RC4 CryptoAPI | ✅ |
| `example_password.xlsx` | XLSX — RC4 CryptoAPI | ✅ |
| `ecma376standard_password.docx` | DOCX — ECMA-376 standard encryption | ✅ |
| `kp_v3_made.kdbx` | KeePass KDBX v3.1 (AES-KDF) | ✅ |
| `rar_sfx.exe` | RAR self-extracting ELF wrapper | ✅ (auto-carved) |
| `nested_lvl1.rar` | RAR → 7z → ZIP chained | ✅ |
| `big_zipcrypto.zip` | 50 MB ZipCrypto, 500 entries | ✅ |

Reproduce on your box:

```bash
uam --doctor       # quick built-in self-test (ZipCrypto + WinZip-AES + 7z)
```

Known toolchain limitations (not uam bugs):

- **7z + BZip2 / PPMd post-codec**: requires `john` rebuilt with `libbz2`. Hashcat mode 11600 also lacks bzip2 support. Workaround: `7z a -m0=LZMA2` (the default) avoids this.
- **KeePass KDBX v4 (Argon2 KDF)**: `keepass2john` from john 1.9.0 (Kali default) only handles v3. Modern jumbo builds add v4 support. uam auto-dispatches correctly when the helper version supports it.
- **MS Office 2016+ AES-256/SHA-512**: no public crack path in `hashcat` mode 9600 family; only Office 97-2013 reliably cracked.

---

## Troubleshooting (common failures)

Built from a survey of ~37 patterns reported in HTB/OSCP write-ups, the Hashcat forum, and `john`/`hashcat` GitHub issues.

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `7z2john.pl` → `Can't locate Compress/Raw/Lzma.pm` | Missing Perl module | `sudo apt-get install -y libcompress-raw-lzma-perl` — or let UAM fall back to its embedded `py7zr` extractor (auto). |
| `No password hashes loaded` from john | Hash already in pot file | UAM checks pot first via the `show` stage — re-run is instant. |
| Hashcat `Token length exception` | Wrong `-m` mode for the hash variant | UAM auto-selects based on hash prefix (see research-driven dispatcher in code). |
| Hashcat `Separator unmatched` | Leading `filename:` from `zip2john` | UAM strips it before passing to hashcat. |
| Cracked but `unzip` fails | Archive uses WinZip-AES; Info-ZIP can't decrypt | UAM prefers `7z` over `unzip`. |
| `zip2john` empty output | Multi-volume / SFX / Deflate64 | UAM carves SFX automatically; multi-volume must use `*.part1.rar`. |
| Wordlist `.gz` produces no hits | Still gzipped on disk | UAM auto-decompresses & caches the wordlist. |
| Wordlist with Windows CRLF | Every candidate becomes `password\r` | UAM auto-strips CR. |
| Passwords with `$`, `!`, space fail to extract | Shell escaping | UAM passes via stdin / 0600 pwfile where the backend supports it. |
| `unrar l` itself prompts for a password | RAR5 with encrypted headers | UAM detects this and uses the right extract syntax. |
| Hashcat OOM on big 7z | Hash blob too large | UAM falls back to `john` (CPU) for large hashes. |

---

## Security and Behavior

* Format auto-detection using extension and magic bytes
* Automatic detection of encrypted archives
* Path traversal protection enabled by default
* Clean interruption handling (Ctrl+C)
* Partial recovery support for damaged archives
* Recovered passwords are written to a `0600` tmp file (not just the command line)
* Pot files are pinned to `$UAM_STATE_DIR` so credentials don't leak into other tools' default caches

---

## Version

Universal Archive Manager (UAM) v2.1.0 — adds the hardened `-pa` end-to-end cracking pipeline, embedded `py7zr`-based 7z fallback, hashcat-mode auto-dispatch, SFX carving, attack escalation ladder, persistent pot/wordlist cache, `--doctor` self-test, and `--bootstrap` toolchain check.
