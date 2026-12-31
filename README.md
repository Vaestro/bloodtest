# bloodtest

**A zero-network, read-only-by-default security audit for the AI agent stack on your machine.**

AI coding tools and desktop Electron apps leave session transcripts, HTTP disk caches, Local Storage LevelDB tables, skills, MCP configs, and startup entries across your home directory. `bloodtest` audits all of them in a single offline pass, printing strictly redacted findings and exiting.

```sh
brew install Vaestro/tap/bloodtest
bloodtest
```

![bloodtest v0.2.1 terminal scorecard on synthetic benchmark corpus](docs/scorecard-synthetic.png)

## Do not trust me, verify it

This tool reads the files where your secrets and desktop caches live, so you should not take its behavior on faith. Here are three independent checks.

### 1. Read the capability manifest

[`package.blood`](package.blood) declares every host capability the package may use:

```text
caps: [.Fs, .Env, .Stdio, .Clock, .Scheduler]
```

- **No network capability declared:** `.Net` is absent, so the Blood compiler rejects any `Net` or `Host` provider at compile time.
- **No process-spawn capability declared:** `.Process` is absent, so the Blood compiler rejects any subprocess execution anywhere in the binary.
- **Why `.Env` is listed:** reads `$HOME`, `$PWD`, `NO_COLOR`, and telemetry opt-out variables.
- **Why `.Scheduler` is listed:** runs Blood's `PoolTasks` multi-threaded work-stealing pool across CPU cores.

The manifest does not prove that the scan is read-only, because `.Fs` covers the filesystem in general. Check 3 enforces read-only behavior at the OS layer.

### 2. Inspect the binary

**macOS:**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
otool -L "$BIN"
# /usr/lib/libSystem.B.dylib only (no CFNetwork, libcurl, Security, or TLS libs)

nm -u "$BIN" | grep -iE 'socket|connect|getaddrinfo|bind|listen|accept|sendto|recvfrom|CFNetwork|curl|posix_spawn|execve|popen|system'
# (zero matches: zero networking AND zero process-spawning symbols)
```

**Linux:**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
readelf -d "$BIN" | grep NEEDED
nm -D --undefined-only "$BIN" | grep -iE '\b(socket|connect|getaddrinfo|bind|listen|accept|sendto|recvfrom|curl|posix_spawn|execve|popen|system)\b'
# (zero matches)
```

This is strong evidence, not proof. Blood's runtime imports `_dlsym` from `libSystem`, and `dlsym` can resolve symbols at runtime that `nm` will not show. That is why the OS check below matters most.

### 3. Have the OS enforce it

**macOS (OS-enforced network, file-write, and process-fork deny):**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)(deny file-write*)(allow file-write* (literal "/dev/stdout")(literal "/dev/stderr")(literal "/dev/null"))' "$BIN"
```

Note: Apple marks `sandbox-exec` as deprecated, and `(allow default)` still permits Mach/XPC lookups, so treat this as a practical OS-enforced check rather than a formal proof. Opt-in write flags (`--export-evidence`, `--draft-dsar`) require writes and are blocked by this profile.

**Linux (network namespace isolation + read-only filesystem via bubblewrap):**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
bwrap --ro-bind / / --unshare-net -- "$BIN"
# Or network-only isolation where user namespaces are enabled:
unshare -r --net "$BIN"
```

Note: `unshare -r --net` isolates TCP/UDP/IP sockets only (not path-based Unix sockets or file writes) and requires unprivileged user namespaces.

The full default scan runs cleanly inside the sandbox.

## Install

There is no remote pipe-to-shell installer. Our own scanner flags that pattern.

### Homebrew (macOS arm64 and Linux x64)

```sh
brew install Vaestro/tap/bloodtest
```

The tap formula lives in [Vaestro/homebrew-tap](https://github.com/Vaestro/homebrew-tap) (mirrored in [`Formula/bloodtest.rb`](Formula/bloodtest.rb)) and verifies the exact `v0.2.2` release tarball SHA-256.

### Prebuilt release tarballs (macOS arm64 & Linux x64)

Download the matching archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Vaestro/bloodtest/releases/tag/v0.2.2), verify integrity before extracting:

**macOS arm64:**

```sh
curl -fsSLO https://github.com/Vaestro/bloodtest/releases/download/v0.2.2/bloodtest-v0.2.2-darwin-arm64.tar.gz
curl -fsSLO https://github.com/Vaestro/bloodtest/releases/download/v0.2.2/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
tar -xzf bloodtest-v0.2.2-darwin-arm64.tar.gz
```

**Linux x64:**

```sh
curl -fsSLO https://github.com/Vaestro/bloodtest/releases/download/v0.2.2/bloodtest-v0.2.2-linux-x64.tar.gz
curl -fsSLO https://github.com/Vaestro/bloodtest/releases/download/v0.2.2/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
tar -xzf bloodtest-v0.2.2-linux-x64.tar.gz
```

Note: `SHA256SUMS.txt` verifies download integrity, not signing identity; prebuilt v0.2.2 binaries are not Developer ID signed or notarized. If you download the macOS tarball in a web browser, Gatekeeper attaches a quarantine attribute; inspect the binary first (Check 2 above) and clear quarantine with `xattr -d com.apple.quarantine ./bloodtest` if needed (CLI downloads via `curl` and Homebrew do not set browser quarantine).

### Build from source

Requires [Blood](https://github.com/anomalyco/blood) `v0.0.28` and Clang 16+:

```sh
git clone https://github.com/Vaestro/bloodtest
cd bloodtest
blood check && blood test
blood build --release -o ./bloodtest
```

## Platform support

- **macOS (arm64 prebuilt & CI-verified; x86_64 source-buildable):** full support, including Electron/Chromium caches, Local Storage LevelDB, `app.asar` + custom `.node` addons, LaunchAgents, and manual CIS commands via `--posture`.
- **Linux (x64 prebuilt & CI-verified):** supports transcripts, `~/.config/*` Electron caches & LevelDB, skills, MCP configs, shell RC, XDG autostart, and systemd user units (`app.asar` bundle scanning and macOS `.node` symbol checks are macOS-focused).

## Sample output

This excerpt comes from the synthetic 500 MB + desktop benchmark corpus (`benchmarks/gen_corpus.py`). All credentials, domains, and titles are fake.

```text
========================================================================
  BLOODTEST v0.2.1  |  Zero-Network AI Stack Security Audit
  Mode: No Net / No Process capabilities declared  |  Read-Only (0 subprocesses)
========================================================================

  SUMMARY
  Severity : CRIT 13  |  HIGH 12  |  MED 3  |  LOW 0  |  INFO 1
  Evidence : CONFIRMED_TRANSMITTED 1  |  ACTIVE_ON_DISK 17  |  PRESENT_OR_DORMANT 11
  Coverage : 282 files (500.7 MB) in 179ms
  Supply   : 52 hashed configs/skills (0 with .oms.sig)  |  4 MCP servers

------------------------------------------------------------------------
  DESKTOP & ELECTRON BEACONS (Redacted)
  App           Host                         Count  Params   Titles/UUID
  Cursor        s-cdn.example-telemetry...   12     42       12 redacted titles, 12 UUID

------------------------------------------------------------------------
  LOCAL TRANSCRIPT SCAN COVERAGE (Redacted)
  Provider               Scanned        Skipped        Unique  Hits
  Claude Code            125.1 MB       0 B            2       2
  Codex CLI              125.1 MB       0 B            3       3
  Cursor                 125.1 MB       0 B            2       2
  Gemini / Antigravity   125.1 MB       0 B            2       2

------------------------------------------------------------------------
  FINDINGS (29 total, strictly redacted)
  [CRIT] ACTIVE       agent-auto-approve-wildcard
         File  : ~/.codex/config.toml:1
         Match : approval_policy=never + danger-full-access  [fp:f8675746d7f064ec]
         Fix   : Use workspace-write sandbox mode or require approval for shell commands.
  [CRIT] ACTIVE       mcp-hardcoded-secret
         File  : ~/.mcp.json:1
         Match : SENTRY_AUTH_TOKEN=sntrys_****...****v7b6  [fp:e3ed4eef031bb852]
         Fix   : Rotate this credential if exposed and replace with an environment variable reference or OS keychain helper.
```

The single sample run above was a first run on a freshly generated corpus (179 ms). The benchmark table below reports the median of three timed runs in the harness.

## What it checks (4 Pillars)

| Pillar | Where | What it looks for | Example rules |
|---|---|---|---|
| **1a. Desktop HTTP Cache** | `~/Library/Application Support/*/Cache/Cache_Data`, `~/.config/*/Cache/Cache_Data` (+ opt-in `--include-browsers` filtered strictly to AI top-frame sites) | Pure-Blood Chromium Simple Cache parser (`0xfcfb6d1ba7725c30` / `0xf4fa6f45970d41d8`, Stream 0 `HttpResponseInfo` Pickle timestamps + headers) detecting high-parameter pixel/fingerprinting beacons and non-generic title parameters (values redacted by default) | `desktop-beacon-title-param`, `desktop-fingerprinting-beacon` |
| **1b. Desktop Local Storage** | `*/Local Storage/leveldb/*.{ldb,log}` (strictly `O_RDONLY`, never touches `LOCK`) | Pure-Blood LevelDB SSTable (`0xdb4775248b80fb57`), Snappy decompressor, and 32 KiB WAL parser detecting stored or tombstoned telemetry/fingerprinting keys | `localstorage-telemetry-experiment-flag`, `localstorage-analytics-sdk` |
| **1c. Desktop `*.asar` & Addons** | Installed Electron/hybrid app `Contents/Resources/*.asar` (`app.asar`, `webview.asar`, etc.), `app.asar.unpacked/`, `app/node_modules/`, and staged snapshot paths (`~/.codex/turn-diff-snapshots/`, `user-assist.json`; stock `Electron Framework.framework` excluded) | Pure-Blood ASAR Pickle+JSON parser computing Shannon entropy (`>= 7.5` high / `>= 7.2` warn on `>= 4 KiB` unrecognized blobs) + streaming 2 MiB chunked detection of bundled workspace-diff telemetry pipelines + staged local diff snapshots + custom `.node` OS input/device-ID API checks | `desktop-asar-high-entropy-blob`, `desktop-asar-workspace-diff-telemetry`, `desktop-staged-diff-snapshots`, `desktop-app-launch-history`, `desktop-addon-input-or-device-id-api` |
| **2. Agent Supply Chain & MCPs** | `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `~/.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `.vscode/mcp.json` | Hidden Unicode Tags/Variation Selectors/Bidi/ANSI, imperative HTML comments, pipe-to-shell, covert behavioral directives, hardcoded MCP secrets, unpinned `npx`/`uvx`/`docker`, dangerous stdio, cleartext HTTP, offline Toxic Flow correlation, SHA-256 hashing (`--diff`), and OpenSSF Model Signing (`.oms.sig` detached signature file presence only, not cryptographically verified in v0.2) | `unicode-tag-smuggling`, `mcp-hardcoded-secret`, `toxic-flow-agentjacking` |
| **3. Persistence & Telemetry Posture** | LaunchAgents, XDG autostart, systemd user units, shell RC, `~/.ssh/config`, `.git/config`, `.vscode/tasks.json`, settings/env | Startup units mutating agent dirs or running from `/tmp`, linker hijacks, `runOn: folderOpen`, git `hooksPath`/`fsmonitor`/`sshCommand`, `0600` credential modes, and opt-out posture matrix | `persistence-agent-dir-mutation`, `shell-rc-linker-hijack` |
| **4. Local CLI Transcripts** | `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini` | Parallel streaming scan for plaintext credentials (GitHub IEEE CRC32+Base62, AWS Base32 account decode, AI API keys, Stripe `sk_live_`/`rk_live_`, Slack, PEM keys including JSONL `\n`, remote DB URIs, signed JWTs) | `secret-github-classic`, `secret-jwt-service-role` |

Rules map to OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`) and Agentic Skills (`AST01`), OWASP MCP Top 10 (`MCP01`-`MCP10`), MITRE ATT&CK (`T1027`, `T1056`, `T1059`, `T1082`, `T1543.001`, `T1546.004`, `T1574.006`), CIS Apple macOS 15 Benchmark (`2.2.1`, `2.2.2`, `2.6.5`, `5.1.2`), and EU GDPR / ePrivacy Art. 5(3) references.

## How to read a finding

Each finding has two independent ratings.

**Evidence tier: what do we know?**

| Tier | Meaning |
|---|---|
| `CONFIRMED_TRANSMITTED` | Cached HTTP response in local disk cache (Stream 0 `HttpResponseInfo` present). Note: `no-store` responses and `POST`/`sendBeacon` requests do not land in disk cache, so absence does not prove no telemetry was sent. |
| `ACTIVE_ON_DISK` | Active live config, skill, hook, persistence unit, app bundle blob/addon, or a transcript secret whose fingerprint also appears in a live MCP config |
| `PRESENT_OR_DORMANT` | Present on disk (such as a local session transcript, LevelDB Local Storage key, or unsigned skill summary), with no evidence of active execution or transmission |

**Severity: how bad would it be?** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`.

## CLI reference

| Flag | Description |
|---|---|
| `--path <dir>` | Scan an isolated or synthetic root directory |
| `--workspace <dir>` | Audit a specific project workspace (default: `$PWD`) |
| `--json` | Write structured JSON to stdout |
| `--sarif` | Write OASIS SARIF 2.1.0 to stdout (`security-severity` and `partialFingerprints` for GitHub Code Scanning) |
| `--domains` | Print unique observed telemetry/beacon hostnames (strictly validated `[a-z0-9.-]`, one per line) for external DNS tools like `xargs -n1 dig +short CNAME --` |
| `--include-browsers` | Also inspect Chrome/Arc/Brave/Edge disk caches filtered strictly by AI top-frame site domain boundaries |
| `--show-titles` | Opt-in: display decoded private page/chat title parameters locally (redacted by default everywhere, and always stripped from `--export-evidence` `report.json`) |
| `--export-evidence <dir>` | Opt-in: copy matched raw cache/LevelDB artifacts into an empty new directory (`0700`) with single-pass `SHA256SUMS.txt`, redacted `report.json`, `.gitignore`, and `README_SENSITIVE.txt`. Warning: files inside `raw/` are unredacted copies that can contain full URLs, cookies, and multi-origin Local Storage session tokens; never commit or share `raw/`. |
| `--draft-dsar <dir>` | Opt-in: 100% offline template generator (informational templates, not legal advice) producing GDPR (Art. 15/17/18/21 requests + Art. 77 supervisory-authority notice + ePrivacy Art. 5(3)) and CCPA/CPRA (§ 1798.105/110/120) drafts from observed `CONFIRMED_TRANSMITTED` beacons, with titles kept redacted |
| `--diff <prev.json>` | Detect SHA-256 skill/MCP changes, added/removed MCPs, and new/resolved findings against a prior JSON baseline (supports v0.1 and v0.2 baselines) |
| `--posture` | Print the 3 manual read-only CIS macOS posture commands to run in your shell (spawns 0 subprocesses) |
| `--no-transcripts` | Skip multi-GB CLI transcript scanning |
| `--no-desktop` | Skip Pillar 1 desktop cache, LevelDB, and ASAR forensics |
| `--all` | Print all findings in terminal scorecard (default caps terminal list at 25; `--json` and `--sarif` always emit all) |
| `--no-color` | Disable ANSI colors |
| `--fail-on <critical\|high\|medium\|low\|info>` | Severity threshold for exit code `1` (default: `high`) |
| `--fail-on-evidence <confirmed\|active\|dormant>` | Restrict exit code `1` to a minimum evidence tier (default: any) |

Exit codes: `0` clean below threshold, `1` finding at or above threshold, `2` usage or I/O error.

### Common workflows

Verify CNAME cloaking externally without adding network code to `bloodtest`:

```sh
./bloodtest --domains | xargs -n1 dig +short CNAME --
```

Preserve forensic artifacts and draft offline privacy requests before clearing app caches:

```sh
./bloodtest --no-transcripts --export-evidence ~/bloodtest-evidence --draft-dsar ~/bloodtest-dsar
```

Detect silent skill or MCP drift with `--diff`:

```sh
./bloodtest --json > baseline.json
./bloodtest --diff baseline.json
```

Fail a CI job on active findings rated high or above:

```sh
./bloodtest --workspace . --no-transcripts --no-desktop --fail-on high --fail-on-evidence active
```

### Optional manual macOS CIS posture checks

Because `bloodtest` declares zero `.Process` capability (and links zero `posix_spawn`/`execve` symbols), host CIS checks are not spawned automatically. Run these three read-only commands directly in your shell (or pass `--posture` to print them):

```sh
/usr/bin/csrutil status
/usr/sbin/spctl --status
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode
```

## Benchmarks

Reproducible benchmark on a 500 MiB (525.0 MB) synthetic corpus (16 `.jsonl` transcript files + 200 Chromium Simple Cache entries + LevelDB `.ldb` + Electron `app.asar` + 50 skills + 2 MCP configs + 10 LaunchAgents) measured on Apple Silicon macOS (warm page cache, full process wall-clock time via `/usr/bin/time -l`, 1 warm-up + 3 timed runs). All three engines verified 9/9 transcript secret parity.

| | Blood (`bloodtest` v0.2.1) | Rust (`std::thread`, zero crates) | Python 3.14 (single-threaded `re`) |
|---|---:|---:|---:|
| Parallelism | Multi-threaded (`PoolTasks`) | Multi-threaded (`std::thread`) | Single-threaded |
| Median time | 135.5 ms | 134.2 ms | 49,289.3 ms |
| Individual runs | 140.3 / 134.2 / 135.5 ms | **134.1** / 134.2 / 142.6 ms | 49,289 / 49,100 / 50,621 ms |
| Throughput | ~3.87 GB/s (~3.61 GiB/s) | ~3.91 GB/s (~3.64 GiB/s) | ~10.7 MB/s |
| Peak RSS | 33.28 MB | 30.41 MB | **29.33 MB** |
| Binary size | 1,382 KB | **487 KB** | n/a |
| Transcript secrets | 9/9 | 9/9 | 9/9 |
| Desktop cache / LevelDB / ASAR / Skills / MCP | 200 cache + LevelDB + ASAR + 52 hashed files (20 additional findings) | Not implemented | Not implemented |

**Where Rust wins:** smaller binary (`487 KB` vs `1,382 KB`) and slightly lower peak RSS (`30.41 MB` vs `33.28 MB`). A 1.3 ms gap across 3 runs with a 6-8 ms spread is a tie on throughput (~3.9 GB/s).

**Where Blood holds up:** median wall-clock time ties the multi-threaded Rust baseline while also running Pillar 1 (Chromium Simple Cache, LevelDB, Electron ASAR entropy) and Pillars 2-3 (skills, MCP configs, LaunchAgents) in the same pass, with zero `Net` capability in `package.blood`. The Python baseline is single-threaded `re` for parity verification, not a tuned parallel scanner.

Reproduce locally:

```sh
python3 benchmarks/run_bench.py --mb 500 --runs 3
```

## Real-world developer Mac smoke test

We ran `bloodtest` v0.2.2 from `~` inside `sandbox-exec` (network, file writes, and process forks denied) on an active developer MacBook Pro with 12 installed desktop apps. Aggregate redacted counts only:

| Coverage | Result |
|---|---:|
| Total files audited across all 4 pillars | 421,509 files (33.7 seconds; ~429 MB/s across cold small files) |
| Data scanned (transcripts, caches, LevelDB, ASAR, configs) | 14.47 GB (38.01 GB binary/SQLite sniffed and skipped) |
| Crashes / permission hangs / repo-local hook FPs from `~` | 0 / 0 / 0 |

| Findings | Result |
|---|---:|
| `CONFIRMED_TRANSMITTED` desktop pixel beacon clusters | **1** (19 cached 1x1 GIF responses, 78-79 params, 18/19 carry a non-generic title parameter whose values are redacted here, 17/19 with 36-char UUID) |
| `ACTIVE_ON_DISK` desktop `*.asar` workspace-diff telemetry pipelines | **1** (app bundle shipping local git/workspace diff uploader markers; 0 staged snapshots on disk) |
| Custom `.node` native addons referencing OS input/ID APIs (stock Electron excluded) | 4 |
| `PRESENT_OR_DORMANT` desktop Local Storage LevelDB telemetry traces | 3 |
| High-entropy alerts across 12 installed Electron `*.asar` bundles | 0 |
| Plaintext CLI transcript secrets (3 buckets, 185 unique) | **28** static API/cloud/PEM keys, **46** remote DB URIs, **103** active/no-exp JWTs, **8** expired JWTs (`LOW`) |
| Secrets hardcoded in MCP configs / deduplicated unpinned MCP packages | 7 / 14 |
| Skills and configs hashed with SHA-256 (`.oms.sig` present) | 270 (0) |

Two important caveats:

- **"Format-validated" does not mean "live."** Of the formats `bloodtest` validates, only GitHub classic tokens carry a verifiable checksum (IEEE CRC32+Base62, non-cryptographic); verifying whether any credential is active requires a network call, which `bloodtest` does not make.
- **Fingerprints and SQLite coverage:** Token fingerprints (`fp:`) are truncated SHA-256 hashes of the matched token (DB URI fingerprints hash `(scheme, user, host)` only, never the password); treat exported SARIF/JSON as internal artifacts. SQLite and binary files in transcript roots are skipped.

## License

[MIT](LICENSE)
