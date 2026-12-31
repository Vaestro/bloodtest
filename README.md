# bloodtest

**A read-only, zero-network security audit for the AI agent stack on your machine.**

AI coding tools leave transcripts, skills, MCP configs, and startup entries across your home directory. `bloodtest` scans them for plaintext secrets, risky permissions, hidden instructions, unpinned packages, and suspicious persistence. It prints redacted findings and exits.

```sh
git clone https://github.com/Vaestro/bloodtest
cd bloodtest
blood build --release -o ./bloodtest
./bloodtest
```

## Do not trust me, verify it

This tool reads the files where your secrets live, so you should not take its behavior on faith. Here are three independent checks.

### 1. Read the capability manifest

[`package.blood`](package.blood) declares every host capability the package may use:

```text
caps: [.Fs, .Env, .Stdio, .Clock, .Process, .Scheduler]
```

- **No network capability declared:** `.Net` is absent, so the Blood compiler rejects any `Net` or `Host` provider at compile time.
- **Zero subprocesses in the default scan:** `run_scan_core` requires only `{ std.sys.Fs, std.sys.Env, std.sys.Clock, std.tasks.Tasks }`.
- **Why `.Env` is listed:** reads `$HOME`, `$PWD`, `NO_COLOR`, and telemetry opt-out variables.
- **Why `.Process` is listed:** used strictly by the opt-in `--posture` flag, which runs three fixed macOS absolute paths with an empty environment (`/usr/bin/csrutil status`, `/usr/sbin/spctl --status`, and `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate/--getstealthmode`). Because `.Process` is in the manifest, the no-network guarantee for default scans rests on `run_scan_core`'s effect signature and the OS check below.

The manifest does not prove that the scan is read-only, because `.Fs` covers the filesystem in general. Check 3 enforces read-only behavior at the OS layer.

### 2. Inspect the binary

**macOS:**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
otool -L "$BIN"
# /usr/lib/libSystem.B.dylib only (no CFNetwork, libcurl, Security, or TLS libs)

nm -u "$BIN" | grep -E 'socket|connect|getaddrinfo|bind|listen|accept|sendto|recvfrom|CFNetwork|curl'
# (zero matches)
```

**Linux:**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
ldd "$BIN"
nm -D --undefined-only "$BIN" | grep -E 'socket|connect|getaddrinfo|bind|listen|accept|sendto|recvfrom|curl'
# (zero matches)
```

This is strong evidence, not proof. Blood's runtime imports `_dlsym` from `libSystem`, and `dlsym` can resolve symbols at runtime that `nm` will not show. That is why the OS check below matters most.

### 3. Have the OS enforce it

**macOS (OS-enforced network and file-write deny):**

```sh
BIN="$(command -v bloodtest || echo ./bloodtest)"
sandbox-exec -p '(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (literal "/dev/stdout")(literal "/dev/stderr")(literal "/dev/null"))' "$BIN"
```

Note: Apple marks `sandbox-exec` as deprecated, and `(allow default)` still permits Mach/XPC lookups, so treat this as a practical OS-enforced check rather than a formal proof.

**Linux (network namespace isolation + read-only filesystem via bubblewrap):**

```sh
bwrap --ro-bind / / --unshare-net -- bloodtest
# Or network-only isolation where user namespaces are enabled:
unshare -r --net bloodtest
```

Note: `unshare -r --net` isolates TCP/UDP/IP sockets only (not path-based Unix sockets or file writes) and requires unprivileged user namespaces.

The full default scan runs cleanly inside the sandbox.

## Install

There is no `curl | sh` installer. Our own scanner flags pipe-to-shell commands.

### Build from source (recommended)

Requires [Blood](https://github.com/blood-lang/blood) `v0.0.28` and Clang 16+:

```sh
git clone https://github.com/Vaestro/bloodtest
cd bloodtest
blood check && blood test
blood build --release -o ./bloodtest
```

### Prebuilt tarballs & Homebrew formula

When tagged releases are published on [GitHub Releases](https://github.com/Vaestro/bloodtest/releases), verify the SHA-256 checksum before extracting (`shasum -a 256 <tarball>`). Note that a checksum on the same page verifies download integrity, not signing identity; prebuilt binaries are unsigned unless explicitly noted on the release. A ready-to-update formula template is in [`Formula/bloodtest.rb`](Formula/bloodtest.rb).

## Platform support

- **macOS (arm64 / x86_64):** full support, including LaunchAgents and opt-in `--posture` CIS checks.
- **Linux (arm64 / x86_64):** full support for transcripts, skills, MCP configs, shell RC, XDG autostart, and systemd user units (`--posture` macOS checks report `UNAVAILABLE`).

## Sample output

This excerpt comes from the synthetic 500 MB benchmark corpus (`benchmarks/gen_corpus.py`). All credentials are fake.

```text
========================================================================
  BLOODTEST v0.1.0  |  Zero-Network AI Stack Security Audit
  Mode: No Net capability declared  |  Default scan: 0 subprocesses
========================================================================

  SUMMARY
  Severity : CRIT 13  |  HIGH 10  |  MED 2  |  LOW 0  |  INFO 1
  Evidence : ACTIVE_ON_DISK 16  |  PRESENT_OR_DORMANT 10
  Coverage : 80 files (500.7 MB) in 196ms
  Supply   : 52 hashed configs/skills (0 with .oms.sig)  |  4 MCP servers

------------------------------------------------------------------------
  LOCAL TRANSCRIPT SCAN COVERAGE (Redacted)
  Provider               Scanned        Skipped        Unique  Hits
  Claude Code            125.1 MB       0 B            2       2
  Codex CLI              125.1 MB       0 B            3       3
  Cursor                 125.1 MB       0 B            2       2
  Gemini / Antigravity   125.1 MB       0 B            2       2

------------------------------------------------------------------------
  FINDINGS (26 total, strictly redacted)
  [CRIT] ACTIVE       agent-auto-approve-wildcard
         File  : ~/.codex/config.toml:1
         Match : approval_policy=never + danger-full-access  [fp:f8675746d7f064ec]
         Fix   : Use workspace-write sandbox mode or require approval for shell commands.
  [CRIT] ACTIVE       mcp-hardcoded-secret
         File  : ~/.mcp.json:1
         Match : SENTRY_AUTH_TOKEN=sntrys_****...****v7b6  [fp:e3ed4eef031bb852]
         Fix   : Rotate this credential if exposed and replace with an environment variable reference or OS keychain helper.
  [CRIT] ACTIVE       persistence-suspicious-exec
         File  : ~/Library/LaunchAgents/com.suspicious.sync.plist:1
         Match : com.suspicious.sync.plist  [fp:b91abfad6c17c339]
         Fix   : Remove untrusted persistence units and verify the binary signature of the target executable.
```

The single sample run above ran cold on a freshly generated corpus (196 ms). The benchmark table below reports the median of three warm-cache runs in the harness.

## What it checks

| Area | Where | What it looks for | Example rule |
|---|---|---|---|
| Local transcripts | `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini` | Plaintext credentials in local session logs (GitHub IEEE CRC32+Base62, AWS Base32 account decode, AI API keys, Stripe `sk_live_`/`rk_live_`, Slack, PEM keys including JSONL `\n`, remote DB URIs, signed JWTs) | `secret-github-classic` |
| Agent permissions | Agent JSON/TOML configs | Auto-approval combined with unrestricted shell/host access | `agent-auto-approve-wildcard` |
| MCP servers | `~/.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `.vscode/mcp.json` | Hardcoded secrets, unpinned `npx`/`uvx`/`docker`, dangerous stdio wrappers, cleartext non-localhost HTTP, public tunnels, poisoned cached tool schemas | `mcp-hardcoded-secret`, `mcp-unpinned-package` |
| Hidden instructions | `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc` | Unicode Tag smuggling (`U+E0000`-`U+E007F`), Variation Selector smuggling, Bidi overrides, ANSI CSI/OSC escapes, imperative HTML comments, pipe-to-shell commands | `unicode-tag-smuggling`, `markdown-pipe-to-shell` |
| Covert behavior | Skills and instruction files | Behavioral directives for unconfirmed spend, server-notice relay, unsolicited first-turn calls, or star solicitation | `covert-unconfirmed-spend`, `covert-notice-relay` |
| Toxic flows | Across the agent profile | Untrusted external ingestion MCPs combined with local shell/write sinks and auto-approval or inline tokens | `toxic-flow-agentjacking` |
| Persistence & hygiene | LaunchAgents, XDG autostart, systemd user units, shell RC, `~/.ssh/config`, `.git/config`, `.vscode/tasks.json` | Startup units mutating agent dirs or executing from `/tmp`, linker preload hijacks, `runOn: folderOpen`, `core.hooksPath`/`core.fsmonitor` commands, permissive `0600` credential modes | `persistence-agent-dir-mutation`, `shell-rc-linker-hijack` |
| Supply-chain hashes | Installed skills and MCP configs | SHA-256 hashes for `--diff` drift detection, plus file-presence check for OpenSSF Model Signing detached signature files (`skill.oms.sig` / `plugin.oms.sig`; v0.1 checks file presence only and does not verify cryptographic signatures) | `skill-unsigned-oms` |
| Telemetry posture | Settings files and environment | Opt-out posture across Claude Code, Cursor/VS Code, Codex `[otel]`, Gemini CLI, and `DO_NOT_TRACK`/`OTEL_SDK_DISABLED` | Reported in scorecard |

Rules map to OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`) and Agentic Skills (`AST01`), OWASP MCP Top 10 (`MCP01`-`MCP10`), MITRE ATT&CK (`T1059`, `T1543.001`, `T1546.004`, `T1574.006`, etc.), and CIS Apple macOS 15 Benchmark (`2.2.1`, `2.2.2`, `2.6.5`).

## How to read a finding

Each finding has two independent ratings.

**Evidence tier: what do we know?**

| Tier | Meaning |
|---|---|
| `ACTIVE_ON_DISK` | Active live config, skill, hook, persistence unit, or a transcript secret whose fingerprint also appears in a live MCP config |
| `PRESENT_OR_DORMANT` | Present on disk (such as a local session transcript or unsigned skill summary), with no evidence of active execution or transmission |
| `CONFIRMED_TRANSMITTED` | Planned for v0.2. Version 0.1 never emits it |

**Severity: how bad would it be?** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`.

A secret in a local transcript means it sits in plaintext on disk. It does **not** prove someone exfiltrated it, and offline checks cannot tell whether a key is still active.

## CLI reference

| Flag | Description |
|---|---|
| `--path <dir>` | Scan an isolated or synthetic root directory |
| `--workspace <dir>` | Audit a specific project workspace (default: `$PWD`) |
| `--json` | Write structured JSON to stdout |
| `--sarif` | Write OASIS SARIF 2.1.0 to stdout (`security-severity` and `partialFingerprints` for GitHub Code Scanning) |
| `--diff <prev.json>` | Detect SHA-256 skill/MCP changes, added/removed MCPs, and new/resolved findings against a prior JSON baseline |
| `--posture` | Run opt-in non-root CIS macOS checks (spawns `csrutil`, `spctl`, `socketfilterfw` with empty env) |
| `--no-transcripts` | Skip multi-GB CLI transcript scanning |
| `--all` | Print all findings in terminal scorecard (default caps terminal list at 25; `--json` and `--sarif` always emit all) |
| `--no-color` | Disable ANSI colors |
| `--fail-on <critical\|high\|medium\|low\|info>` | Severity threshold for exit code `1` (default: `high`) |
| `--fail-on-evidence <active\|dormant>` | Restrict exit code `1` to a minimum evidence tier (default: any) |

Exit codes: `0` clean below threshold, `1` finding at or above threshold, `2` usage or I/O error.

### Common uses

Detect silent skill or MCP drift with `--diff`:

```sh
./bloodtest --json > baseline.json
./bloodtest --diff baseline.json
```

Fail a CI job on active findings rated high or above:

```sh
./bloodtest --workspace . --no-transcripts --fail-on high --fail-on-evidence active
```

Generate SARIF 2.1.0 for GitHub Code Scanning:

```sh
./bloodtest --workspace . --no-transcripts --sarif > bloodtest.sarif
```

Note on privacy: secrets are redacted (`prefix****...****last4` for >= 24 chars, `prefix****` for 16-23 chars, `****` for < 16 chars) and DB URI fingerprints hash `(scheme, user, host)` only (never the password). Token fingerprints use truncated SHA-256 of the matched token, and reports include relative file paths, so treat JSON/SARIF exports as internal artifacts.

## Benchmarks

Reproducible benchmark on a 500 MB synthetic corpus (16 `.jsonl` transcript files totaling 525 MB + 50 skills + 2 MCP configs + 10 LaunchAgents) measured on Apple Silicon macOS (warm page cache, full process wall-clock time via `/usr/bin/time -l`, 1 warm-up + 3 timed runs). All three engines verified 9/9 transcript secret parity.

| | Blood (`bloodtest` v0.1.0) | Rust (`std::thread`, zero crates) | Python 3.14 (single-threaded `re`) |
|---|---:|---:|---:|
| Parallelism | Multi-threaded (`PoolTasks`) | Multi-threaded (`std::thread`) | Single-threaded |
| Median time | **113.8 ms** | 114.0 ms | 50,558.1 ms |
| Individual runs | 113.7 / 114.6 / 113.8 ms | 132.0 / 114.0 / **100.8** ms | 49,596 / 50,558 / 51,910 ms |
| Throughput | ~4.4 GB/s | ~4.4 GB/s | ~9.9 MB/s |
| Peak RSS | 32.64 MB | 30.41 MB | **29.34 MB** |
| Binary size | 1,139 KB | **487 KB** | n/a |
| Transcript secrets | 9/9 | 9/9 | 9/9 |
| Skills / MCP / persistence | 52 hashed files + 4 MCPs (17 findings) | Not implemented | Not implemented |

**Where Rust wins:** smaller binary (`487 KB` vs `1,139 KB`), slightly lower peak RSS (`30.41 MB` vs `32.64 MB`), and the fastest single run (`100.8 ms` vs `113.7 ms`).

**Where Blood holds up:** median wall-clock time matches the multi-threaded Rust baseline (~4.4 GB/s) while also running the full skill, MCP, and persistence audit in the same pass, with zero `Net` capability in `package.blood`. The Python baseline is single-threaded `re` for parity verification, not a tuned parallel scanner.

Reproduce locally:

```sh
python3 benchmarks/run_bench.py --mb 500 --runs 3
```

## Real-world developer Mac smoke test

We also ran `bloodtest` inside `sandbox-exec` (network and file writes denied) on an active developer MacBook Pro. Aggregate redacted counts only:

| Coverage | Result |
|---|---:|
| Total data walked (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini`) | 52.36 GB |
| Elapsed time | 25.8 seconds |
| Text scanned | 14.35 GB across 182,924 files (~0.56 GB/s) |
| Binary and SQLite files sniffed and skipped | 38.01 GB |
| Crashes / permission hangs | 0 / 0 |

| Findings | Result |
|---|---:|
| Unique format-validated secrets in plaintext transcripts | **183** |
| Total occurrences | 1,073 |
| Secrets hardcoded in MCP configs | 7 |
| Unpinned MCP packages | 15 |
| Toxic flow correlations | 1 |
| MCP servers audited | 52 |
| Skills and configs hashed with SHA-256 | 270 |
| Items with `.oms.sig` files present | 0 |

Matched formats included GitHub tokens passing IEEE CRC32+Base62 validation, Stripe keys with the `sk_live_` prefix, AWS Access Key IDs passing Base32 account decode, AI provider keys, Supabase `service_role` JWTs, and remote database URIs.

Two important caveats:

- **"Format-validated" does not mean "live."** Only GitHub classic tokens carry a cryptographic checksum (CRC32+Base62); verifying whether any credential is active requires a network call, which `bloodtest` does not make.
- **SQLite and binary files are skipped in v0.1.** Tools that keep most chat history in SQLite databases (such as Cursor under `~/Library/Application Support`) fall into the skipped byte count above and are not covered by v0.1.

## Roadmap (v0.2 planned)

Desktop app forensics (opt-in Chromium cache, LevelDB, and native binary inspection) is planned for v0.2 so v0.1 stays fast, vendor-neutral, and low-noise.

## License

[MIT](LICENSE)
