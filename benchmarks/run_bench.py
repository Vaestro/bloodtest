#!/usr/bin/env python3
"""
Reproducible Blood vs Rust vs Python benchmark harness with strict parity verification.
Measures wall-clock median (3 runs after 1 warm-up), throughput (MB/s), peak RSS (/usr/bin/time -l),
binary size, and asserts identical unique transcript secret counts across all 3 engines.
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time


def run_timed(cmd: list[str]) -> tuple[float, int, str, int]:
    t0 = time.perf_counter()
    # macOS /usr/bin/time -l prints maximum resident set size in bytes on stderr
    full_cmd = ["/usr/bin/time", "-l"] + cmd
    proc = subprocess.run(full_cmd, capture_output=True, text=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    rss_bytes = 0
    for line in proc.stderr.splitlines():
        m = re.search(r"(\d+)\s+maximum resident set size", line)
        if m:
            rss_bytes = int(m.group(1))
            break
    return dt_ms, rss_bytes, proc.stdout, proc.returncode


def bench_engine(name: str, cmd: list[str], runs: int, bin_path: str | None) -> dict:
    # Warm-up run
    _, _, out0, rc0 = run_timed(cmd)
    if rc0 not in (0, 1):
        raise RuntimeError(f"{name} warm-up failed rc={rc0}")

    times = []
    rss_list = []
    last_out = out0
    for _ in range(runs):
        dt, rss, out, rc = run_timed(cmd)
        if rc not in (0, 1):
            raise RuntimeError(f"{name} run failed rc={rc}")
        times.append(dt)
        rss_list.append(rss)
        last_out = out

    data = json.loads(last_out)
    if name == "bloodtest":
        bytes_scanned = sum(p["bytes_scanned"] for p in data["provider_storage"])
        unique_secrets = sum(p["unique_secrets"] for p in data["provider_storage"])
        total_findings = data["summary"]["total_findings"]
    else:
        bytes_scanned = data["bytes_scanned"]
        unique_secrets = data["unique_transcript_secrets"]
        total_findings = unique_secrets

    med_ms = statistics.median(times)
    med_rss_mb = statistics.median(rss_list) / (1024 * 1024)
    mb_per_sec = (bytes_scanned / (1024 * 1024)) / (med_ms / 1000.0) if med_ms > 0 else 0.0
    bin_kb = (os.path.getsize(bin_path) / 1024.0) if bin_path and os.path.exists(bin_path) else 0.0

    return {
        "engine": name,
        "median_ms": round(med_ms, 1),
        "all_ms": [round(x, 1) for x in times],
        "throughput_mb_s": round(mb_per_sec, 1),
        "peak_rss_mb": round(med_rss_mb, 2),
        "binary_kb": round(bin_kb, 1),
        "bytes_scanned": bytes_scanned,
        "unique_transcript_secrets": unique_secrets,
        "total_findings": total_findings,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="benchmarks/corpus")
    ap.add_argument("--mb", type=int, default=256)
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    repo = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
    corpus = os.path.join(repo, args.corpus)

    print(f"Generating {args.mb} MB synthetic corpus at {corpus}...", file=sys.stderr)
    gen_out = subprocess.check_output(
        [sys.executable, os.path.join(repo, "benchmarks", "gen_corpus.py"), "--out", corpus, "--mb", str(args.mb)],
        text=True,
    )
    gen_meta = json.loads(gen_out)

    rust_bin = os.path.join(repo, "benchmarks", "rust", "target", "release", "bloodtest_rust_baseline")
    if not os.path.exists(rust_bin):
        print("Building Rust release baseline...", file=sys.stderr)
        subprocess.check_call(
            ["cargo", "build", "--release", "--offline"],
            cwd=os.path.join(repo, "benchmarks", "rust"),
            stdout=sys.stderr,
        )

    blood_bin = os.path.join(repo, "bloodtest")
    if not os.path.exists(blood_bin):
        raise RuntimeError("Build ./bloodtest first with: blood build --release -o ./bloodtest")

    results = [
        bench_engine("bloodtest", [blood_bin, "--path", corpus, "--json"], args.runs, blood_bin),
        bench_engine("rust", [rust_bin, "--path", corpus], args.runs, rust_bin),
        bench_engine("python", [sys.executable, os.path.join(repo, "benchmarks", "python_baseline.py"), "--path", corpus], args.runs, None),
    ]

    # Assert strict parity on unique transcript secrets!
    expected = gen_meta["seeded_unique_transcript_secrets"]
    for r in results:
        if r["unique_transcript_secrets"] != expected:
            print(f"PARITY MISMATCH: {r['engine']} found {r['unique_transcript_secrets']} secrets, expected {expected}", file=sys.stderr)
            sys.exit(1)

    report = {
        "corpus": gen_meta,
        "parity_verified": True,
        "results": results,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
