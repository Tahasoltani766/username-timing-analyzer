"""
Command-line entry point.

Usage example:

    timing-enum-analyzer \\
        --url https://target.example.com/login \\
        --username-field user --password-field pass \\
        --users-file candidates.txt \\
        --baseline-users fake_user_aaa fake_user_bbb fake_user_ccc \\
        --samples 25 --baseline-samples 60 \\
        --min-delay 0.3 --max-delay 0.8 \\
        --output-format table
"""

import argparse
import sys
from typing import List

from .analyzer import TimingAnalyzer
from .config import RunConfig, TargetConfig
from .reporter import write_results
from .sampler import AbortedError, Sampler


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="timing-enum-analyzer",
        description=(
            "Timing-based username enumeration analyzer for AUTHORIZED "
            "penetration testing engagements only."
        ),
    )

    target = p.add_argument_group("Target")
    target.add_argument("--url", required=True, help="Login endpoint URL")
    target.add_argument("--method", default="POST", choices=["GET", "POST"])
    target.add_argument("--username-field", default="username")
    target.add_argument("--password-field", default="password")
    target.add_argument("--fixed-password", default="Th1sIsN0tARealPassword!23",
                         help="Password value sent on every attempt (kept invalid/constant)")
    target.add_argument("--header", action="append", default=[],
                         help="Extra header as 'Key: Value' (repeatable)")
    target.add_argument("--cookie", action="append", default=[],
                         help="Extra cookie as 'name=value' (repeatable)")
    target.add_argument("--proxy", default=None, help="e.g. http://127.0.0.1:8080 (for Burp/ZAP)")
    target.add_argument("--insecure", action="store_true", help="Disable TLS verification")
    target.add_argument("--timeout", type=float, default=10.0)

    csrf = p.add_argument_group("CSRF handling (optional)")
    csrf.add_argument("--csrf-url", default=None)
    csrf.add_argument("--csrf-field", default=None)
    csrf.add_argument("--csrf-regex", default=None,
                       help=r"Regex with one capture group, e.g. 'name=\"csrf\" value=\"([^\"]+)\"'")

    users = p.add_argument_group("Usernames")
    users.add_argument("--users-file", required=True,
                        help="Path to a file with one candidate username per line")
    users.add_argument("--baseline-users", nargs="+", required=True,
                        help="Usernames known/assumed NOT to exist, used to build the timing baseline")

    run = p.add_argument_group("Run behavior")
    run.add_argument("--samples", type=int, default=20,
                      help="Measurements per candidate username")
    run.add_argument("--baseline-samples", type=int, default=40,
                      help="Total measurements spread across baseline usernames")
    run.add_argument("--concurrency", type=int, default=1,
                      help="Reserved for future parallel sampling (currently sequential)")
    run.add_argument("--min-delay", type=float, default=0.3)
    run.add_argument("--max-delay", type=float, default=0.9)
    run.add_argument("--warmup", type=int, default=3)
    run.add_argument("--z-threshold", type=float, default=2.0)
    run.add_argument("--p-threshold", type=float, default=0.01)
    run.add_argument("--effect-size", type=float, default=0.8,
                      help="Minimum Cohen's d to call a difference meaningful")
    run.add_argument("--no-abort-on-status-change", action="store_true",
                      help="Don't stop automatically if HTTP status codes change mid-run")

    out = p.add_argument_group("Output")
    out.add_argument("--output-format", default="table", choices=["table", "json", "csv"])
    out.add_argument("--output-file", default=None)
    out.add_argument("--quiet", action="store_true", help="Suppress per-request progress output")

    p.add_argument("--yes-i-am-authorized", action="store_true",
                    help="Required flag confirming you have written authorization to test this target")

    return p


def _parse_kv_list(items: List[str], sep: str) -> dict:
    result = {}
    for item in items:
        if sep not in item:
            continue
        k, v = item.split(sep, 1)
        result[k.strip()] = v.strip()
    return result


def _load_usernames(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.yes_i_am_authorized:
        print(
            "[!] Refusing to run: pass --yes-i-am-authorized to confirm you have\n"
            "    explicit written authorization to test this target. This tool\n"
            "    generates many login attempts and can trigger account lockouts\n"
            "    or alert monitoring systems. Use only within an authorized scope.",
            file=sys.stderr,
        )
        return 2

    headers = _parse_kv_list(args.header, ":")
    cookies = _parse_kv_list(args.cookie, "=")

    target = TargetConfig(
        url=args.url,
        method=args.method,
        username_field=args.username_field,
        password_field=args.password_field,
        fixed_password=args.fixed_password,
        headers=headers,
        cookies=cookies,
        proxy=args.proxy,
        verify_tls=not args.insecure,
        timeout=args.timeout,
        csrf_url=args.csrf_url,
        csrf_field=args.csrf_field,
        csrf_regex=args.csrf_regex,
    )

    run_cfg = RunConfig(
        samples_per_user=args.samples,
        baseline_samples=args.baseline_samples,
        concurrency=args.concurrency,
        min_delay=args.min_delay,
        max_delay=args.max_delay,
        warmup_requests=args.warmup,
        confidence_z=args.z_threshold,
        abort_on_status_change=not args.no_abort_on_status_change,
        output_format=args.output_format,
        output_file=args.output_file,
    )

    try:
        candidate_users = _load_usernames(args.users_file)
    except OSError as exc:
        print(f"[!] Could not read users file: {exc}", file=sys.stderr)
        return 2

    if not candidate_users:
        print("[!] No candidate usernames loaded.", file=sys.stderr)
        return 2

    def progress(username, i, total):
        if not args.quiet:
            print(f"\r[*] {username}: sample {i}/{total}", end="", file=sys.stderr)

    sampler = Sampler(target, run_cfg, on_progress=progress)

    try:
        print("[*] Collecting baseline samples from known-invalid usernames...", file=sys.stderr)
        baseline_sets = sampler.run_baseline(args.baseline_users)
        print("\n[*] Baseline collection complete.", file=sys.stderr)

        analyzer = TimingAnalyzer(
            baseline_samples=baseline_sets,
            p_value_threshold=args.p_threshold,
            min_effect_size=args.effect_size,
            z_threshold=args.z_threshold,
        )

        print(
            f"[*] Baseline: mean={analyzer.baseline_mean:.2f}ms "
            f"stdev={analyzer.baseline_std:.2f}ms (n={len(analyzer.baseline_raw)})",
            file=sys.stderr,
        )

        print("[*] Testing candidate usernames...", file=sys.stderr)
        candidate_sets = sampler.run_candidates(candidate_users)
        print("\n[*] Candidate collection complete.\n", file=sys.stderr)

    except AbortedError as exc:
        print(f"\n[!] Aborted: {exc}", file=sys.stderr)
        return 1
    finally:
        sampler.close()

    results = [analyzer.analyze(s) for s in candidate_sets]
    results.sort(key=lambda r: r.z_score, reverse=True)

    write_results(results, run_cfg.output_format, run_cfg.output_file)

    flagged = [r for r in results if r.verdict == "likely_valid_username"]
    if flagged:
        print(
            f"\n[!] {len(flagged)} username(s) flagged as likely valid based on "
            "timing analysis. Verify manually before including in the report.",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
