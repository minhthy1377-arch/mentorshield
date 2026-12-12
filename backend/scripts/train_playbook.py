"""CLI tool to train & verify new MentorShield scam playbooks safely.

Usage:
    # List all active playbooks (built-in + custom trained)
    python backend/scripts/train_playbook.py --list

    # Train new scenarios from a JSON file & verify zero Hard-Negative regressions
    python backend/scripts/train_playbook.py --file samples/custom_playbooks_sample.json --verify-benchmark
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.engines.playbook_rag import PlaybookValidationError, playbook_rag_engine  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="MentorShield Supervised Playbook Trainer")
    parser.add_argument("--list", action="store_true", help="List all active playbooks")
    parser.add_argument("--file", type=str, help="Path to JSON file containing 1 or more playbook definitions")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate against PII, Prompt Injection, and Hard-Negative gates without saving",
    )
    parser.add_argument(
        "--verify-benchmark",
        action="store_true",
        help="Run the 61-case Security & Hard-Negative benchmark after training",
    )
    args = parser.parse_args()

    if args.list:
        pbs = playbook_rag_engine.list_playbooks()
        print(f"Active playbooks: {len(pbs)} ({playbook_rag_engine.stats()})")
        for pb in pbs:
            print(f"  - [{pb['source']:7s}] {pb['code']:28s} | {pb['severity']:8s} | {pb['title']}")
        return 0

    if not args.file:
        parser.print_help()
        return 1

    path = Path(args.file)
    if not path.exists():
        print(f"ERROR: File not found: {path}")
        return 1

    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw if isinstance(raw, list) else [raw]

    trained = 0
    rejected = 0
    for idx, item in enumerate(items, start=1):
        try:
            entry = playbook_rag_engine.train_playbook(
                code=item.get("code"),
                title=item["title"],
                scam_category=item["scam_category"],
                severity=item.get("severity", "HIGH"),
                trigger_patterns=item["trigger_patterns"],
                context_patterns=item.get("context_patterns") or [],
                example_utterances=item.get("example_utterances") or [],
                risk_explanation=item["risk_explanation"],
                counter_questions=item.get("counter_questions") or [],
                persist=not args.dry_run,
            )
            trained += 1
            mode = "VALIDATED (dry-run)" if args.dry_run else "TRAINED & ACTIVATED"
            print(f"[{idx}/{len(items)}] {mode}: {entry.code} — {entry.title}")
        except (KeyError, PlaybookValidationError) as exc:
            rejected += 1
            print(f"[{idx}/{len(items)}] REJECTED: {exc}")

    print(f"\nSummary: trained={trained}, rejected={rejected}, stats={playbook_rag_engine.stats()}")

    if args.verify_benchmark:
        tests_dir = BACKEND_DIR / "tests"
        if str(tests_dir) not in sys.path:
            sys.path.insert(0, str(tests_dir))
        from run_benchmark import run_benchmark  # noqa: E402

        report = run_benchmark()
        conv = report["conversation_metrics"]
        print(
            f"\n61-Case Security Benchmark Verification: "
            f"Precision={conv['precision_pct']}%, Recall={conv['recall_pct']}%, "
            f"FPR={conv['false_positive_rate_hard_negative_pct']}%, Failures={len(report['failures'])}"
        )
        if report["failures"]:
            return 2

    return 0 if rejected == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
