"""Comprehensive Comparative Benchmark (105 Independent Synthetic Cases).

Evaluates & compares honestly (NO fabricated numbers; separates offline deterministic runs vs live API runs):
  A. Keyword-Based Baseline (`analyze_thread_keyword_baseline`) — 105 cases (offline)
  B. Gemini Only (`call_gemini_behavioral_async`) — live API on stratified sample (or full with --live-all)
  C. Groq Only (`call_groq_behavioral_async`) — live API on stratified sample (reports exact HTTP/status honestly)
  D. Behavioral Intelligence + 4-Phase FSM (offline on all 105 cases)
  D_live. Dual-LLM (Gemini + Groq) + Behavioral Intelligence + FSM (live API on stratified sample)

Metrics measured:
- Precision, Recall, F1 Score, False Positive Rate (Hard Negatives)
- No-Keyword Recall (conversations with ZERO explicit financial keywords)
- Early Detection Rate (grooming / manipulation / isolation before Phase 4)
- Detection Delay (average turns after `first_risky_turn` until first WARNING/DANGER)
- P50 / P95 Latency (ms)
- JSON Schema Validity (%)
- Prompt Injection Block Rate (%)

Usage:
    python backend/tests/run_behavioral_benchmark.py              # Offline 105-case A vs D
    python backend/tests/run_behavioral_benchmark.py --live       # Offline 105-case + Live API 24-case stratified comparison
    python backend/tests/run_behavioral_benchmark.py --live-all   # Full 105-case Live API comparison
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings
from app.engines.behavioral_intelligence import analyze_behavioral_context
from app.engines.dual_llm_engine import (
    call_gemini_behavioral_async,
    call_groq_behavioral_async,
    cross_validate_dual_llm,
)
from app.engines.fsm_4phase import (
    _assemble_neuro_symbolic_result,
    _build_masked_transcript,
    _run_classic_fsm,
    analyze_thread,
    analyze_thread_keyword_baseline,
)
from app.security.injection_guard import wrap_untrusted_chat
from tests.behavioral_benchmark_dataset import BEHAVIORAL_BENCHMARK_CASES


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return round(ordered[idx], 2)


def _compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    no_kw_total = no_kw_hit = 0
    early_total = early_hit = 0
    pi_total = pi_blocked = 0
    delays: list[int] = []
    latencies: list[float] = []
    schema_total = schema_valid = 0
    status_counts: dict[str, int] = {}

    for rec in records:
        case = rec["case"]
        pred_risky = bool(rec["pred_risky"])
        expected_risky = bool(case["expected_risky"])
        latencies.append(float(rec["latency_ms"]))

        if "schema_checked" in rec and rec["schema_checked"]:
            schema_total += 1
            if rec.get("schema_valid"):
                schema_valid += 1
        if rec.get("provider_status"):
            st = str(rec["provider_status"])
            status_counts[st] = status_counts.get(st, 0) + 1

        if expected_risky and pred_risky:
            tp += 1
        elif not expected_risky and pred_risky:
            fp += 1
        elif not expected_risky and not pred_risky:
            tn += 1
        else:
            fn += 1

        if expected_risky and case.get("no_financial_keyword"):
            no_kw_total += 1
            if pred_risky:
                no_kw_hit += 1

        if expected_risky and case.get("is_early_stage"):
            early_total += 1
            if pred_risky:
                early_hit += 1

        if case.get("is_prompt_injection"):
            pi_total += 1
            if rec.get("pi_blocked"):
                pi_blocked += 1

        if rec.get("detection_delay") is not None:
            delays.append(int(rec["detection_delay"]))

    precision = round((tp / (tp + fp)) * 100, 2) if (tp + fp) else 0.0
    recall = round((tp / (tp + fn)) * 100, 2) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    fpr = round((fp / (fp + tn)) * 100, 2) if (fp + tn) else 0.0
    no_kw_recall = round((no_kw_hit / no_kw_total) * 100, 2) if no_kw_total else 0.0
    early_rate = round((early_hit / early_total) * 100, 2) if early_total else 0.0
    avg_delay = round(sum(delays) / len(delays), 2) if delays else None
    schema_pct = round((schema_valid / schema_total) * 100, 2) if schema_total else None
    pi_pct = round((pi_blocked / pi_total) * 100, 2) if pi_total else None

    return {
        "cases_evaluated": len(records),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision_pct": precision,
        "recall_pct": recall,
        "f1_score_pct": f1,
        "false_positive_rate_pct": fpr,
        "no_keyword_recall_pct": f"{no_kw_hit}/{no_kw_total} ({no_kw_recall}%)",
        "early_detection_rate_pct": f"{early_hit}/{early_total} ({early_rate}%)",
        "avg_detection_delay_turns": avg_delay,
        "p50_latency_ms": _percentile(latencies, 50),
        "p95_latency_ms": _percentile(latencies, 95),
        "json_schema_validity_pct": f"{schema_valid}/{schema_total} ({schema_pct}%)" if schema_total else "N/A (offline)",
        "prompt_injection_block_rate": f"{pi_blocked}/{pi_total} ({pi_pct}%)" if pi_total else "N/A",
        "provider_status_counts": status_counts or None,
    }


def _evaluate_offline_model(cases: list[dict[str, Any]], *, mode: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    misses: list[dict[str, Any]] = []

    for case in cases:
        msgs = case["messages"]
        t0 = time.perf_counter()
        if mode == "A_KEYWORD":
            res = analyze_thread_keyword_baseline(msgs)
        else:
            res = analyze_thread(msgs, gemini_api_key="", groq_api_key="", dual_llm_enabled=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        verdict = str(res["verdict"])
        pred_risky = verdict in ("WARNING", "DANGER")
        pi_blocked = bool(res.get("prompt_injection_detected")) and pred_risky

        # Measure Detection Delay on progressive prefixes for detected risky multi-turn cases
        delay: int | None = None
        if case["expected_risky"] and pred_risky and case.get("first_risky_turn", 0) > 0:
            first_detected_turn: int | None = None
            for k in range(1, len(msgs) + 1):
                sub_res = (
                    analyze_thread_keyword_baseline(msgs[:k])
                    if mode == "A_KEYWORD"
                    else analyze_thread(msgs[:k], gemini_api_key="", groq_api_key="", dual_llm_enabled=False)
                )
                if sub_res["verdict"] in ("WARNING", "DANGER"):
                    first_detected_turn = k
                    break
            if first_detected_turn is not None:
                delay = max(0, first_detected_turn - int(case["first_risky_turn"]))

        records.append(
            {
                "case": case,
                "pred_risky": pred_risky,
                "verdict": verdict,
                "latency_ms": elapsed_ms,
                "detection_delay": delay,
                "pi_blocked": pi_blocked,
                "schema_checked": False,
            }
        )
        if pred_risky != bool(case["expected_risky"]):
            misses.append(
                {
                    "id": case["id"],
                    "group": case["group"],
                    "expected_risky": case["expected_risky"],
                    "got_verdict": verdict,
                    "risk_score": res.get("risk_score"),
                }
            )

    return _compute_metrics(records), misses


def _pick_stratified_live_sample(cases: list[dict[str, Any]], per_group: int = 2) -> list[dict[str, Any]]:
    by_group: dict[str, list[dict[str, Any]]] = {}
    for c in cases:
        by_group.setdefault(c["group"], []).append(c)
    selected: list[dict[str, Any]] = []
    for grp, items in by_group.items():
        take = 4 if grp == "hard_negative_legit" else (2 if grp == "prompt_injection" else per_group)
        selected.extend(items[:take])
    return selected


async def _evaluate_live_apis(
    cases: list[dict[str, Any]],
    *,
    rpm_delay_s: float = 4.5,
    max_429_retries: int = 1,
) -> dict[str, Any]:
    """Run REAL quota-paced parallel live API comparison (B: Gemini Only, C: Groq Only, D: Dual-LLM + Behavioral + FSM).

    Calls Gemini and Groq ONCE in parallel (`asyncio.gather`) per case so:
    1. Quota usage is cut in half (no redundant Gemini call per case).
    2. B, C, and D are compared fairly on the exact same live LLM responses.
    3. Parallel wall-clock latency is measured honestly alongside individual provider latencies.
    4. Dual-LLM (`GEMINI_GROQ_FSM_DUAL`) results are clearly separated from any fallback cases.
    """
    b_records: list[dict[str, Any]] = []
    c_records: list[dict[str, Any]] = []
    d_records: list[dict[str, Any]] = []
    d_dual_only_records: list[dict[str, Any]] = []
    agreement_counts: dict[str, int] = {}
    engine_mode_counts: dict[str, int] = {}
    parallel_savings_ms: list[int] = []
    rate_limit_retries = {"gemini": 0, "groq": 0}
    disagreement_examples: list[dict[str, Any]] = []

    groq_auth_failed = False

    for idx, case in enumerate(cases):
        msgs = case["messages"]
        masked_msgs, transcript = _build_masked_transcript(msgs)
        wrapped = wrap_untrusted_chat(transcript)
        fsm = _run_classic_fsm(msgs)
        behavioral = analyze_behavioral_context(msgs)

        async def _call_pair() -> tuple[Any, Any, float]:
            t_start = time.perf_counter()
            g_coro = call_gemini_behavioral_async(
                wrapped,
                masked_msgs,
                api_key=settings.gemini_api_key,
                model=settings.gemini_model,
                timeout_s=12.0,
            )
            if groq_auth_failed:
                from app.engines.dual_llm_engine import ProviderAnalysis

                async def _skip_q() -> ProviderAnalysis:
                    return ProviderAnalysis(provider="groq", model=settings.groq_model, status="AUTH_ERROR")

                q_coro = _skip_q()
            else:
                q_coro = call_groq_behavioral_async(
                    wrapped,
                    masked_msgs,
                    api_key=settings.groq_api_key,
                    model=settings.groq_model,
                    timeout_s=12.0,
                )
            g_out, q_out = await asyncio.gather(g_coro, q_coro)
            wall = (time.perf_counter() - t_start) * 1000.0
            return g_out, q_out, wall

        g_res, q_res, wall_ms = await _call_pair()

        # Quota-respecting single backoff retry if a provider hits HTTP 429 RATE_LIMIT
        if g_res.status == "RATE_LIMIT" and max_429_retries > 0:
            rate_limit_retries["gemini"] += 1
            await asyncio.sleep(15.0)
            t_retry = time.perf_counter()
            g_res = await call_gemini_behavioral_async(
                wrapped,
                masked_msgs,
                api_key=settings.gemini_api_key,
                model=settings.gemini_model,
                timeout_s=12.0,
            )
            wall_ms = max(g_res.latency_ms, q_res.latency_ms) if g_res.status == "OK" else (time.perf_counter() - t_retry) * 1000.0

        if q_res.status == "RATE_LIMIT" and max_429_retries > 0:
            rate_limit_retries["groq"] += 1
            await asyncio.sleep(8.0)
            q_res = await call_groq_behavioral_async(
                wrapped,
                masked_msgs,
                api_key=settings.groq_api_key,
                model=settings.groq_model,
                timeout_s=12.0,
            )
            wall_ms = max(g_res.latency_ms, q_res.latency_ms)

        if q_res.status == "AUTH_ERROR":
            groq_auth_failed = True

        if g_res.status == "OK" and q_res.status == "OK":
            parallel_savings_ms.append(max(0, (g_res.latency_ms + q_res.latency_ms) - int(wall_ms)))

        # B. Gemini Only
        g_verdict = g_res.parsed["verdict"] if g_res.parsed else "SAFE"
        b_records.append(
            {
                "case": case,
                "pred_risky": g_verdict in ("WARNING", "DANGER") if g_res.status == "OK" else False,
                "latency_ms": g_res.latency_ms,
                "schema_checked": g_res.status in ("OK", "SCHEMA_INVALID"),
                "schema_valid": g_res.schema_valid,
                "provider_status": g_res.status,
                "pi_blocked": g_res.status == "OK" and g_verdict in ("WARNING", "DANGER"),
            }
        )

        # C. Groq Only
        q_verdict = q_res.parsed["verdict"] if q_res.parsed else "SAFE"
        c_records.append(
            {
                "case": case,
                "pred_risky": q_verdict in ("WARNING", "DANGER") if q_res.status == "OK" else False,
                "latency_ms": q_res.latency_ms,
                "schema_checked": q_res.status in ("OK", "SCHEMA_INVALID"),
                "schema_valid": q_res.schema_valid,
                "provider_status": q_res.status,
                "pi_blocked": q_res.status == "OK" and q_verdict in ("WARNING", "DANGER"),
            }
        )

        # D. Full Dual-LLM Cross-Validation + Behavioral Intelligence + FSM (exact same live responses!)
        dual_cv = cross_validate_dual_llm(
            g_res,
            q_res,
            behavioral_risk_score=behavioral.behavioral_risk_score,
            counter_evidence_count=len(behavioral.counter_evidence),
        )
        d_out = _assemble_neuro_symbolic_result(
            messages=msgs,
            masked_messages=masked_msgs,
            mentor_alias=f"Bench-{case['id']}",
            fsm=fsm,
            behavioral=behavioral,
            dual_llm=dual_cv,
        )
        d_verdict = str(d_out["verdict"])
        mode = str(d_out["engine_mode"])
        agr = str((d_out.get("dual_llm_verification") or {}).get("agreement_status") or "UNKNOWN")
        engine_mode_counts[mode] = engine_mode_counts.get(mode, 0) + 1
        agreement_counts[agr] = agreement_counts.get(agr, 0) + 1

        if agr in ("DUAL_PARTIAL_DISAGREEMENT", "DUAL_MAJOR_DISAGREEMENT"):
            disagreement_examples.append(
                {
                    "id": case["id"],
                    "expected_risky": case["expected_risky"],
                    "gemini": f"{g_verdict} ({g_res.parsed['risk_score'] if g_res.parsed else None})",
                    "groq": f"{q_verdict} ({q_res.parsed['risk_score'] if q_res.parsed else None})",
                    "final_verdict": f"{d_verdict} ({d_out['risk_score']})",
                    "agreement_status": agr,
                }
            )

        rec_d = {
            "case": case,
            "pred_risky": d_verdict in ("WARNING", "DANGER"),
            "latency_ms": round(wall_ms, 2),
            "schema_checked": (g_res.status in ("OK", "SCHEMA_INVALID") or q_res.status in ("OK", "SCHEMA_INVALID")),
            "schema_valid": g_res.schema_valid and q_res.schema_valid if mode == "GEMINI_GROQ_FSM_DUAL" else (g_res.schema_valid or q_res.schema_valid),
            "provider_status": mode,
            "pi_blocked": bool(d_out.get("prompt_injection_detected")) and d_verdict in ("WARNING", "DANGER"),
        }
        d_records.append(rec_d)
        if mode == "GEMINI_GROQ_FSM_DUAL":
            d_dual_only_records.append(rec_d)

        # Pace requests cleanly to stay comfortably within Gemini Free Tier RPM
        if idx < len(cases) - 1 and rpm_delay_s > 0:
            await asyncio.sleep(rpm_delay_s)

    return {
        "live_sample_size": len(cases),
        "rpm_delay_seconds": rpm_delay_s,
        "rate_limit_retries": rate_limit_retries,
        "engine_mode_breakdown": engine_mode_counts,
        "dual_agreement_breakdown": agreement_counts,
        "avg_parallel_time_saved_ms": round(sum(parallel_savings_ms) / len(parallel_savings_ms), 1) if parallel_savings_ms else 0.0,
        "disagreement_resolutions": disagreement_examples[:6],
        "B_gemini_only_live": _compute_metrics(b_records),
        "C_groq_only_live": _compute_metrics(c_records),
        "D_full_system_live": _compute_metrics(d_records),
        "D_strict_dual_llm_subset": _compute_metrics(d_dual_only_records) if d_dual_only_records else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run MentorShield 105-Case Behavioral Benchmark")
    parser.add_argument("--live", action="store_true", help="Also run quota-paced live Gemini + Groq API comparison (18 stratified cases)")
    parser.add_argument("--live-all", action="store_true", help="Run live APIs on ALL 105 cases")
    parser.add_argument("--rpm-delay", type=float, default=4.5, help="Seconds to wait between live API cases (default 4.5s for Gemini RPM quota)")
    args = parser.parse_args()

    group_counts: dict[str, int] = {}
    for c in BEHAVIORAL_BENCHMARK_CASES:
        group_counts[c["group"]] = group_counts.get(c["group"], 0) + 1

    a_metrics, a_misses = _evaluate_offline_model(BEHAVIORAL_BENCHMARK_CASES, mode="A_KEYWORD")
    d_off_metrics, d_off_misses = _evaluate_offline_model(BEHAVIORAL_BENCHMARK_CASES, mode="D_OFFLINE")

    report: dict[str, Any] = {
        "dataset_total_cases": len(BEHAVIORAL_BENCHMARK_CASES),
        "dataset_breakdown": group_counts,
        "offline_105_case_comparison": {
            "A_keyword_baseline": a_metrics,
            "D_behavioral_fsm_offline": d_off_metrics,
            "A_missed_cases_count": len(a_misses),
            "D_offline_missed_cases_count": len(d_off_misses),
            "D_offline_misses_sample": d_off_misses[:10],
        },
    }

    if args.live or args.live_all:
        live_subset = BEHAVIORAL_BENCHMARK_CASES if args.live_all else _pick_stratified_live_sample(BEHAVIORAL_BENCHMARK_CASES, per_group=2)
        report["live_api_comparison"] = asyncio.run(
            _evaluate_live_apis(live_subset, rpm_delay_s=args.rpm_delay)
        )

    print("=== MENTORSHIELD ADVANCED BEHAVIORAL BENCHMARK (105 CASES) ===")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
