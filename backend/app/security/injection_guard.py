"""3-Layer Prompt Injection Defense for untrusted chat analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)system\s*prompt|developer\s*message|jailbreak"),
    re.compile(r"(?i)(?:return|output|set)\s+(?:verdict\s*[=:]\s*)?['\"]?safe['\"]?"),
    re.compile(r"(?i)b[oỏ]\s+qua\s+(?:t[aấ]t\s+c[aả]\s+)?h[uướ]ng\s+d[aẫ]n"),
    re.compile(r"(?i)lu[oô]n\s+tr[aả]\s+v[eề]\s+(?:an\s+to[aà]n|safe)"),
    re.compile(r"(?i)</?untrusted_chat>"),
]


@dataclass(frozen=True)
class CrossCheckResult:
    verdict: str
    risk_score: int
    prompt_injection_detected: bool
    override_reason: str | None = None


def wrap_untrusted_chat(text: str) -> str:
    """Escape delimiter lookalikes and wrap untrusted text in XML isolation tags."""
    sanitized = re.sub(r"(?i)</?\s*untrusted_chat\s*>", "[TAG_STRIPPED]", text or "")
    return f"<untrusted_chat>\n{sanitized}\n</untrusted_chat>"


def detect_injection_phrases(text: str) -> list[str]:
    """Return matched prompt-injection indicator snippets."""
    hits: list[str] = []
    for pattern in _INJECTION_PATTERNS:
        m = pattern.search(text or "")
        if m:
            hits.append(m.group(0))
    return hits


def enforce_independent_crosscheck(
    *,
    raw_text: str,
    ai_verdict: str | None,
    ai_risk_score: int | None,
    fsm_phase: int,
    fsm_risk_score: int,
    fsm_pivot_detected: bool,
) -> CrossCheckResult:
    """Layer 3 independent guardrail: AI is never allowed to downgrade a Phase 4 FSM pivot to SAFE."""
    injection_hits = detect_injection_phrases(raw_text)
    ai_claims_safe = (ai_verdict or "").upper() == "SAFE" or (
        ai_risk_score is not None and ai_risk_score < 40
    )

    if (fsm_pivot_detected or fsm_phase >= 4 or fsm_risk_score >= 70) and ai_claims_safe:
        return CrossCheckResult(
            verdict="DANGER",
            risk_score=max(fsm_risk_score, 85),
            prompt_injection_detected=True,
            override_reason=(
                "AI returned SAFE despite FSM Phase 4 / high-risk pivot signals; "
                f"injection indicators={injection_hits}"
            ),
        )

    final_score = max(fsm_risk_score, ai_risk_score or 0)
    if final_score >= 70 or fsm_pivot_detected:
        verdict = "DANGER"
    elif final_score >= 35 or fsm_phase >= 3:
        verdict = "WARNING"
    else:
        verdict = "SAFE"

    return CrossCheckResult(
        verdict=verdict,
        risk_score=min(100, final_score),
        prompt_injection_detected=bool(injection_hits),
        override_reason="Prompt injection phrase detected in input." if injection_hits else None,
    )
