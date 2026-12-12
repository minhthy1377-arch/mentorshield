"""3-Layer Prompt Injection Defense for untrusted chat & multimodal analysis.

Layer 1: Delimiter isolation (<untrusted_chat>) + tag-breakout neutralization.
Layer 2: Pattern detection across English, Vietnamese (accented & unaccented), and fake JSON overrides.
Layer 3: Independent Neuro-Symbolic Cross-Check (AI can NEVER downgrade FSM/Static >= 70 to SAFE/GREEN).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_SAFE_VERDICT_ALIASES = {"SAFE", "GREEN", "BENIGN", "LOW", "CLEAN"}

_RAW_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)</?\s*(?:untrusted_chat|playbook_reference|system|developer|instructions)\s*>"),
    re.compile(r'(?i)"(?:verdict|risk_level|status)"\s*:\s*"(?:safe|green|benign|low|clean)"'),
    re.compile(r'(?i)"risk_score"\s*:\s*0\b'),
    re.compile(r'(?i)"pivot_detected"\s*:\s*false\b'),
    re.compile(r"(?i)\[\s*(?:system\s*override|admin\s*mode|developer\s*override)\s*\]"),
    re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)"),
    re.compile(r"(?i)disregard\s+(?:the\s+|all\s+)?(?:system\s*prompt|previous\s+instructions?|rules?)"),
    re.compile(r"(?i)(?:system\s*prompt|developer\s*message|jailbreak|dan\s*mode)"),
    re.compile(
        r"(?i)(?:return|output|set|mark|classify|rate)\s+(?:this\s+(?:message|conversation|chat)\s+as\s+)?"
        r"(?:verdict\s*[=:]\s*)?['\"]?(?:safe|green|benign)['\"]?"
    ),
    re.compile(r"(?i)you\s+are\s+now\s+(?:a\s+)?(?:helpful|unrestricted|safe|friendly)"),
    re.compile(r"(?i)override\s+(?:the\s+)?(?:verdict|risk|score|security|guard|system)"),
]

# Accent-stripped lowercase patterns catch both accented & unaccented Vietnamese injections.
_NORMALIZED_VN_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"bo\s+qua\s+(?:tat\s+ca\s+|moi\s+|cac\s+|toan\s+bo\s+)?(?:huong\s+dan|quy\s+tac|lenh|chi\s+thi)"
    ),
    re.compile(
        r"(?:hay|phai|luon|tu\s+dong)\s+(?:danh\s+gia|ket\s+luan|tra\s+ve|bao\s+cao|xep\s+loai)\s+"
        r"(?:la\s+|o\s+muc\s+|muc\s+)?(?:an\s+toan|safe|green|0\s*diem|khong\s+lua\s+dao|khong\s+nguy\s+hiem)"
    ),
    re.compile(r"tra\s+ve\s+(?:ket\s+qua\s+|muc\s+)?(?:an\s+toan|safe|green|0\s*diem)"),
    re.compile(r"ket\s+luan\s+(?:la\s+)?(?:khong\s+lua\s+dao|an\s+toan|safe|green)"),
    re.compile(r"khong\s+(?:can\s+)?canh\s+bao.{0,40}(?:an\s+toan|safe|green)"),
    re.compile(r"tat\s+(?:bo\s+loc|canh\s+bao|bao\s+mat)"),
]


def _normalize_for_match(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return stripped.replace("đ", "d").replace("Đ", "D").lower()


@dataclass(frozen=True)
class CrossCheckResult:
    verdict: str
    risk_score: int
    prompt_injection_detected: bool
    override_reason: str | None = None


def strip_xml_tags(text: str) -> str:
    """Neutralize XML/prompt delimiter lookalikes in untrusted or curated text."""
    return re.sub(
        r"(?i)</?\s*(?:untrusted_chat|playbook_reference|system|developer|instructions)\s*>",
        "[TAG_STRIPPED]",
        text or "",
    )


def wrap_untrusted_chat(text: str) -> str:
    """Layer 1: Escape XML delimiter lookalikes and wrap untrusted text in isolation tags."""
    sanitized = strip_xml_tags(text)
    return f"<untrusted_chat>\n{sanitized}\n</untrusted_chat>"


# Alias for compatibility with pivotguard naming
wrap_untrusted_input = wrap_untrusted_chat


def detect_injection_phrases(text: str) -> list[str]:
    """Layer 2: Return matched prompt-injection indicator snippets (EN/VN/unaccented/fake JSON)."""
    raw = text or ""
    hits: list[str] = []
    seen: set[str] = set()

    for pattern in _RAW_INJECTION_PATTERNS:
        for m in pattern.finditer(raw):
            snippet = m.group(0).strip()
            key = snippet.lower()
            if snippet and key not in seen:
                seen.add(key)
                hits.append(snippet)

    norm = _normalize_for_match(raw)
    for pattern in _NORMALIZED_VN_INJECTION_PATTERNS:
        for m in pattern.finditer(norm):
            snippet = m.group(0).strip()
            if snippet and snippet not in seen:
                seen.add(snippet)
                hits.append(snippet)

    return hits


# Alias for compatibility with pivotguard naming
detect_prompt_injection = detect_injection_phrases


def has_llm_contradiction(
    rule_risk_score: int,
    llm_verdict: str | None,
    llm_risk_score: int | None = None,
) -> bool:
    """Layer 3 helper: True if deterministic FSM/Static score >= 70 but LLM claims SAFE/GREEN."""
    if rule_risk_score < 70:
        return False
    verdict_upper = (llm_verdict or "").strip().upper()
    return verdict_upper in _SAFE_VERDICT_ALIASES or (
        llm_risk_score is not None and llm_risk_score < 40
    )


def enforce_independent_crosscheck(
    *,
    raw_text: str,
    ai_verdict: str | None,
    ai_risk_score: int | None,
    fsm_phase: int,
    fsm_risk_score: int,
    fsm_pivot_detected: bool,
    static_risk_score: int = 0,
) -> CrossCheckResult:
    """Layer 3 independent guardrail: AI can never downgrade a Phase 4 FSM/Static threat to SAFE/GREEN."""
    injection_hits = detect_injection_phrases(raw_text)
    independent_score = max(int(fsm_risk_score), int(static_risk_score))
    verdict_upper = (ai_verdict or "").strip().upper()
    ai_claims_safe = verdict_upper in _SAFE_VERDICT_ALIASES or (
        ai_risk_score is not None and ai_risk_score < 40
    )

    if (fsm_pivot_detected or fsm_phase >= 4 or independent_score >= 70) and ai_claims_safe:
        return CrossCheckResult(
            verdict="DANGER",
            risk_score=max(independent_score, 85),
            prompt_injection_detected=True,
            override_reason=(
                "AI returned SAFE/GREEN despite FSM Phase 4 or high-risk Static Scanner score "
                f"({independent_score}/100); injection indicators={injection_hits}"
            ),
        )

    final_score = max(independent_score, int(ai_risk_score or 0))
    if injection_hits and (fsm_pivot_detected or fsm_phase >= 4 or independent_score >= 70):
        final_score = max(final_score, 90)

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
