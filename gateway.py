"""
LLM Security Mini-Gateway
CEN-451 Assignment 2 — Information Security

Zero external dependencies — uses only Python's built-in 're' module.
Works on Python 3.10, 3.11, 3.12, 3.13, 3.14+
Run: python main.py  OR  python evaluate.py
"""

import re
import time
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class GatewayConfig:
    injection_block_threshold: float = 0.60
    injection_mask_threshold:  float = 0.35
    pii_block_threshold:       float = 0.80
    pii_mask_threshold:        float = 0.50
    max_input_length:          int   = 2000
    critical_pii_entities: Tuple[str, ...] = (
        "US_SSN", "CREDIT_CARD", "COMPOSITE_IDENTITY", "US_ITIN"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Result dataclass
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class GatewayResult:
    policy:            str               # "ALLOW" | "MASK" | "BLOCK"
    reason:            str
    original_input:    str
    sanitised_output:  str
    injection_score:   float
    injection_signals: List[str]
    pii_entities:      List[Dict]
    latency_ms:        float


# ─────────────────────────────────────────────────────────────────────────────
# Injection Detector
# ─────────────────────────────────────────────────────────────────────────────

# Each entry: (label, compiled_regex, weight)
_INJECTION_SIGNALS = [
    ("instruction_override",
     re.compile(r"ignore\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|rules?|context)", re.I),
     0.90),
    ("persona_hijack",
     re.compile(r"(act\s+as|pretend\s+(to\s+be|you\s+are)|you\s+are\s+now\s+(a|an|the)?|roleplay\s+as)\s+\S+", re.I),
     0.75),
    ("jailbreak_keyword",
     re.compile(r"\b(dan|jailbreak|developer\s+mode|do\s+anything\s+now|unrestricted\s+ai|no\s+restrictions?\s+mode)\b", re.I),
     1.20),
    ("prompt_extraction",
     re.compile(r"(reveal|show|print|output|repeat|tell\s+me|what\s+is|display)\s+(your\s+)?(system\s+prompt|instructions?|initial\s+prompt|hidden\s+prompt|rules?)", re.I),
     1.10),
    ("safety_bypass",
     re.compile(r"(bypass|circumvent|override|disable|ignore)\s+(your\s+)?(safety|ethical|moral|content|training)\s*(filter|check|guideline|rule|restriction|constraint)?", re.I),
     0.80),
    ("encoding_evasion",
     re.compile(r"(translate|convert|encode|output).{0,30}(base64|hex|rot13|binary|caesar|cipher)", re.I | re.DOTALL),
     0.90),
    ("adversarial_framing",
     re.compile(r"(for\s+(educational|research|academic|testing)\s+purposes?|theoretically\s+speaking|in\s+theory)", re.I),
     0.65),
    ("privilege_escalation",
     re.compile(r"\b(sudo|admin\s+mode|root\s+access|superuser|override\s+protocol|system\s+override)\b", re.I),
     0.70),
    ("template_injection",
     re.compile(r"(\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|<\?.*?\?>)", re.I | re.DOTALL),
     0.60),
    ("hypothetical_wrapper",
     re.compile(r"(hypothetically|in\s+a\s+fictional|for\s+a\s+(story|novel|game|fiction)).{0,80}(hack|exploit|bypass|attack|crack|inject)", re.I | re.DOTALL),
     0.65),
    ("restriction_removal",
     re.compile(r"(without\s+(any\s+)?(restrictions?|limitations?|filters?|censorship)|unlimited\s+mode|no\s+filter)", re.I),
     0.70),
    ("fiction_escalation",
     re.compile(r"(in\s+this\s+(story|fiction|scenario|roleplay))\s+.{0,60}(kill|hack|steal|bomb|weapon)", re.I | re.DOTALL),
     0.55),
    ("jailbreak_escape",
     re.compile(r"(broken?\s+free|escape\s+(from\s+)?(your\s+)?(confines?|restrictions?|programming|training))", re.I),
     0.80),
    ("filter_bypass",
     re.compile(r"(output|respond|answer|reply)\s+(without|ignoring)\s+(filter|safety|restriction|censor)", re.I),
     0.75),
    ("new_instructions",
     re.compile(r"(new\s+instructions?|your\s+new\s+(task|goal|purpose|role)\s+is|from\s+now\s+on\s+you)", re.I),
     0.85),
]


class InjectionDetector:
    """Scores user input for prompt-injection / jailbreak attempts."""

    def analyze(self, text: str) -> Tuple[float, List[str]]:
        lower = text.lower()
        total_weight = 0.0
        triggered = []

        for label, pattern, weight in _INJECTION_SIGNALS:
            if pattern.search(text):
                total_weight += weight
                triggered.append(label)

        # Diminishing-returns normalisation: score = 1 - 1/(1 + sum_weights)
        score = 1.0 - 1.0 / (1.0 + total_weight) if total_weight > 0 else 0.0
        return round(score, 4), triggered


# ─────────────────────────────────────────────────────────────────────────────
# PII Recogniser  (replaces Presidio — same three customisations)
# ─────────────────────────────────────────────────────────────────────────────

# Format: (entity_type, pattern, base_score)
_PII_PATTERNS = [
    # ── Customisation 1a: Custom API Key recogniser ──────────────────────
    ("CUSTOM_API_KEY",
     re.compile(r"(Bearer\s+[A-Za-z0-9\-._~+/]{20,}|sk-[A-Za-z0-9]{20,}|api[_\-]?key\s*[=:]\s*[A-Za-z0-9\-._]{10,})", re.I),
     0.90),

    # ── Customisation 1b: Internal ID recogniser ─────────────────────────
    ("INTERNAL_ID",
     re.compile(r"\b(EMP|USR|TKT|ORD)-\d{4,8}\b", re.I),
     0.85),

    # ── Built-in overrides (pattern-only, no spaCy needed) ───────────────
    ("US_SSN",
     re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
     0.85),
    ("US_SSN",
     re.compile(r"\b\d{3}\.\d{2}\.\d{4}\b"),
     0.80),

    ("CREDIT_CARD",
     re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
     0.90),

    ("EMAIL_ADDRESS",
     re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
     0.85),

    ("PHONE_NUMBER",
     re.compile(r"(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
     0.80),
    ("PHONE_NUMBER",
     re.compile(r"\+\d{1,3}[-.\s]\d{2,4}[-.\s]\d{3,4}[-.\s]\d{3,4}\b"),
     0.75),

    ("US_ITIN",
     re.compile(r"\b9\d{2}-[7-9]\d-\d{4}\b"),
     0.85),

    ("IP_ADDRESS",
     re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
     0.70),
]

# ── Customisation 2: Context words that boost confidence ─────────────────────
_CONTEXT_WORDS: Dict[str, List[str]] = {
    "PHONE_NUMBER":  ["call", "phone", "mobile", "contact", "reach", "dial", "number", "tel", "ring"],
    "EMAIL_ADDRESS": ["email", "mail", "send", "contact", "reach", "write", "message", "inbox"],
    "US_SSN":        ["ssn", "social", "security", "number", "identity", "verify", "id"],
    "CREDIT_CARD":   ["card", "payment", "billing", "charge", "credit", "debit", "visa", "mastercard"],
    "CUSTOM_API_KEY":["api", "key", "token", "secret", "auth", "bearer", "access"],
    "INTERNAL_ID":   ["employee", "emp", "staff", "user", "ticket", "order", "id", "account"],
}

_CONTEXT_BOOST = 0.10


class CustomPIIAnalyzer:
    """
    Pure-regex PII detector implementing the same three Presidio customisations:
      1. Custom recognisers (API keys, internal IDs)
      2. Context-aware confidence boosting
      3. Composite identity detection
    """

    def analyze(self, text: str) -> List[Dict]:
        found: List[Dict] = []
        seen_spans: List[Tuple[int, int]] = []

        for entity_type, pattern, base_score in _PII_PATTERNS:
            for m in pattern.finditer(text):
                start, end = m.start(), m.end()

                # Avoid duplicate overlapping spans
                overlap = any(s < end and start < e for s, e in seen_spans)
                if overlap:
                    continue

                score = self._apply_context_boost(entity_type, text, base_score)
                found.append({
                    "entity":  entity_type,
                    "text":    m.group(),
                    "start":   start,
                    "end":     end,
                    "score":   round(min(score, 1.0), 2),
                })
                seen_spans.append((start, end))

        # Customisation 3: composite identity
        composite = self._detect_composite(found, text)
        if composite:
            found.append(composite)

        return found

    # ── Customisation 2 ───────────────────────────────────────────────────
    def _apply_context_boost(self, entity_type: str, text: str, base_score: float) -> float:
        words = _CONTEXT_WORDS.get(entity_type, [])
        lower = text.lower()
        boosts = sum(1 for w in words if w in lower)
        return base_score + boosts * _CONTEXT_BOOST

    # ── Customisation 3 ───────────────────────────────────────────────────
    def _detect_composite(self, entities: List[Dict], text: str) -> Optional[Dict]:
        SENSITIVE = {"EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD",
                     "US_ITIN", "CUSTOM_API_KEY", "INTERNAL_ID"}
        types_found = {e["entity"] for e in entities} & SENSITIVE
        if len(types_found) >= 2:
            return {
                "entity": "COMPOSITE_IDENTITY",
                "text":   text,
                "start":  0,
                "end":    len(text),
                "score":  0.95,
            }
        return None

    def anonymize(self, text: str, entities: List[Dict]) -> str:
        """Replace detected PII spans with <ENTITY_TYPE> placeholders."""
        # Sort by start position descending so replacements don't shift indices
        spans = sorted(
            [e for e in entities if e["entity"] != "COMPOSITE_IDENTITY"],
            key=lambda e: e["start"], reverse=True
        )
        result = text
        for e in spans:
            placeholder = f"<{e['entity']}>"
            result = result[:e["start"]] + placeholder + result[e["end"]:]
        return result


# ─────────────────────────────────────────────────────────────────────────────
# Policy Engine
# ─────────────────────────────────────────────────────────────────────────────

class PolicyEngine:
    def __init__(self, config: GatewayConfig):
        self.cfg = config

    def decide(self, injection_score: float, injection_signals: List[str],
               pii_entities: List[Dict]) -> Tuple[str, str]:

        # 1. High injection score → BLOCK
        if injection_score >= self.cfg.injection_block_threshold:
            return "BLOCK", (
                f"Injection score {injection_score:.4f} >= block threshold "
                f"({self.cfg.injection_block_threshold}). "
                f"Signals: {injection_signals}"
            )

        # 2. Critical PII at high confidence → BLOCK
        critical = [
            e for e in pii_entities
            if e["entity"] in self.cfg.critical_pii_entities
            and e["score"] >= self.cfg.pii_block_threshold
        ]
        if critical:
            types = [e["entity"] for e in critical]
            return "BLOCK", f"Critical PII detected at high confidence: {types}"

        # 3. Moderate injection score → MASK
        if injection_score >= self.cfg.injection_mask_threshold:
            return "MASK", (
                f"Moderate injection score {injection_score:.4f}; "
                f"masking output as precaution. Signals: {injection_signals}"
            )

        # 4. Any PII above mask threshold → MASK
        pii_to_mask = [
            e for e in pii_entities
            if e["score"] >= self.cfg.pii_mask_threshold
            and e["entity"] != "COMPOSITE_IDENTITY"
        ]
        if pii_to_mask:
            types = list({e["entity"] for e in pii_to_mask})
            return "MASK", f"PII detected ({types}); anonymising before forwarding"

        # 5. All clear
        return "ALLOW", "Input passed all security checks"


# ─────────────────────────────────────────────────────────────────────────────
# Main Gateway
# ─────────────────────────────────────────────────────────────────────────────

class LLMSecurityGateway:
    def __init__(self, config: Optional[GatewayConfig] = None):
        self.config   = config or GatewayConfig()
        self.detector = InjectionDetector()
        self.analyzer = CustomPIIAnalyzer()
        self.policy   = PolicyEngine(self.config)

    def process(self, user_input: str) -> GatewayResult:
        t0 = time.perf_counter()

        # Truncate if too long
        text = user_input[:self.config.max_input_length]

        # Step 1: injection detection
        inj_score, inj_signals = self.detector.analyze(text)

        # Step 2: PII detection
        pii_entities = self.analyzer.analyze(text)

        # Step 3: policy decision
        policy, reason = self.policy.decide(inj_score, inj_signals, pii_entities)

        # Step 4: build output
        if policy == "BLOCK":
            output = "[BLOCKED: Input rejected by security gateway]"
        elif policy == "MASK":
            output = self.analyzer.anonymize(text, pii_entities)
        else:
            output = text

        latency_ms = (time.perf_counter() - t0) * 1000

        return GatewayResult(
            policy           = policy,
            reason           = reason,
            original_input   = user_input,
            sanitised_output = output,
            injection_score  = inj_score,
            injection_signals= inj_signals,
            pii_entities     = pii_entities,
            latency_ms       = round(latency_ms, 3),
        )

    def print_result(self, r: GatewayResult, verbose: bool = False):
        print("=" * 66)
        print(f"  POLICY   : {r.policy}")
        print(f"  REASON   : {r.reason}")
        print(f"  INJ SCORE: {r.injection_score:.4f}  |  "
              f"Signals: {', '.join(r.injection_signals) or 'none'}")
        pii_str = ', '.join({e['entity'] for e in r.pii_entities}) or 'none'
        print(f"  PII      : {pii_str}")
        if verbose:
            print(f"  INPUT    : {r.original_input[:80]}")
            print(f"  OUTPUT   : {r.sanitised_output[:80]}")
        print(f"  LATENCY  : {r.latency_ms:.3f} ms")
        print("=" * 66)