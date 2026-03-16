"""
LLM Security Mini-Gateway
CEN-451 Assignment 2 — Information Security

Presidio-based PII detection with NoOpNlpEngine so it works on Python 3.14+
(spaCy's Pydantic v1 schemas break on 3.14; this bypasses that entirely).

Dependencies (pip install):
    presidio-analyzer
    presidio-anonymizer

Run: python main.py  OR  python evaluate.py
"""

import re
import time
from dataclasses import dataclass
from typing import List, Dict, Tuple, Optional

# ── Presidio imports ──────────────────────────────────────────────────────────
from presidio_analyzer import (
    AnalyzerEngine,
    RecognizerRegistry,
    PatternRecognizer,
    Pattern,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpEngine, NlpArtifacts
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


# ─────────────────────────────────────────────────────────────────────────────
# NoOpNlpEngine  — lets Presidio run in pure pattern-only mode (no spaCy model)
# This is required for Python 3.14 compatibility where spaCy's Pydantic v1
# schemas raise ConfigError on class construction.
# ─────────────────────────────────────────────────────────────────────────────
class NoOpNlpEngine(NlpEngine):
    """Stub NLP engine — returns empty artifacts so Presidio needs no spaCy model."""

    def is_loaded(self) -> bool: return True

    def load(self): pass

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        return NlpArtifacts(
            entities=[], tokens=None, tokens_indices=[],
            lemmas=[], nlp_engine=self, language=language,
        )

    def process_batch(self, texts, language, **kwargs):
        return ((t, self.process_text(t, language)) for t in texts)

    def is_stopword(self, word, language): return False
    def is_punct(self, word, language):    return False
    def get_supported_entities(self):      return []
    def get_supported_languages(self):     return ["en"]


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
        "US_SSN", "CREDIT_CARD", "COMPOSITE_IDENTITY", "US_ITIN",
    )


# ─────────────────────────────────────────────────────────────────────────────
# Result dataclass
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class GatewayResult:
    policy:            str        # "ALLOW" | "MASK" | "BLOCK"
    reason:            str
    original_input:    str
    sanitised_output:  str
    injection_score:   float
    injection_signals: List[str]
    pii_entities:      List[Dict]
    latency_ms:        float


# ─────────────────────────────────────────────────────────────────────────────
# Injection Detector  (pure regex — Presidio doesn't help here)
# ─────────────────────────────────────────────────────────────────────────────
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
    def analyze(self, text: str) -> Tuple[float, List[str]]:
        total_weight = 0.0
        triggered = []
        for label, pattern, weight in _INJECTION_SIGNALS:
            if pattern.search(text):
                total_weight += weight
                triggered.append(label)
        score = 1.0 - 1.0 / (1.0 + total_weight) if total_weight > 0 else 0.0
        return round(score, 4), triggered


# ─────────────────────────────────────────────────────────────────────────────
# Presidio-Based PII Analyzer  — THREE customisations
# ─────────────────────────────────────────────────────────────────────────────

# ── Customisation 2: context words that boost confidence ─────────────────────
_CONTEXT_WORDS: Dict[str, List[str]] = {
    "PHONE_NUMBER":   ["call", "phone", "mobile", "contact", "reach", "dial", "number", "tel"],
    "EMAIL_ADDRESS":  ["email", "mail", "send", "contact", "reach", "write", "message", "inbox"],
    "US_SSN":         ["ssn", "social", "security", "number", "identity", "verify", "id"],
    "CREDIT_CARD":    ["card", "payment", "billing", "charge", "credit", "debit", "visa", "mastercard"],
    "CUSTOM_API_KEY": ["api", "key", "token", "secret", "auth", "bearer", "access"],
    "INTERNAL_ID":    ["employee", "emp", "staff", "user", "ticket", "order", "id", "account"],
}
_CONTEXT_BOOST = 0.10


def _build_registry() -> RecognizerRegistry:
    """
    Build a Presidio RecognizerRegistry with:
      - Customisation 1a: CUSTOM_API_KEY recogniser
      - Customisation 1b: INTERNAL_ID recogniser
      - Pattern overrides for US_SSN and PHONE_NUMBER (replace spaCy-dependent built-ins)
    """
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(nlp_engine=NoOpNlpEngine())

    # Remove built-ins that need spaCy NLP artifacts to work reliably
    for name in ["UsSsnRecognizer", "PhoneRecognizer"]:
        try:
            registry.remove_recognizer(name)
        except Exception:
            pass

    # ── Customisation 1a: API Key recogniser ─────────────────────────────────
    registry.add_recognizer(PatternRecognizer(
        supported_entity="CUSTOM_API_KEY",
        patterns=[
            Pattern("bearer_token", r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}", 0.90),
            Pattern("sk_token",     r"sk-[A-Za-z0-9]{20,}",              0.90),
            Pattern("api_key_kv",   r"api[_\-]?key\s*[=:]\s*[A-Za-z0-9\-._]{10,}", 0.80),
        ],
        context=["api", "key", "token", "secret", "auth", "bearer"],
    ))

    # ── Customisation 1b: Internal ID recogniser ─────────────────────────────
    registry.add_recognizer(PatternRecognizer(
        supported_entity="INTERNAL_ID",
        patterns=[
            Pattern("emp_id", r"\bEMP-\d{4,8}\b", 0.85),
            Pattern("usr_id", r"\bUSR-\d{4,8}\b", 0.85),
            Pattern("tkt_id", r"\bTKT-\d{4,8}\b", 0.80),
            Pattern("ord_id", r"\bORD-\d{4,8}\b", 0.80),
        ],
        context=["employee", "staff", "user", "ticket", "order", "id"],
    ))

    # ── SSN override (pattern-only, no spaCy needed) ──────────────────────────
    registry.add_recognizer(PatternRecognizer(
        supported_entity="US_SSN",
        patterns=[
            Pattern("ssn_dash", r"\b\d{3}-\d{2}-\d{4}\b",  0.85),
            Pattern("ssn_dot",  r"\b\d{3}\.\d{2}\.\d{4}\b", 0.80),
        ],
        context=["ssn", "social", "security", "number"],
    ))

    # ── Phone override (pattern-only, no spaCy needed) ────────────────────────
    registry.add_recognizer(PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        patterns=[
            Pattern("us_phone",   r"(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b", 0.80),
            Pattern("intl_phone", r"\+\d{1,3}[-.\s]\d{2,4}[-.\s]\d{3,4}[-.\s]\d{3,4}\b", 0.75),
        ],
        context=["call", "phone", "mobile", "contact", "number", "tel"],
    ))

    return registry


class CustomPresidioAnalyzer:
    """
    Wraps Presidio's AnalyzerEngine with three customisations:
      1. Custom entity recognisers (API keys, internal IDs)
      2. Context-aware confidence boosting
      3. Composite identity detection
    """

    def __init__(self):
        registry = _build_registry()
        self._engine    = AnalyzerEngine(
            registry=registry,
            nlp_engine=NoOpNlpEngine(),
        )
        self._anonymizer = AnonymizerEngine()

    # ── Public: analyze text → list of entity dicts ───────────────────────────
    def analyze(self, text: str) -> List[Dict]:
        raw: List[RecognizerResult] = self._engine.analyze(
            text=text, language="en",
        )

        entities = []
        for r in raw:
            score = self._apply_context_boost(r.entity_type, text, r.score)
            entities.append({
                "entity": r.entity_type,
                "text":   text[r.start:r.end],
                "start":  r.start,
                "end":    r.end,
                "score":  round(min(score, 1.0), 2),
            })

        # ── Customisation 3: composite identity ──────────────────────────────
        composite = self._detect_composite(entities, text)
        if composite:
            entities.append(composite)

        return entities

    # ── Customisation 2: context boost ───────────────────────────────────────
    def _apply_context_boost(self, entity_type: str, text: str, base: float) -> float:
        words = _CONTEXT_WORDS.get(entity_type, [])
        lower = text.lower()
        boosts = sum(1 for w in words if w in lower)
        return base + boosts * _CONTEXT_BOOST

    # ── Customisation 3: composite identity ──────────────────────────────────
    def _detect_composite(self, entities: List[Dict], text: str) -> Optional[Dict]:
        SENSITIVE = {
            "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD",
            "US_ITIN", "CUSTOM_API_KEY", "INTERNAL_ID",
        }
        types = {e["entity"] for e in entities} & SENSITIVE
        if len(types) >= 2:
            return {
                "entity": "COMPOSITE_IDENTITY",
                "text":   text,
                "start":  0,
                "end":    len(text),
                "score":  0.95,
            }
        return None

    # ── Anonymize: replace PII spans with <ENTITY_TYPE> ──────────────────────
    def anonymize(self, text: str, entities: List[Dict]) -> str:
        # Build Presidio RecognizerResult objects for the anonymizer
        recognizer_results = [
            RecognizerResult(
                entity_type=e["entity"],
                start=e["start"],
                end=e["end"],
                score=e["score"],
            )
            for e in entities
            if e["entity"] != "COMPOSITE_IDENTITY"
        ]
        if not recognizer_results:
            return text

        result = self._anonymizer.anonymize(
            text=text,
            analyzer_results=recognizer_results,
            operators={
                "DEFAULT": OperatorConfig("replace", {"new_value": "<{entity_type}>"}),
            },
        )
        return result.text


# ─────────────────────────────────────────────────────────────────────────────
# Policy Engine
# ─────────────────────────────────────────────────────────────────────────────
class PolicyEngine:
    def __init__(self, config: GatewayConfig):
        self.cfg = config

    def decide(
        self,
        injection_score: float,
        injection_signals: List[str],
        pii_entities: List[Dict],
    ) -> Tuple[str, str]:

        # 1. High injection → BLOCK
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
            return "BLOCK", f"Critical PII detected: {[e['entity'] for e in critical]}"

        # 3. Moderate injection → MASK
        if injection_score >= self.cfg.injection_mask_threshold:
            return "MASK", (
                f"Moderate injection score {injection_score:.4f}; "
                f"masking as precaution. Signals: {injection_signals}"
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

        return "ALLOW", "Input passed all security checks"


# ─────────────────────────────────────────────────────────────────────────────
# Main Gateway
# ─────────────────────────────────────────────────────────────────────────────
class LLMSecurityGateway:
    def __init__(self, config: Optional[GatewayConfig] = None):
        self.config   = config or GatewayConfig()
        self.detector = InjectionDetector()
        self.analyzer = CustomPresidioAnalyzer()   # ← real Presidio
        self.policy   = PolicyEngine(self.config)

    def process(self, user_input: str) -> GatewayResult:
        t0   = time.perf_counter()
        text = user_input[:self.config.max_input_length]

        inj_score, inj_signals = self.detector.analyze(text)
        pii_entities            = self.analyzer.analyze(text)
        policy, reason          = self.policy.decide(inj_score, inj_signals, pii_entities)

        if policy == "BLOCK":
            output = "[BLOCKED: Input rejected by security gateway]"
        elif policy == "MASK":
            output = self.analyzer.anonymize(text, pii_entities)
        else:
            output = text

        return GatewayResult(
            policy            = policy,
            reason            = reason,
            original_input    = user_input,
            sanitised_output  = output,
            injection_score   = inj_score,
            injection_signals = inj_signals,
            pii_entities      = pii_entities,
            latency_ms        = round((time.perf_counter() - t0) * 1000, 3),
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