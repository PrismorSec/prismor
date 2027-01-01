"""Optional NER PII detection (Microsoft Presidio) beside the regex detectors.

Cloak vaults known secrets. The ``pii-exposure`` rule and the data-boundary
classifier catch formatted identifiers (SSN, card, phone, email, IBAN) with
regular expressions. Neither recognises a person's name, a street, or an NHS
number written out in a sentence. This module adds that pass.

It is off unless ``settings.pii.enabled`` is true. The default hook path never
imports Presidio and never scans, so a coding-agent hook stays on the regex
budget. When the extra is installed (``pip install "prismor[pii]"``) and the
stanza is enabled, :class:`AnalyzerEngine` is built once per process and reused.
Coding-agent hooks are a new process per call, so they pay model load each
time; long-lived surfaces (eval-server, MCP gateway, LLM proxy, framework
adapters) pay it once. If Presidio or its spaCy model is missing, detection
falls back to the regex classifier and says so once on stderr. Raw values are
never written to a finding, a warning, or a log line.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import ipaddress
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field, replace
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# Presidio entity types the regex fallback can approximate. PERSON, LOCATION
# and MEDICAL_LICENSE need the spaCy model; the fallback reports them as
# unsupported rather than guessing.
REGEX_ENTITIES = frozenset({
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IBAN_CODE",
    "US_SSN",
    "UK_NHS",
    "IP_ADDRESS",
})

DEFAULT_ENTITIES: Tuple[str, ...] = (
    "PERSON",
    "LOCATION",
    "MEDICAL_LICENSE",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IBAN_CODE",
    "US_SSN",
    "UK_NHS",
    "IP_ADDRESS",
)

DEFAULT_FIELDS: Tuple[str, ...] = (
    "prompt",
    "response",
    "content",
    "stdout",
    "stderr",
    "command",
    "mcp_args",
    "outbound_payload",
    "typed_text",
)

ACTIONS = ("observe", "redact", "block")
MODES = ("observe", "enforce")
MASK_STYLES = ("mask", "replace", "token", "hash", "redact")
BACKENDS = ("presidio", "regex")

# Structured identifiers outrank a name or a street in the finding severity.
_HIGH_ENTITIES = frozenset({
    "US_SSN", "CREDIT_CARD", "UK_NHS", "IBAN_CODE", "MEDICAL_LICENSE",
    "US_PASSPORT", "US_DRIVER_LICENSE", "US_ITIN", "US_BANK_NUMBER",
    "UK_NINO",
})

_NHS_RE = re.compile(r"\b(\d{3})[\s-](\d{3})[\s-](\d{4})\b")
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)


def _skip_ip(value: str) -> bool:
    """Loopback, unspecified and the broadcast address are not personal data."""
    host = value.split("/")[0].split("%")[0]
    if host.startswith(("127.", "0.")) or host == "255.255.255.255":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


# spaCy tags shell commands as people ("git commit", "grep -rn", "-s"), at the
# same score as a real name. A span is dropped only when every word in it is
# listed here, a flag or a loopback URL, so "echo Ada Lovelace" and "john smith" stay.
# Lowercase and case-sensitive on purpose. Do not add words that are also names
# (grant, mark, chase, ruby).
_COMMAND_WORDS = frozenset("""
    apt awk aws bash brew bun cargo cat cd chmod chown cp curl deno docker echo
    find gcloud gh git grep head helm jq kubectl ls make mkdir mv node npm npx
    pip pnpm psql pytest python python3 rg rm rsync scp sed sh ssh sudo tail tar
    terraform tsc uv wget xargs yarn zsh
    add apply branch build checkout clone commit compose deploy dev diff exec
    fetch get init install lint log logs merge migrate ps pull push rebase
    reset restart run start stash status stop sync test tests uninstall update
    upgrade
""".split())
# A flag, or a loopback URL with no path (a path could hold a name).
_FLAG_RE = re.compile(
    r"-[A-Za-z]{1,3}|--[a-z][a-z-]*"
    r"|https?://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\])(?::\d+)?/?"
)


def _is_command_text(value: str) -> bool:
    words = value.split()
    return bool(words) and all(
        w in _COMMAND_WORDS or _FLAG_RE.fullmatch(w) for w in words
    )


_SSN_RE = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}[-.\s](?!00)\d{2}[-.\s](?!0000)\d{4}\b"
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}\b"
)
_SYNTHETIC_SSN = frozenset({"123456789", "078051120", "219099999"})
_SYNTHETIC_IBAN = frozenset({
    "GB82WEST12345698765432",
    "DE89370400440532013000",
})

RULE_ID = "pii-ner"

# settings.pii.custom_patterns: identifiers only the organization knows about
# (badge, patient or account numbers). Both limits bound what one signed policy
# can cost on every call.
MAX_CUSTOM_PATTERNS = 100
MAX_CUSTOM_REGEX = 500
_CUSTOM_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,39}")
# A repeated group that itself holds a repeat, `(a+)+`: Python's `re` has no
# timeout, and one such pattern can hang every call on every device.
# ponytail: a textual check, one group deep; swap in an RE2 engine if orgs need more.
_NESTED_REPEAT_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|,\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d*,)")


def custom_pattern_error(name: str, regex: str) -> str:
    """Why this custom pattern is refused, or an empty string."""
    if not _CUSTOM_NAME_RE.fullmatch(name):
        return "name must be letters, digits and underscores, 40 at most"
    if not regex or len(regex) > MAX_CUSTOM_REGEX:
        return f"regex must be 1 to {MAX_CUSTOM_REGEX} characters"
    if _NESTED_REPEAT_RE.search(regex):
        return "regex repeats a group that already repeats, which can hang"
    try:
        compiled = re.compile(regex)
    except (re.error, OverflowError, RecursionError) as exc:
        return f"regex does not compile: {exc}"
    if compiled.search(""):
        return "regex matches empty text"
    return ""
_MAX_EVIDENCE_ENTITIES = 8
# Longer than any name or identifier, so one cut at a window edge is whole in the next.
_CHUNK_OVERLAP = 200


class PiiNotes(list):
    """Hit list a redactor fills in.

    ``backend`` is the detector that ran. ``scanned`` is set even when there
    were no hits, so a surface that redacts and then re-evaluates the masked
    text can skip a second model pass.
    """

    def __init__(self) -> None:
        super().__init__()
        self.backend = ""
        self.fallback = ""
        self.scanned = False


@dataclass(frozen=True)
class PiiHit:
    """One span. ``value`` stays in memory for redaction and is not serialized."""

    entity: str
    score: float
    start: int
    end: int
    value: str


@dataclass
class PiiResult:
    hits: Tuple[PiiHit, ...] = ()
    backend: str = "off"
    requested_backend: str = "presidio"
    fallback_reason: str = ""
    unsupported: Tuple[str, ...] = ()
    latency_ms: float = 0.0


@dataclass(frozen=True)
class PiiSettings:
    """Resolved ``settings.pii``. Defaults match ``default_policy.yaml``."""

    enabled: bool = False
    backend: str = "presidio"
    entities: Tuple[str, ...] = DEFAULT_ENTITIES
    score_threshold: float = 0.5
    language: str = "en"
    action: str = "observe"
    mode: str = "observe"
    mask_style: str = "mask"
    model: str = "en_core_web_sm"
    max_chars: int = 4000
    fields: Tuple[str, ...] = DEFAULT_FIELDS
    # Values never reported or masked (case-insensitive), e.g. product names
    # spaCy tags as PERSON or LOCATION: "Django", "Jira", "Claude".
    allow_list: Tuple[str, ...] = ()
    # (NAME, regex) pairs. They run beside either backend.
    custom_patterns: Tuple[Tuple[str, str], ...] = ()
    # Which policy layer set the stanza. "remote" is the signed org policy.
    source: str = "default"
    errors: Tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "backend": self.backend,
            "entities": list(self.entities),
            "score_threshold": self.score_threshold,
            "language": self.language,
            "action": self.action,
            "mode": self.mode,
            "mask_style": self.mask_style,
            "model": self.model,
            "max_chars": self.max_chars,
            "fields": list(self.fields),
            "allow_list": list(self.allow_list),
            "custom_patterns": [{"name": n, "regex": r} for n, r in self.custom_patterns],
        }

    def masks_model_input(self, local_enforce: bool) -> bool:
        """Whether text on its way to a model provider must be masked.

        ``block`` masks too: a proxy or a post-tool hook cannot refuse without
        refusing every later turn, since the client resends the whole history.
        The signed org policy decides on its own; a local policy also needs the
        surface itself to be in enforce.
        """
        return (self.enabled and self.mode == "enforce" and self.action in ("redact", "block")
                and (local_enforce or self.source == "remote"))

    @classmethod
    def from_mapping(cls, raw: Any, source: str = "default") -> "PiiSettings":
        if raw is None:
            return cls(source=source)
        if not isinstance(raw, dict):
            return cls(source=source, errors=("settings.pii must be a map",))
        errors: List[str] = []
        enabled = raw.get("enabled", False)
        if not isinstance(enabled, bool):
            errors.append("settings.pii.enabled must be true or false")
            enabled = False

        backend = str(raw.get("backend", "presidio")).strip().lower()
        if backend not in BACKENDS:
            errors.append(
                f"settings.pii.backend must be one of {', '.join(BACKENDS)}"
            )
            backend = "presidio"

        entities = raw.get("entities", DEFAULT_ENTITIES)
        if not isinstance(entities, (list, tuple)) or not all(
            isinstance(e, str) and e.strip() for e in entities
        ):
            errors.append("settings.pii.entities must be a list of entity names")
            parsed_entities = DEFAULT_ENTITIES
        else:
            parsed_entities = tuple(e.strip().upper() for e in entities)

        threshold = raw.get("score_threshold", 0.5)
        try:
            threshold_f = float(threshold)
        except (TypeError, ValueError):
            errors.append("settings.pii.score_threshold must be a number")
            threshold_f = 0.5
        if not 0.0 <= threshold_f <= 1.0:
            errors.append("settings.pii.score_threshold must be between 0 and 1")
            threshold_f = 0.5

        language = str(raw.get("language", "en")).strip().lower()
        if not language or len(language) > 8 or not re.fullmatch(r"[a-z]{2,3}(-[a-z0-9]+)?", language):
            errors.append("settings.pii.language must be a short language code such as en")
            language = "en"

        action = str(raw.get("action", "observe")).strip().lower()
        if action not in ACTIONS:
            errors.append(
                f"settings.pii.action must be one of {', '.join(ACTIONS)}"
            )
            action = "observe"

        mode = str(raw.get("mode", "observe")).strip().lower()
        if mode not in MODES:
            errors.append(f"settings.pii.mode must be one of {', '.join(MODES)}")
            mode = "observe"

        style = str(raw.get("mask_style", "mask")).strip().lower()
        if style not in MASK_STYLES:
            errors.append(
                f"settings.pii.mask_style must be one of {', '.join(MASK_STYLES)}"
            )
            style = "mask"

        model = str(raw.get("model", "en_core_web_sm")).strip()
        if not model or len(model) > 80 or not re.fullmatch(r"[A-Za-z0-9_.:\-]+", model):
            errors.append("settings.pii.model must be a spaCy model name")
            model = "en_core_web_sm"

        max_chars = raw.get("max_chars", 4000)
        try:
            max_chars_i = int(max_chars)
        except (TypeError, ValueError):
            errors.append("settings.pii.max_chars must be an integer")
            max_chars_i = 4000
        if max_chars_i < 200 or max_chars_i > 50000:
            errors.append("settings.pii.max_chars must be between 200 and 50000")
            max_chars_i = 4000

        fields = raw.get("fields", DEFAULT_FIELDS)
        if not isinstance(fields, (list, tuple)) or not all(
            isinstance(f, str) and f.strip() for f in fields
        ):
            errors.append("settings.pii.fields must be a list of event field names")
            parsed_fields = DEFAULT_FIELDS
        else:
            parsed_fields = tuple(f.strip() for f in fields)

        allow = raw.get("allow_list") or []
        if not isinstance(allow, (list, tuple)) or not all(isinstance(v, str) for v in allow):
            errors.append("settings.pii.allow_list must be a list of strings")
            allow = []

        custom_raw = raw.get("custom_patterns") or []
        custom: List[Tuple[str, str]] = []
        if not isinstance(custom_raw, (list, tuple)):
            errors.append("settings.pii.custom_patterns must be a list of {name, regex}")
            custom_raw = []
        if len(custom_raw) > MAX_CUSTOM_PATTERNS:
            errors.append(f"settings.pii.custom_patterns: only the first {MAX_CUSTOM_PATTERNS} are used")
        # One bad entry is skipped and named. It must not switch off the rest.
        for i, entry in enumerate(custom_raw[:MAX_CUSTOM_PATTERNS]):
            entry = entry if isinstance(entry, dict) else {}
            name = str(entry.get("name") or "").strip().upper()
            regex = str(entry.get("regex") or "")
            problem = custom_pattern_error(name, regex)
            if problem:
                errors.append(f"settings.pii.custom_patterns[{i}]: {problem}")
            elif (name, regex) not in custom:
                custom.append((name, regex))

        return cls(
            enabled=bool(enabled),
            backend=backend,
            entities=parsed_entities,
            score_threshold=threshold_f,
            language=language,
            action=action,
            mode=mode,
            mask_style=style,
            model=model,
            max_chars=max_chars_i,
            fields=parsed_fields,
            allow_list=tuple(v.strip() for v in allow if v.strip()),
            custom_patterns=tuple(custom),
            source=source,
            errors=tuple(errors),
        )


def validate_pii_settings(raw: Any) -> List[str]:
    """Errors for ``prismor policy validate``. Empty when the stanza is usable."""
    if raw is None:
        return []
    return list(PiiSettings.from_mapping(raw).errors)


def packages_available() -> Tuple[bool, str]:
    """Whether the ``pii`` extra imports. Does not load a spaCy model."""
    missing = []
    for name in ("presidio_analyzer", "presidio_anonymizer"):
        try:
            __import__(name)
        except ImportError:
            missing.append(name)
    if missing:
        return False, "missing " + ", ".join(missing)
    return True, ""


def _model_installed(model: str) -> bool:
    """The check Presidio makes before it downloads a model. Does not import spaCy."""
    try:
        metadata.distribution(model)
        return True
    except (metadata.PackageNotFoundError, ValueError):
        return Path(model).exists()


def status_line(settings: PiiSettings) -> str:
    """One clause for ``prismor doctor``. Imports Presidio only when enabled."""
    if not settings.enabled:
        return "pii: off"
    if settings.backend == "regex":
        return f"pii: {settings.action} (regex)"
    ok, detail = packages_available()
    if not ok:
        return f"pii: {settings.action} (regex fallback, {detail})"
    if not _model_installed(settings.model):
        return (
            f"pii: {settings.action} (regex fallback, spaCy model "
            f"{settings.model} is not installed)"
        )
    return f"pii: {settings.action} (presidio, {settings.model})"


# ── engine cache ─────────────────────────────────────────────────────────────
# One AnalyzerEngine per (language, model). Entity filters are applied per call
# so a policy that only changes the entity list does not reload spaCy.

_LOCK = threading.Lock()
_ENGINES: Dict[Tuple[str, str], Any] = {}
_UNAVAILABLE: Dict[Tuple[str, str], str] = {}
_ANONYMIZER: Any = None
_ANONYMIZER_FAILED = False
_WARNED: set = set()
_analyzer_factory: Optional[Callable[[PiiSettings], Any]] = None


def reset_for_tests() -> None:
    """Drop the cached engine, the fallback warning, and any test double."""
    global _ANONYMIZER, _ANONYMIZER_FAILED, _analyzer_factory
    with _LOCK:
        _ENGINES.clear()
        _UNAVAILABLE.clear()
        _WARNED.clear()
        _ANONYMIZER = None
        _ANONYMIZER_FAILED = False
        _analyzer_factory = None


def install_analyzer_for_tests(factory: Optional[Callable[[PiiSettings], Any]]) -> None:
    """Use ``factory(settings)`` instead of importing Presidio. Tests only."""
    global _analyzer_factory
    with _LOCK:
        _ENGINES.clear()
        _UNAVAILABLE.clear()
        _analyzer_factory = factory


def _warn_once(message: str, degrade: str = "pii:regex-fallback") -> None:
    if message in _WARNED:
        return
    _WARNED.add(message)
    sys.stderr.write(f"[prismor] pii: {message}\n")
    try:
        from prismor.runtime.perf import degraded
        degraded(degrade)
    except Exception:
        pass


def _load_error(exc: BaseException, model: str) -> str:
    text = str(exc)
    if (
        isinstance(exc, ImportError)
        or "presidio" in text.lower()
        or "No module named" in text
    ):
        return 'presidio is not installed (pip install "prismor[pii]")'
    if model and (model in text or "E050" in text or "Can't find model" in text):
        return (
            f"spaCy model {model} is not installed "
            f"(python -m spacy download {model})"
        )
    return f"presidio failed to load ({exc.__class__.__name__})"


def _build_analyzer(settings: PiiSettings) -> Any:
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    # Presidio downloads a missing model with pip, in the middle of a tool call:
    # slow, prints on stdout, and exits the process when pip is absent. Fail
    # first, and name the model the operator asked for. The small English model is the default on purpose:
    # en_core_web_lg is hundreds of megabytes and is not what a hook should load.
    if not _model_installed(settings.model):
        raise OSError(f"Can't find model {settings.model}")
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": settings.language, "model_name": settings.model}],
    })
    nlp = provider.create_engine()
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(
        nlp_engine=nlp, languages=[settings.language],
    )
    return AnalyzerEngine(
        nlp_engine=nlp,
        registry=registry,
        supported_languages=[settings.language],
    )


def _analyzer(settings: PiiSettings) -> Tuple[Any, str]:
    key = (settings.language, settings.model)
    with _LOCK:
        factory = _analyzer_factory
        if key in _ENGINES:
            return _ENGINES[key], ""
        if factory is None and key in _UNAVAILABLE:
            return None, _UNAVAILABLE[key]
    if factory is not None:
        try:
            engine = factory(settings)
        except Exception as exc:
            return None, _load_error(exc, settings.model)
        with _LOCK:
            _ENGINES[key] = engine
        return engine, ""
    try:
        engine = _build_analyzer(settings)
    except (Exception, SystemExit) as exc:  # spaCy's CLI helpers call sys.exit
        reason = _load_error(exc, settings.model)
        with _LOCK:
            _UNAVAILABLE[key] = reason
        return None, reason
    with _LOCK:
        _ENGINES[key] = engine
    return engine, ""


# ── detection ────────────────────────────────────────────────────────────────

def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def is_synthetic(entity: str, value: str) -> bool:
    """Fixture values (example.com, 555 numbers, published test PANs) are not findings."""
    if entity == "EMAIL_ADDRESS":
        from prismor.runtime.data_boundary import _is_synthetic_email
        return _is_synthetic_email(value)
    if entity == "PHONE_NUMBER":
        digits = _digits(value)
        national = digits[-10:] if len(digits) >= 10 else digits
        return len(national) >= 6 and national[3:6] == "555"
    if entity == "US_SSN":
        return _digits(value) in _SYNTHETIC_SSN
    if entity == "CREDIT_CARD":
        from prismor.runtime.data_boundary import _TEST_PANS
        return _digits(value) in _TEST_PANS
    if entity == "IBAN_CODE":
        compact = re.sub(r"\s+", "", value).upper()
        return compact in _SYNTHETIC_IBAN
    if entity == "IP_ADDRESS":
        return _skip_ip(value)
    return False


def _nhs_ok(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit() or digits == digits[0] * 10:
        return False
    total = sum(int(d) * w for d, w in zip(digits[:9], range(10, 1, -1)))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(digits[9])


def resolve_overlaps(hits: Sequence[PiiHit]) -> List[PiiHit]:
    """Keep the higher-scoring span when two recognisers cover the same characters."""
    ordered = sorted(hits, key=lambda h: (-h.score, -(h.end - h.start), h.start))
    kept: List[PiiHit] = []
    for hit in ordered:
        if any(not (hit.end <= prev.start or hit.start >= prev.end) for prev in kept):
            continue
        kept.append(hit)
    kept.sort(key=lambda h: h.start)
    return kept


def _merge_overlaps(text: str, hits: Sequence[PiiHit]) -> List[PiiHit]:
    """Join overlapping spans into one, labelled by the best-scoring hit.

    Dropping the loser is not enough once patterns are free-form: a custom
    pattern for a company domain would win over the email holding it, and the
    local part would stay readable.
    """
    out: List[PiiHit] = []
    for hit in sorted(hits, key=lambda h: (h.start, -h.end)):
        if out and hit.start < out[-1].end:
            last = out[-1]
            best = max(last, hit, key=lambda h: (h.score, h.end - h.start))
            end = max(last.end, hit.end)
            out[-1] = PiiHit(best.entity, best.score, last.start, end, text[last.start:end])
        else:
            out.append(hit)
    return out


def _append_unique(hits: List[PiiHit], hit: PiiHit) -> None:
    for prev in hits:
        if prev.entity == hit.entity and prev.start == hit.start and prev.end == hit.end:
            return
    hits.append(hit)


def _detect_regex(text: str, settings: PiiSettings) -> List[PiiHit]:
    wanted = set(settings.entities)
    if not wanted:
        return []
    hits: List[PiiHit] = []
    structured = wanted & {
        "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN",
    }
    if structured:
        from prismor.runtime.data_boundary import classify
        kind_map = {
            "email": "EMAIL_ADDRESS",
            "phone": "PHONE_NUMBER",
            "card": "CREDIT_CARD",
            "iban": "IBAN_CODE",
            "ssn": "US_SSN",
        }
        for match in classify(text, context="body"):
            entity = kind_map.get(match.kind)
            if not entity or entity not in wanted or match.synthetic:
                continue
            _append_unique(hits, PiiHit(
                entity, 0.85, match.start, match.end, match.value,
            ))

    if "US_SSN" in wanted:
        for match in _SSN_RE.finditer(text):
            value = match.group(0)
            if is_synthetic("US_SSN", value):
                continue
            _append_unique(hits, PiiHit("US_SSN", 0.85, match.start(), match.end(), value))

    if "PHONE_NUMBER" in wanted:
        for match in _PHONE_RE.finditer(text):
            value = match.group(0)
            if is_synthetic("PHONE_NUMBER", value):
                continue
            _append_unique(hits, PiiHit(
                "PHONE_NUMBER", 0.75, match.start(), match.end(), value,
            ))

    if "UK_NHS" in wanted:
        for match in _NHS_RE.finditer(text):
            digits = "".join(match.groups())
            if not _nhs_ok(digits):
                continue
            value = match.group(0)
            # Higher than a phone on the same digits: a checksummed NHS number
            # is the more specific reading of that span.
            _append_unique(hits, PiiHit("UK_NHS", 0.9, match.start(), match.end(), value))

    if "IP_ADDRESS" in wanted:
        for match in _IP_RE.finditer(text):
            value = match.group(0)
            if is_synthetic("IP_ADDRESS", value):
                continue
            _append_unique(hits, PiiHit(
                "IP_ADDRESS", 0.6, match.start(), match.end(), value,
            ))

    return [
        hit for hit in resolve_overlaps(hits)
        if hit.score >= settings.score_threshold and hit.entity in wanted
    ]


def _hits_from_analyzer(text: str, results: Iterable[Any], settings: PiiSettings) -> List[PiiHit]:
    wanted = set(settings.entities)
    hits: List[PiiHit] = []
    for result in results:
        entity = str(getattr(result, "entity_type", "") or getattr(result, "entity", ""))
        if not wanted or entity not in wanted:
            continue
        try:
            start, end = int(result.start), int(result.end)
            score = float(result.score)
        except (TypeError, ValueError, AttributeError):
            continue
        if end <= start or start < 0 or end > len(text) or score < settings.score_threshold:
            continue
        value = text[start:end]
        if is_synthetic(entity, value):
            continue
        if entity in ("PERSON", "LOCATION") and _is_command_text(value):
            continue
        hits.append(PiiHit(entity, score, start, end, value))
    if "PHONE_NUMBER" in wanted:
        # Presidio scores a phone number 0.4 unless a word like "phone" is near
        # it, under the default threshold. A lower threshold would also let in
        # order IDs and timestamps, so the regex backend's phone pass runs too.
        phones = [h for h in hits if h.entity == "PHONE_NUMBER"]
        for hit in _detect_regex(text, replace(settings, entities=("PHONE_NUMBER",))):
            if not any(p.start <= hit.start and hit.end <= p.end for p in phones):
                hits.append(hit)
    return resolve_overlaps(hits)


def _detect_presidio(text: str, settings: PiiSettings) -> Tuple[List[PiiHit], str]:
    engine, err = _analyzer(settings)
    if engine is None:
        return [], err
    try:
        results = engine.analyze(
            text=text,
            language=settings.language,
            entities=list(settings.entities) or None,
            score_threshold=float(settings.score_threshold),
        )
    except Exception as exc:
        return [], f"presidio analyze failed ({exc.__class__.__name__})"
    return _hits_from_analyzer(text, results, settings), ""


def detect(text: str, settings: PiiSettings) -> PiiResult:
    """Find PII in ``text``. Never raises. Disabled settings return no hits.

    Presidio is imported only when ``settings.backend`` is ``presidio`` and the
    call actually runs. A missing install or model falls back to regex.
    """
    requested = settings.backend
    if not settings.enabled or not isinstance(text, str) or not text.strip():
        return PiiResult(requested_backend=requested, backend="off")

    started = time.perf_counter()
    unsupported = tuple(e for e in settings.entities if e not in REGEX_ENTITIES)
    fallback = ""
    backend = "presidio" if requested == "presidio" else "regex"
    hits: List[PiiHit] = []
    allowed = {v.lower() for v in settings.allow_list}
    # The whole text is scanned, max_chars at a time: skipping the tail would
    # leave PII unmasked under redact+enforce. Windows overlap so a value cut
    # at one boundary is whole in the next; resolve_overlaps keeps the full span.
    step = settings.max_chars - min(_CHUNK_OVERLAP, settings.max_chars // 4)
    for offset in range(0, len(text), step):
        chunk = text[offset:offset + settings.max_chars]
        if backend == "presidio":
            found, err = _detect_presidio(chunk, settings)
            if err:
                fallback = err
                _warn_once(f"{err}; using the regex detector")
                backend = "regex"
        if backend == "regex":
            found = _detect_regex(chunk, settings)
        hits.extend(PiiHit(h.entity, h.score, h.start + offset, h.end + offset, h.value)
                    for h in found if h.value.strip().lower() not in allowed)
        if offset + settings.max_chars >= len(text):
            break
    # Over the whole text, not per window: a pattern may match more than the
    # overlap. No fixture filter either: the org wrote exactly what it means.
    for name, regex in settings.custom_patterns:
        hits.extend(PiiHit(name, 1.0, m.start(), m.end(), m.group(0))
                    for m in re.finditer(regex, text)
                    if m.end() > m.start() and m.group(0).strip().lower() not in allowed)

    return PiiResult(
        hits=tuple(_merge_overlaps(text, hits)),
        backend=backend,
        requested_backend=requested,
        fallback_reason=fallback,
        unsupported=unsupported if backend == "regex" else (),
        latency_ms=(time.perf_counter() - started) * 1000,
    )


# ── redaction ────────────────────────────────────────────────────────────────

def public_mask(value: str) -> str:
    """A sample safe to store. Fixed width: the first and last letter plus the
    length of a short name or ID is enough to narrow down who it is."""
    return "••••"


@functools.lru_cache(maxsize=4)
def _token_key(secrets_dir: Path) -> bytes:
    """This machine's key for the ``token`` style, made on first use.

    Kept in the vault, whose read guard covers it: with the key, a phone number
    could be guessed from its token.
    """
    path = secrets_dir / ".meta" / "pii-token.key"
    if not path.is_file():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent)     # 0600
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(os.urandom(32))
            try:
                os.link(tmp, path)      # first process wins, always a whole key
            except FileExistsError:
                pass
        finally:
            os.unlink(tmp)
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("pii token key is damaged")
    return key


_LETTERS = str.maketrans("0123456789", "ghijklmnop")


def _keyed_token(value: str, entity: str) -> str:
    """``<EMAIL_ADDRESS_kbfhacjdmelg>``: the same person reads the same all through
    a session, and nobody without the key can guess who it is. Letters only, so
    the next scan does not take a token for a phone number."""
    from prismor.runtime.cloaking.secrets_store import secrets_dir
    try:
        key = _token_key(secrets_dir())
    except (OSError, ValueError) as exc:
        _warn_once(f"no key for mask_style token ({exc.__class__.__name__}); using replace", "pii:token-key")
        return f"<{entity}>"
    same = " ".join(value.split()).casefold()
    digest = hmac.new(key, same.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    return f"<{entity}_{digest.translate(_LETTERS)}>"


def _local_token(value: str, entity: str, style: str) -> str:
    if style == "replace":
        return f"<{entity}>"
    if style == "redact":
        return "[REDACTED]"
    if style == "token":
        return _keyed_token(value, entity)
    if style == "hash":
        # Truncated so a finding-sized string cannot be the value itself.
        # Short identifiers can still be guessed from a hash; mask or replace
        # is the style to use for SSN, NHS and phone numbers, or token.
        return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return "•" * max(len(value), 1)


def mask_token(hit: PiiHit, settings: PiiSettings) -> str:
    """What ``hit`` reads as once masked under these settings."""
    return _local_token(hit.value, hit.entity, settings.mask_style)


def _anonymize_local(text: str, hits: Sequence[PiiHit], style: str) -> str:
    ordered = sorted(resolve_overlaps(hits), key=lambda h: h.start, reverse=True)
    for hit in ordered:
        text = text[: hit.start] + _local_token(hit.value, hit.entity, style) + text[hit.end :]
    return text


def _anonymizer():
    global _ANONYMIZER, _ANONYMIZER_FAILED
    if _ANONYMIZER_FAILED:
        return None
    if _ANONYMIZER is not None:
        return _ANONYMIZER
    try:
        from presidio_anonymizer import AnonymizerEngine
        engine = AnonymizerEngine()
    except Exception:
        _ANONYMIZER_FAILED = True
        return None
    _ANONYMIZER = engine
    return engine


def _anonymize_presidio(text: str, hits: Sequence[PiiHit], style: str) -> Optional[str]:
    """Run presidio-anonymizer. ``None`` when it is missing or declines."""
    if style in ("hash", "token"):
        # The anonymizer's hash operator emits a full digest. The local
        # truncation is the documented contract, so hash stays local. It has
        # no operator for a token.
        return None
    engine = _anonymizer()
    if engine is None:
        return None
    try:
        from presidio_analyzer import RecognizerResult
        from presidio_anonymizer.entities import OperatorConfig
    except Exception:
        return None
    results = [
        RecognizerResult(entity_type=h.entity, start=h.start, end=h.end, score=h.score)
        for h in resolve_overlaps(hits)
    ]
    if style == "replace":
        operators = {
            h.entity: OperatorConfig("replace", {"new_value": f"<{h.entity}>"})
            for h in hits
        }
        operators["DEFAULT"] = OperatorConfig("replace", {"new_value": "<PII>"})
    elif style == "redact":
        operators = {"DEFAULT": OperatorConfig("replace", {"new_value": "[REDACTED]"})}
    else:
        operators = {"DEFAULT": OperatorConfig("mask", {
            "masking_char": "•", "chars_to_mask": 10000, "from_end": False,
        })}
    try:
        out = engine.anonymize(text=text, analyzer_results=results, operators=operators)
    except Exception:
        return None
    rendered = getattr(out, "text", None)
    return rendered if isinstance(rendered, str) else None


def anonymize(
    text: str,
    hits: Sequence[PiiHit],
    style: str = "mask",
    *,
    prefer_presidio: bool = True,
) -> str:
    """Replace ``hits`` in ``text``. Uses presidio-anonymizer when it is installed."""
    if not hits:
        return text
    if style not in MASK_STYLES:
        style = "mask"
    if prefer_presidio:
        rendered = _anonymize_presidio(text, hits, style)
        if rendered is not None:
            return rendered
    return _anonymize_local(text, hits, style)


def redact_text(text: str, settings: PiiSettings, *, prefer_presidio: bool = True) -> str:
    """Mask ``text`` when this policy redacts in enforce mode. Otherwise unchanged."""
    if (
        not isinstance(text, str)
        or not text
        or not settings.enabled
        or settings.action != "redact"
        or settings.mode != "enforce"
    ):
        return text
    result = detect(text, settings)
    if not result.hits:
        return text
    return anonymize(text, result.hits, settings.mask_style, prefer_presidio=prefer_presidio)


# A client resends its whole history on every turn, so the same strings come back
# again and again. Held in this process's memory only.
_detect_cached = functools.lru_cache(maxsize=1024)(detect)


def _masked(text: str, settings: PiiSettings) -> str:
    from prismor.runtime.inline_images import is_image
    if not text.strip() or is_image(text):
        return text
    hits = _detect_cached(text, settings).hits
    return anonymize(text, hits, settings.mask_style) if hits else text


#: Keys whose value the provider or client matches exactly. A digit pattern
#: rewriting one breaks the request, and none holds prose.
_OPAQUE_KEYS = frozenset({
    "id", "type", "role", "model", "name", "call_id", "tool_use_id", "tool_call_id", "toolUseId",
    "item_id", "previous_response_id", "file_id", "signature", "thoughtSignature",
    "thought_signature", "encrypted_content", "media_type", "mimeType", "file_data", "bytes",
    "filePath", "status", "finish_reason", "stop_reason",
})


def mask_tree(node: Any, settings: PiiSettings, content: bool = False) -> Any:
    """A copy of a request body or tool result with the PII in it masked.

    ``content`` is set once inside a tool call's own arguments or result object:
    there ``id`` and ``name`` are data, and may well be somebody's.
    """
    if isinstance(node, str):
        return _masked(node, settings)
    if isinstance(node, list):
        return [mask_tree(v, settings, content) for v in node]
    if not isinstance(node, dict):
        return node
    if not content and node.get("signature") and "thinking" in node:
        return node     # signed by the provider, which wrote it; a changed byte is a 400
    out: Dict[Any, Any] = {}
    for key, value in node.items():
        inner = content or (key in ("input", "args", "arguments", "response", "json")
                            and isinstance(value, dict))
        opaque = not content and isinstance(value, str) and (
            key in _OPAQUE_KEYS or (key == "data" and node.get("type") != "text"))
        out[key] = value if opaque else mask_tree(value, settings, inner)
    return out


# ── findings ─────────────────────────────────────────────────────────────────

def _severity(hits: Sequence[PiiHit]) -> str:
    if any(h.entity in _HIGH_ENTITIES for h in hits):
        return "HIGH"
    return "MEDIUM"


def _verdict(settings: PiiSettings) -> Tuple[str, str, Optional[str]]:
    """``(action, mode, transform)`` for the finding.

    ``observe`` only records. ``redact`` and ``block`` change the call only
    when ``settings.pii.mode`` is ``enforce``, the same split as every other
    rule: the action says what to do, the mode says whether it acts.
    """
    if settings.action == "observe" or settings.mode != "enforce":
        return "warn", "observe", None
    if settings.action == "block":
        return "block", "enforce", None
    return "modify", "enforce", "pii_ner_redact"


def _dedupe_values(hits: Sequence[PiiHit]) -> List[PiiHit]:
    seen = set()
    out: List[PiiHit] = []
    for hit in hits:
        key = (hit.entity, hit.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out


def finding_from_hits(
    hits: Sequence[PiiHit],
    *,
    index: int,
    session_id: str = "",
    settings: PiiSettings,
    backend: str = "presidio",
    fallback_reason: str = "",
    unsupported: Sequence[str] = (),
    latency_ms: float = 0.0,
    subject: Optional[Dict[str, Any]] = None,
    suppressed_by: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """One finding for the whole event. Evidence is masked; ``hits`` values are not copied."""
    unique = _dedupe_values(hits)
    if not unique:
        return None
    counts: Dict[str, int] = {}
    best: Dict[str, PiiHit] = {}
    for hit in unique:
        counts[hit.entity] = counts.get(hit.entity, 0) + 1
        current = best.get(hit.entity)
        if current is None or hit.score > current.score:
            best[hit.entity] = hit
    names = sorted(counts, key=lambda e: (e not in _HIGH_ENTITIES, e))
    label = ", ".join(
        f"{name} ×{counts[name]}" if counts[name] > 1 else name for name in names
    )
    samples = []
    for name in names[:_MAX_EVIDENCE_ENTITIES]:
        hit = best[name]
        samples.append(f"{name} {public_mask(hit.value)} ({hit.score:.2f})")
    extra = len(names) - _MAX_EVIDENCE_ENTITIES
    if extra > 0:
        samples.append(f"+{extra} more")
    action, mode, transform = _verdict(settings)
    finding_id = f"{RULE_ID}-{index}"
    finding: Dict[str, Any] = {
        "id": f"{session_id}:{finding_id}" if session_id else finding_id,
        "severity": _severity(unique),
        "category": "pii_exposure",
        "title": f"PII detected ({backend}): {label}",
        "evidence": ", ".join(samples),
        "eventIndex": index,
        "ruleId": RULE_ID,
        "action": action,
        "mode": mode,
        "entities": names,
        "piiBackend": backend,
        "piiLatencyMs": round(latency_ms, 2),
        "remediation": (
            "Raw values are not stored. Tune settings.pii (entities, "
            "score_threshold, action, mode, mask_style) in .prismor/policy.yaml."
        ),
    }
    if subject:
        finding["subject"] = subject
    if transform:
        finding["transform"] = transform
    if fallback_reason:
        finding["piiFallback"] = fallback_reason
    if unsupported and backend == "regex":
        finding["piiUnsupported"] = list(unsupported)
    if suppressed_by is not None:
        finding["suppressedBy"] = suppressed_by
    return finding


def screen_event(
    event: Dict[str, Any],
    field_values: Dict[str, str],
    index: int,
    session_id: str = "",
    *,
    settings: PiiSettings,
    allowlist_match: Optional[Callable[[str], Any]] = None,
    include_suppressed: bool = False,
    subject: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Scan the event's text fields. Returns zero or one finding.

    ``allowlist_match`` is handed the raw text in memory so an operator can
    exempt a known value. That text is not stored on the finding.
    """
    if (
        not settings.enabled
        or event.get("_script_line")
        or event.get("_bulk_scan")
        or event.get("_pii_done")
    ):
        return []
    if event.get("type") == "memory" and settings.mode == "enforce":
        # An instruction file is scanned along with a session's first prompt.
        # Stopping that prompt would stop every prompt in the repo, and nobody
        # can rephrase a CLAUDE.md out of it: record the hit instead.
        settings = replace(settings, mode="observe")
    elif settings.action == "redact" and event.get("type") in ("shell", "file_read", "file_write"):
        # These run on this machine. With a mask in it a command fails and a file
        # is saved wrong, so the call runs as written and the hit is recorded.
        # What comes back is masked before the model reads it.
        from prismor.runtime.policy_engine import _is_pre_action_event
        if _is_pre_action_event(event):
            settings = replace(settings, mode="observe")
    chunks: List[str] = []
    for name in settings.fields:
        value = field_values.get(name) or ""
        if isinstance(value, str) and value.strip():
            chunks.append(value)
    if not chunks:
        return []

    hits: List[PiiHit] = []
    backend = "presidio" if settings.backend == "presidio" else "regex"
    fallback = ""
    unsupported: Tuple[str, ...] = ()
    latency = 0.0
    for chunk in chunks:
        result = detect(chunk, settings)
        hits.extend(result.hits)
        latency += result.latency_ms
        if result.backend == "regex":
            backend = "regex"
        if result.fallback_reason:
            fallback = result.fallback_reason
        if result.unsupported:
            unsupported = result.unsupported
    if not hits:
        return []

    suppressed = None
    if allowlist_match is not None:
        try:
            entry = allowlist_match("\n".join(chunks))
        except Exception:
            entry = None
        if entry is not None:
            if not include_suppressed:
                return []
            suppressed = {
                "id": getattr(entry, "id", ""),
                "reason": getattr(entry, "reason", ""),
            }

    finding = finding_from_hits(
        hits,
        index=index,
        session_id=session_id,
        settings=settings,
        backend=backend,
        fallback_reason=fallback,
        unsupported=unsupported,
        latency_ms=latency,
        subject=subject,
        suppressed_by=suppressed,
    )
    if finding and event.get("type") == "prompt" and finding["mode"] == "enforce":
        finding["remediation"] = (
            "Remove the personal data from the prompt and send it again. A hook can stop a "
            "prompt but not rewrite it. The value was not stored."
        )
    return [finding] if finding else []
