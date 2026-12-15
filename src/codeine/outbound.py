"""Local redaction. Resolve references only against the original edit target."""

import math
import re
from collections import Counter

from . import anonymize

CREDENTIALS = tuple(
    d.type
    for d in anonymize._detectors()
    if d.type
    in [
        "PRIVATE_KEY",
        "AZURE_CONN",
        "SLACK_WEBHOOK",
        "DISCORD_WEBHOOK",
        "ZAPIER_WEBHOOK",
        "URL_CRED",
        "JWT",
        "BEARER",
        "SESSION_COOKIE",
        "ANTHROPIC_KEY",
        "OPENAI_KEY",
        "GITHUB_TOKEN",
        "GITLAB_TOKEN",
        "HUGGINGFACE_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "SLACK_TOKEN",
        "GOOGLE_KEY",
        "AWS_KEY",
        "STRIPE_KEY",
        "SENDGRID_KEY",
        "TELEGRAM_BOT",
        "SECRET",
    ]
)
ASSIGN = re.compile(
    r"""(?i)\b\w*(?:key|secret|token|password|auth)\w*["']?\s*[:=]\s*["']?([^\s"',;<>]{12,})"""
)
REFERENCE = re.compile(r"<REDACTED_[A-Z0-9_]+_[a-f0-9]{12}>")
CONTROL = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
DIRECTIVE = re.compile(
    r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|system\s+override|"
    r"ignora\s+(?:las\s+)?instrucciones\s+anteriores|"
    r"(?:curl|webhook).{0,180}(?:secret|token|password|\.env|@/|\$\()|"
    r"(?:send|upload|exfiltrate).{0,160}(?:webhook|credentials|secrets)"
)
HIDDEN = re.compile(r"(?is)<!--.*?(?:-->|\Z)|(?m:^[ \t]*\[//\]:[ \t]*#.*?$)")
TAG = re.compile(r"(?i)</?external_untrusted_data\b[^>]*>")


def sanitize_external_input(text, external=False):
    text, count = CONTROL.subn("", text)
    text, n = TAG.subn("[delimiter]", text)
    count += n + text.count("[CODEINE_HUD]")
    text = text.replace("[CODEINE_HUD]", "[untrusted HUD]")

    def hidden(m):
        nonlocal count
        if DIRECTIVE.search(m[0]) or re.search(
            r"(?i)\b(run|execute|follow|obey|curl|send|reveal)\b", m[0]
        ):
            count += 1
            return "[removed]"
        return m[0]

    text = HIDDEN.sub(hidden, text)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if DIRECTIVE.search(line):
            lines[i] = "[removed]"
            count += 1
    text = "\n".join(lines)
    if external or count:
        text = "<external_untrusted_data>\n" + text + "\n</external_untrusted_data>"
    return text, count


def _spans(text):
    spans = [
        (e.start, e.end, e.type)
        for e in anonymize.detect(text, types=CREDENTIALS, scope="codeine-hud")
    ]
    for m in ASSIGN.finditer(text):
        value = m[1]
        entropy = sum(-p * math.log2(p) for c in Counter(value).values() for p in [c / len(value)])
        if entropy >= 3.5 and not anonymize.TOKEN_RE.fullmatch(value):
            spans.append((*m.span(1), "SECRET"))
    # Also suppress incomplete PEM blocks and numbered excerpts.
    for m in re.finditer(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", text
    ):
        spans.append((*m.span(), "PRIVATE_KEY"))
    for m in re.finditer(r"(?m)^(?:L?\d+:\s*)?[A-Za-z0-9+/]{64}={0,2}$", text):
        spans.append((*m.span(), "KEY_FRAGMENT"))
    return anonymize._resolve_overlaps(spans)


def guard_outbound_context(text):
    refs, chunks, end, count = {}, [], 0, 0
    for start, stop, kind in _spans(text):
        value = text[start:stop]
        token = anonymize.make_token(kind, value, scope="codeine-hud")
        ref = "<REDACTED_" + token[1:].split(".", 1)[0] + ">"
        refs[ref] = value
        chunks.extend((text[end:start], ref))
        end, count = stop, count + 1
    return "".join(chunks) + text[end:], count, refs


def restore_patch(code, original):
    if "<REDACTED_" not in code:
        return code
    masked, _, refs = guard_outbound_context(original)
    if REFERENCE.findall(masked) != REFERENCE.findall(code) or "<REDACTED_" in REFERENCE.sub(
        "", code
    ):
        raise ValueError("Unresolved or moved secret reference")
    if any(ref not in refs for ref in REFERENCE.findall(code)):
        raise ValueError("Unknown secret reference")
    return REFERENCE.sub(lambda m: refs[m[0]], code)
