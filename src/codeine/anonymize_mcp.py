"""MCP tools for reversible anonymization of sensitive data."""

from __future__ import annotations

import json
import os

from mcp.server.fastmcp import FastMCP

from . import anonymize as core

REVEAL_ENV = "CODEINE_ANON_ALLOW_REVEAL"

ANONYMIZE_INSTRUCTIONS = """\
ANONIMIZACIÓN REVERSIBLE / PSEUDONIMIZACIÓN (usar SIEMPRE que sea necesario): antes de enviar,
registrar o pegar datos sensibles (identidades, documentos fiscales, salud, finanzas/IBAN/tarjetas,
credenciales, tokens, cookies, IPs/MAC, ubicaciones, empresas o clientes) a un modelo externo,
log, ticket, issue, commit o a un tercero, llama a `anonymize_text`; devuelve tokens opacos
reversibles. Restaura los originales solo fuera del agente con la CLI `codeine-anonymize reveal`
(en el destino final de confianza). Usa `detect_sensitive` para auditar un texto sin exponer los
valores. Nunca escribas secretos en claro."""

ANON_TOOLS = ("anonymize_text", "detect_sensitive")


def reveal_enabled() -> bool:
    """MCP reveal is opt-in; the agent must not get plaintext back by default (S2)."""
    return os.environ.get(REVEAL_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _entity(entity: core.Entity) -> dict:
    return {"type": entity.type, "token": entity.token, "start": entity.start, "end": entity.end}


def anonymize_text(
    text: str,
    scope: str = "",
    types: list[str] | None = None,
    extra_terms: list[str] | None = None,
) -> str:
    """Reversibly anonymize sensitive data (personal data, credentials, tokens, companies) in text.

    Returns JSON {"text", "count", "entities": [{"type", "token", "start", "end"}], "key_fingerprint"}.
    Sensitive values become opaque reversible tokens like [EMAIL_0a1b2c3d4e5f.ciphertext.tag].
    Use it before handing sensitive data to an LLM, a log, a ticket or any third party.
    """
    result = core.anonymize(text, scope=scope, types=types, extra_terms=extra_terms or [])
    return json.dumps(
        {
            "text": result.text,
            "count": len(result.entities),
            "entities": [_entity(entity) for entity in result.entities],
            "key_fingerprint": core.key_fingerprint(),
        },
        ensure_ascii=False,
    )


def reveal_text(text: str, scope: str = "") -> str:
    """Restore the original values behind every reversible token produced by anonymize_text.

    Disabled unless CODEINE_ANON_ALLOW_REVEAL=1. Prefer the CLI `codeine-anonymize reveal`.
    Returns JSON {"text", "revealed", "unrevealed", "key_fingerprint"}.
    """
    if not reveal_enabled():
        raise PermissionError(
            f"reveal_text is disabled by default (S2); use `codeine-anonymize reveal` "
            f"or set {REVEAL_ENV}=1 to expose it to the model")
    restored, revealed, unrevealed = core.reveal(text, scope=scope)
    return json.dumps(
        {
            "text": restored,
            "revealed": revealed,
            "unrevealed": unrevealed,
            "key_fingerprint": core.key_fingerprint(),
        },
        ensure_ascii=False,
    )


def detect_sensitive(text: str, types: list[str] | None = None, extra_terms: list[str] | None = None) -> str:
    """List the sensitive data found in text without exposing the values.

    Returns JSON {"count", "entities": [{"type", "token", "start", "end"}]} where offsets point at
    the original text and token is the reversible replacement.
    """
    entities = core.detect(text, types=types, extra_terms=extra_terms or [])
    return json.dumps({"count": len(entities), "entities": [_entity(entity) for entity in entities]}, ensure_ascii=False)


def register_tools(mcp) -> None:
    """Attach the anonymization layer to a FastMCP instance: two tools by default (S2).

    `reveal_text` is only exposed when CODEINE_ANON_ALLOW_REVEAL is truthy. Tools are
    registered through the class method on purpose: instance-level decorators that log
    call arguments must never receive the raw sensitive text these tools handle.
    """

    tools = {"anonymize_text": anonymize_text, "detect_sensitive": detect_sensitive}
    names = list(ANON_TOOLS)
    if reveal_enabled():
        tools["reveal_text"] = reveal_text
        names.append("reveal_text")
    for name in names:
        FastMCP.tool(mcp, name=name)(tools[name])
    target = getattr(mcp, "_mcp_server", mcp)
    target.instructions = f"{mcp.instructions or ''}\n\n{ANONYMIZE_INSTRUCTIONS}".strip()
