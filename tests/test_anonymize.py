from __future__ import annotations

import asyncio
import io
import json
import random
import string

import pytest
from mcp.server.fastmcp import FastMCP

from codeine import anonymize as core
from codeine import anonymize_cli, anonymize_mcp, app, server

KEY = "00" * 15 + "7f" + "11" * 16
OPENAI = "sk-" + "proj-" + string.ascii_lowercase + "0123456789abcd"
ANTHROPIC = "sk-" + "ant-api03-" + string.ascii_uppercase + "xyz1234567890"
GITHUB = "gh" + "p_" + string.ascii_letters[:36]
GITHUB_PAT = "github" + "_pat_11ABCDEFG0abcdefghijklmnopqrstuvwxyz1234567890"
GITLAB = "gl" + "pat-" + string.ascii_letters[:20]
SLACK = "xox" + "b-123456789012-abcdefghijklmnop"
GOOGLE = "AI" + "za" + (string.ascii_uppercase + "abcdef1234567")[:35]
AWS = "AK" + "IAIOSFODNN7EXAMPLE"
STRIPE = "sk_" + "live_abc123def456ghi789"
SENDGRID = "SG" + "." + string.ascii_letters[:22] + "." + string.ascii_letters[:43]
TELEGRAM = "110201543" + ":AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
SLACK_HOOK = "https://hooks." + "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
ZAPIER_HOOK = "https://hooks." + "zapier.com/hooks/catch/123456/abcdef/"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvw"
PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ\n-----END RSA PRIVATE KEY-----"
CORPUS = (
    "Informe del cliente.\n"
    "Nombre: María José de la Torre\n"
    "Empresa: Instituto Raimongaja SL.(Contactar por correo)\n"
    f"Email: maria.torre@raimongaja.es  Telefono: +34 612 345 678  Otro: 914567890\n"
    f"DNI 12345678Z, NIE X1234567L, CIF A46103836 y P4610383F\n"
    "IBAN ES91 2100 0418 4502 0005 1332, tarjeta 4111 1111 1111 1111\n"
    "Dirección: Calle Serrano nº 21, 28001 Madrid\n"
    f"OPENAI_API_KEY={OPENAI}\nANTHROPIC_KEY='{ANTHROPIC}'\nGITHUB={GITHUB}\nPAT={GITHUB_PAT}\n"
    f"gitlab: {GITLAB}\nslack: {SLACK}\ngoogle: {GOOGLE}\naws: {AWS}\nstripe: {STRIPE}\n"
    f"sendgrid: {SENDGRID}\ntelegram: {TELEGRAM}\nhook: {SLACK_HOOK}\nzapier: {ZAPIER_HOOK}\n"
    f"Authorization: Bearer {JWT}\n"
    f"db: postgres://rakazo_app:S3cret0-Pass@10.0.0.5:5432/rakazo\n"
    f"{PRIVATE_KEY}\n"
    "Servidor 172.217.16.14 visto desde la API.\n"
)
EXPECTED_TYPES = {
    "PERSON", "COMPANY", "EMAIL", "PHONE", "ES_DNI", "ES_NIE", "ES_CIF", "IBAN", "CARD", "ADDRESS", "OPENAI_KEY",
    "ANTHROPIC_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN", "SLACK_TOKEN", "GOOGLE_KEY", "AWS_KEY", "STRIPE_KEY",
    "SENDGRID_KEY", "TELEGRAM_BOT", "SLACK_WEBHOOK", "ZAPIER_WEBHOOK", "BEARER", "URL_CRED", "PRIVATE_KEY", "IPV4",
}
CLEAN = (
    "The agent runs indefinitely and wakes up periodically. Each stretch of work is called a run.\n"
    "El cliente recibe el resultado y algunos detalles, no todo el proceso paso a paso.\n"
    "La reunión es el 2026-11-25 a las 10:30 en la sala 4 del edificio de task-123 y risk-assessment.\n"
    "Version 1.2.3.4, hosts 192.168.1.4 y 8.8.8.8, referencia ref-612345678-x, OTROS-2026/1234.\n"
    "El token de acceso se refresca cada hora; el password debe tener 12 caracteres.\n"
    "class Worker:\n    def __init__(self, name: str, lease_seconds: int = 30) -> None:\n"
    "        self.name = name\n        self.lease = lease_seconds\n"
    "    def run(self) -> dict:\n        return {'ok': True, 'retries': 3}\n"
    "password = os.environ.get('PASSWORD')\nsecret = secrets.token_hex(32)\ntoken = process.env.TOKEN\n"
    "api_key: string\nclient_secret: <your-client-secret>\ndb_pass: ${DB_PASSWORD}\n"
)


@pytest.fixture(autouse=True)
def isolated_key(monkeypatch, tmp_path):
    monkeypatch.setenv("CODEINE_ANON_KEY", KEY)
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(tmp_path / "anon.key"))
    core.reset_key_cache()
    yield
    core.reset_key_cache()


def types_in(text: str, **kwargs) -> list[str]:
    return [entity.type for entity in core.detect(text, **kwargs)]


def test_round_trip_on_mixed_corpus():
    result = core.anonymize(CORPUS, scope="tenant-a")
    assert set(types_in(CORPUS)) == EXPECTED_TYPES
    assert result.text != CORPUS
    assert "maria.torre@raimongaja.es" not in result.text
    restored, revealed, unrevealed = core.reveal(result.text, scope="tenant-a")
    assert restored == CORPUS
    assert revealed == len(result.entities)
    assert unrevealed == 0
    for entity in result.entities:
        assert result.text.count(entity.token) == 1


def test_clean_text_is_returned_untouched():
    result = core.anonymize(CLEAN)
    assert result.entities == []
    assert result.text == CLEAN


@pytest.mark.parametrize(
    "text, expected",
    [
        ("escribe a juan.perez+tag@sub.acme.es por favor", ["EMAIL"]),
        ("llama al 612345678 o al +34 914 567 890 o al +1 415 555 2671", ["PHONE", "PHONE", "PHONE"]),
        ("DNI 12345678Z", ["ES_DNI"]),
        ("NIE X1234567L", ["ES_NIE"]),
        ("CIF A46103836", ["ES_CIF"]),
        ("CIF P4610383F", ["ES_CIF"]),
        ("IBAN ES91 2100 0418 4502 0005 1332", ["IBAN"]),
        ("tarjeta 4111-1111 1111 1111", ["CARD"]),
        ("host 172.217.16.14 responde", ["IPV4"]),
        (f"Bearer {JWT}", ["BEARER"]),
        ("postgres://user:p%40ss@db.internal:5432/app", ["URL_CRED"]),
        (f"token={OPENAI}", ["OPENAI_KEY"]),
        (f"ANTHROPIC_API_KEY={ANTHROPIC}", ["ANTHROPIC_KEY"]),
        (f"gh {GITHUB}", ["GITHUB_TOKEN"]),
        (f"gh {GITHUB_PAT}", ["GITHUB_TOKEN"]),
        (f"gitlab {GITLAB}", ["GITLAB_TOKEN"]),
        (f"slack {SLACK}", ["SLACK_TOKEN"]),
        (f"google {GOOGLE}", ["GOOGLE_KEY"]),
        (f"aws {AWS}", ["AWS_KEY"]),
        (f"stripe {STRIPE}", ["STRIPE_KEY"]),
        (f"sg {SENDGRID}", ["SENDGRID_KEY"]),
        (f"tg {TELEGRAM}", ["TELEGRAM_BOT"]),
        (SLACK_HOOK, ["SLACK_WEBHOOK"]),
        (ZAPIER_HOOK, ["ZAPIER_WEBHOOK"]),
        (PRIVATE_KEY, ["PRIVATE_KEY"]),
        ("password: hunter2", ["SECRET"]),
        ('"token": "abcdef123456"', ["SECRET"]),
        ("client_secret: 'ZmFrZS1zZWNyZXQtMTIz'", ["SECRET"]),
        ("Nombre: María José de la Torre", ["PERSON"]),
        ("El cliente se llama Antonio Vega y vive en Sevilla.", ["PERSON"]),
        ("Atendido por: Lucía Fernández Rubio", ["PERSON"]),
        ("Sr. García abandonó la reunión.", ["PERSON"]),
        ("Empresa: Acme Soluciones S.L. (Murcia)", ["COMPANY"]),
        ("Cliente: Acme", ["COMPANY"]),
        ("Acme Industries GmbH abre oficina", ["COMPANY"]),
        ("Dirección: Calle Serrano nº 21, 28001 Madrid", ["ADDRESS"]),
    ],
)
def test_detector_positives(text, expected):
    entities = core.detect(text)
    assert [entity.type for entity in entities] == expected, [text[entity.start:entity.end] for entity in entities]
    restored, revealed, _ = core.reveal(core.anonymize(text).text)
    assert restored == text
    assert revealed == len(expected)


@pytest.mark.parametrize(
    "text",
    [
        "Task-123 y risk-assessment y sk-etch",
        "el valor AKIA no es una clave",
        "DNI 12345678A",
        "NIE X1234567A",
        "CIF A46103834",
        "CIF P4610383G",
        "IBAN ES92 2100 0418 4502 0005 1332",
        "tarjeta 4111 1111 1111 1112",
        "ping a 192.168.1.4 y a 8.8.8.8",
        "version 1.2.3.4 publicada",
        "referencia ref-612345678-x y fecha 20261125",
        "password: string",
        "password: <tu-clave>",
        "db_pass: ${DB_PASSWORD}",
        "secret = secrets.token_hex(32)",
        "token = process.env.TOKEN",
        "El token de acceso caduca pronto",
        "La empresa propone reunirse el lunes",
        "cliente_id = 5 y clientId = 'x'",
        "El nombre de la variable es count",
        "Se llama a la función antes de continuar",
        "Sr Garcia sin punto no es tratamiento",
        "import Bearer\nfrom tokens import list",
    ],
)
def test_detector_negatives(text):
    assert types_in(text) == [], text



@pytest.mark.parametrize(
    "text, name",
    [
        ("Contacto: María José de la Torre, maria@acme.es", "María José de la Torre"),
        ("Nombre: Ana de los Ríos", "Ana de los Ríos"),
        ("Titular: Pedro de las Heras Gil", "Pedro de las Heras Gil"),
        ("Sr. Martín van der Berg firmó", "Martín van der Berg"),
        ("Solicitante: João dos Santos", "João dos Santos"),
    ],
)
def test_person_span_covers_surname_particles(text, name):
    spans = [text[e.start:e.end] for e in core.detect(text) if e.type == "PERSON"]
    assert spans == [name]
    assert name.split()[-1] not in core.anonymize(text).text


def test_person_does_not_consume_next_line():
    text = "Nombre: Lucía López\nEmpresa: Acme Soluciones S.L."
    entities = [(e.type, text[e.start:e.end]) for e in core.detect(text)]
    assert ("PERSON", "Lucía López") in entities
    assert ("COMPANY", "Acme Soluciones S.L.") in entities
    assert not any("\n" in value for kind, value in entities if kind == "PERSON")


@pytest.mark.parametrize("value", ["ana.25@correo.net", "juan@example.com"])
def test_email_before_sentence_period(value):
    text = f"Escribí a {value}."
    assert [(e.type, text[e.start:e.end]) for e in core.detect(text) if e.type == "EMAIL"] == [
        ("EMAIL", value)
    ]


@pytest.mark.parametrize("number", ["91 726 90 17", "+34 91 726 90 17"])
def test_fixed_line_grouped_2_3_2_2(number):
    text = "Llamadle al " + number
    assert [(e.type, text[e.start:e.end]) for e in core.detect(text) if e.type == "PHONE"] == [
        ("PHONE", number)
    ]


@pytest.mark.parametrize("text, value", [
    ("DB_PASSWORD=JgpixW0BfWtNaw!", "JgpixW0BfWtNaw!"),
    ("POSTGRES_PASSWORD: s3cr3tValue", "s3cr3tValue"),
    ("MYSQL_ROOT_PASSWORD=abcdef123", "abcdef123"),
])
def test_prefixed_secret_variables(text, value):
    assert ("SECRET", value) in [(e.type, text[e.start:e.end]) for e in core.detect(text)]


@pytest.mark.parametrize("text", [
    "stock 600 123 unidades",
    "password = getenv('DB_PASS')",
    "token = os.environ['API_TOKEN']",
])
def test_new_detector_negatives(text):
    assert not core.detect(text)


def test_entity_offsets_point_at_original_text():
    text = "👋👩‍💻 correo: juan@example.com — fin"
    entity = core.detect(text)[0]
    assert text[entity.start:entity.end] == "juan@example.com"


def test_overlaps_pick_the_longest_span():
    text = f"db = postgres://user:{OPENAI}@host/db"
    entities = core.detect(text)
    assert [entity.type for entity in entities] == ["URL_CRED"]
    assert text[entities[0].start:entities[0].end] == f"postgres://user:{OPENAI}@host/db"


def test_tokens_are_stable_within_a_scope_and_isolated_across_scopes():
    first = core.anonymize("mail juan@example.com", scope="a").entities[0].token
    again = core.anonymize("mail juan@example.com", scope="a").entities[0].token
    other = core.anonymize("mail juan@example.com", scope="b").entities[0].token
    assert first == again
    assert first != other
    assert core.reveal(first, scope="b") == (first, 0, 1)
    assert core.reveal(first, scope="a") == ("juan@example.com", 1, 0)


def test_tampered_and_foreign_tokens_are_left_untouched():
    token = core.make_token("EMAIL", "juan@example.com", scope="s")
    kind, rest = token[1:-1].split("_", 1)
    identifier, ciphertext, tag = rest.split(".")
    tampered = f"[{kind}_{identifier}.{ciphertext[:-1]}{'A' if ciphertext[-1] != 'A' else 'B'}.{tag}]"
    assert core.reveal(f"a {tampered} b", scope="s") == (f"a {tampered} b", 0, 1)
    assert core.reveal(f"a {token} b", scope="s") == ("a juan@example.com b", 1, 0)
    foreign = "texto [EMAIL_000000000000.XYZ.AAAAAAAAAAAAAAAAAAAAAA] suelto"
    assert core.reveal(foreign) == (foreign, 0, 1)


def test_existing_tokens_survive_anonymization_and_are_revealed():
    inner = core.make_token("PERSON", "Ana Ruiz", scope="s")
    text = f"Firmado por {inner} y por Ana Ruiz el martes."
    result = core.anonymize(text, scope="s")
    assert result == core.AnonymizeResult(text, [])
    assert core.reveal(result.text, scope="s") == ("Firmado por Ana Ruiz y por Ana Ruiz el martes.", 1, 0)


def test_anonymization_is_idempotent():
    text = "Nombre: Ana Ruiz"
    once = core.anonymize(text, scope="s").text
    assert core.anonymize(once, scope="s").text == once
    assert core.reveal(once, scope="s") == (text, 1, 0)


def test_types_filter_and_unknown_types():
    assert types_in(f"clave {OPENAI} y juan@example.com", types=["EMAIL"]) == ["EMAIL"]
    with pytest.raises(ValueError):
        core.detect("x", types=["NOPE"])


def test_extra_terms_are_case_insensitive_and_take_regex_metacharacters_literally():
    text = "Hablamos de Eurocine S.L. y de EUROCINE (y de C++ developers) en la reunión"
    entities = core.detect(text, extra_terms=["eurocine s.l.", "EUROCINE", "C++"])
    assert [entity.type for entity in entities] == ["TERM", "TERM", "TERM"]
    assert [text[entity.start:entity.end] for entity in entities] == ["Eurocine S.L.", "EUROCINE", "C++"]
    assert types_in(text, types=["EMAIL"], extra_terms=["Eurocine S.L.", "EUROCINE", "C++"]) == ["TERM", "TERM", "TERM"]


def test_key_from_environment_wins_and_is_shared_across_instances(monkeypatch, tmp_path):
    token = core.make_token("EMAIL", "a@b.co", scope="s")
    fingerprint = core.key_fingerprint()
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(tmp_path / "other.key"))
    core.reset_key_cache()
    assert core.key_fingerprint() == fingerprint
    assert core.make_token("EMAIL", "a@b.co", scope="s") == token
    assert not (tmp_path / "other.key").exists()
    monkeypatch.setenv("CODEINE_ANON_KEY", "otra-frase-de-paso-muy-larga")
    core.reset_key_cache()
    assert core.key_fingerprint() != fingerprint
    assert core.reveal(token, scope="s") == (token, 0, 1)


def test_key_file_is_created_once_and_reused(monkeypatch, tmp_path):
    path = tmp_path / "keys" / "anon.key"
    monkeypatch.delenv("CODEINE_ANON_KEY")
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(path))
    first = core.load_key()
    assert path.exists()
    assert len(path.read_text(encoding="utf-8").strip()) == 64
    core.reset_key_cache()
    assert core.load_key() == first
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(tmp_path / "keys" / "second.key"))
    core.reset_key_cache()
    assert core.load_key() != first


def test_missing_key_is_reported_clearly(monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.delenv("CODEINE_ANON_KEY")
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(blocker / "anon.key"))
    core.reset_key_cache()
    with pytest.raises(core.AnonymizeError):
        core.load_key()


def test_randomized_round_trip():
    rng = random.Random(20261125)
    pieces = [
        OPENAI, "juan.perez@acme.es", "+34 612 345 678", "ES91 2100 0418 4502 0005 1332", "12345678Z", JWT,
        "Nombre: Ana Ruiz", "Empresa: Acme S.L.", "Calle Mayor 5", "Bearer abcdefghijklmnop.qrstuv", "[bracket]",
        "{{brace}}", "emoji 🙂🚀", "áéíóú ñ ü ç", "עברית טקסט", " lignes\nnouvelle ", "password: hunter2",
        "sk-ant-oat01-" + string.digits * 4, "ref-612345678-x", "192.168.1.4", "and", "órgano", "🇪🇸", "\t", "\\backslash",
    ]
    for _ in range(1500):
        text = "".join(rng.choice(pieces) + rng.choice([" ", "\n", "", ", ", " ✦ "]) for _ in range(rng.randint(1, 9)))
        anonymized = core.anonymize(text, scope="fuzz")
        assert core.reveal(anonymized.text, scope="fuzz")[0] == text, text


def test_large_input_stays_linear():
    text = ("Texto ordinario sin datos sensibles. " * 22000) + f"clave {OPENAI}"
    import time

    started = time.perf_counter()
    result = core.anonymize(text)
    elapsed = time.perf_counter() - started
    assert [entity.type for entity in result.entities] == ["OPENAI_KEY"]
    assert elapsed < 30, elapsed


def test_mcp_tool_functions_return_the_documented_json():
    payload = json.loads(anonymize_mcp.anonymize_text("mail juan@example.com", scope="s", types=["EMAIL"]))
    assert set(payload) == {"text", "count", "entities", "key_fingerprint"}
    assert payload["count"] == 1
    assert set(payload["entities"][0]) == {"type", "token", "start", "end"}
    assert payload["key_fingerprint"] == core.key_fingerprint()
    restored = json.loads(anonymize_mcp.reveal_text(payload["text"], scope="s"))
    assert restored == {"text": "mail juan@example.com", "revealed": 1, "unrevealed": 0, "key_fingerprint": core.key_fingerprint()}
    detected = json.loads(anonymize_mcp.detect_sensitive("mail juan@example.com y Acme", extra_terms=["Acme"]))
    assert set(detected) == {"count", "entities"}
    assert detected["count"] == 2
    assert "juan@example.com" not in anonymize_mcp.detect_sensitive("mail juan@example.com")


def test_register_tools_adds_the_three_tools_without_the_instance_decorator():
    mcp = FastMCP("test")

    def spy(*args, **kwargs):
        raise AssertionError("instance tool decorator must not be used")

    mcp.tool = spy
    anonymize_mcp.register_tools(mcp)
    names = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert {"anonymize_text", "reveal_text", "detect_sensitive"} <= names


def test_app_main_exposes_all_tools_and_the_usage_rule(monkeypatch):
    launched = []
    monkeypatch.setattr(server, "main", lambda: launched.append(True))
    app.main()
    assert launched == [True]
    names = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert len(names) == 18
    assert {"anonymize_text", "reveal_text", "detect_sensitive"} <= names
    assert "get_file_skeleton" in names
    assert "anonymize_text" in (server.mcp.instructions or "")


def test_cli_modes():
    source = "Contacto: Juan Pérez, mail juan@example.com\n"
    out = io.StringIO()
    assert anonymize_cli.main(["anonymize", "--scope", "s"], stdin=io.StringIO(source), stdout=out) == 0
    anonymized = json.loads(out.getvalue())
    assert anonymized["count"] == 2
    out = io.StringIO()
    assert anonymize_cli.main(["reveal", "--scope", "s"], stdin=io.StringIO(anonymized["text"]), stdout=out) == 0
    assert json.loads(out.getvalue()) == {"text": source, "revealed": 2, "unrevealed": 0}
    out = io.StringIO()
    assert anonymize_cli.main(["detect", "--types", "EMAIL"], stdin=io.StringIO(source), stdout=out) == 0
    assert json.loads(out.getvalue())["count"] == 1
    out = io.StringIO()
    assert anonymize_cli.main([], stdin=io.StringIO(source), stdout=out) == 0
    assert json.loads(out.getvalue())["count"] == 2


def test_cli_usage_error_and_key_error(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as exc:
        anonymize_cli.main(["destroy"], stdin=io.StringIO("x"), stdout=io.StringIO())
    assert exc.value.code == 2
    monkeypatch.delenv("CODEINE_ANON_KEY")
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("CODEINE_ANON_KEY_FILE", str(blocker / "k"))
    core.reset_key_cache()
    errors = io.StringIO()
    monkeypatch.setattr(anonymize_cli.sys, "stderr", errors)
    assert anonymize_cli.main(["detect"], stdin=io.StringIO("mail juan@example.com"), stdout=io.StringIO()) == 1
    assert "CODEINE_ANON_KEY" in errors.getvalue()


# --- Detectors added after v1.1.0's first cut (24 types) --------------------
# All values are synthetic: checksums are computed, never taken from real people.

HF_TOKEN = "hf" + "_abcdefghijABCDEFGHIJ1234"
NPM_TOKEN = "npm" + "_" + "a" * 12 + "B" * 12 + "123456"
PYPI_TOKEN = "pypi" + "-AgEIcHlwaS5vcmc" + "x" * 20
AZURE_CONN = (
    "DefaultEndpointsProtocol=https;AccountName=acct01;AccountKey="
    + "Ab1+" * 8 + "==;EndpointSuffix=core.windows.net"
)
DISCORD_HOOK = "https://discord" + ".com/api/webhooks/123456789012345678/abcDEF_ghi-JKL"


@pytest.mark.parametrize(
    "text, expected, value",
    [
        (AZURE_CONN, "AZURE_CONN", AZURE_CONN),
        (DISCORD_HOOK, "DISCORD_WEBHOOK", DISCORD_HOOK),
        ("Cookie: sessionid=abc123DEF456ghi789", "SESSION_COOKIE", "abc123DEF456ghi789"),
        (f"hf {HF_TOKEN}", "HUGGINGFACE_TOKEN", HF_TOKEN),
        (f"npm {NPM_TOKEN}", "NPM_TOKEN", NPM_TOKEN),
        (f"pypi {PYPI_TOKEN}", "PYPI_TOKEN", PYPI_TOKEN),
        ("SWIFT: DEUTDEFF500", "SWIFT_BIC", "DEUTDEFF500"),
        ("pago a 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "CRYPTO_WALLET", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
        ("eth: 0x52908400098527886E0F7030069857D2E4169EE7", "CRYPTO_WALLET", "0x52908400098527886E0F7030069857D2E4169EE7"),
        ("btc: 1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "CRYPTO_WALLET", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
        ("NSS 28/12345678/40", "ES_NSS", "28/12345678/40"),
        ("SSN: 123-45-6789", "US_SSN", "123-45-6789"),
        ("CUIT 20-12345678-6", "AR_CUIT", "20-12345678-6"),
        ("CPF 529.982.247-25", "BR_CPF", "529.982.247-25"),
        ("RUT 12.345.678-5", "CL_RUT", "12.345.678-5"),
        ("CURP GODE561231HDFRRN09", "MX_CURP", "GODE561231HDFRRN09"),
        ("RFC: GODE561231AB1", "MX_RFC", "GODE561231AB1"),
        ("VAT ID: DE123456789", "EU_VAT", "DE123456789"),
        ("Pasaporte: PAA123456", "PASSPORT", "PAA123456"),
        ("mac 3c:22:fb:12:34:56", "MAC_ADDRESS", "3c:22:fb:12:34:56"),
        ("host 2a00:1450:4003:80e::200e responde", "IPV6", "2a00:1450:4003:80e::200e"),
        ("Fecha de nacimiento: 14/03/1985", "BIRTH_DATE", "14/03/1985"),
        ("Historia clínica: HC-2024-0099", "HEALTH_ID", "HC-2024-0099"),
        ("Diagnóstico: diabetes tipo 2", "MEDICAL_NOTE", "diabetes tipo 2"),
        ("Matrícula: 1234 BCD", "LICENSE_PLATE", "1234 BCD"),
        ("Coordenadas: 40.4168, -3.7038", "GEO_COORD", "40.4168, -3.7038"),
    ],
)
def test_new_detector_positives(text, expected, value):
    entities = core.detect(text)
    assert [(e.type, text[e.start:e.end]) for e in entities] == [(expected, value)]
    anonymized = core.anonymize(text).text
    assert value not in anonymized
    restored, revealed, _ = core.reveal(anonymized)
    assert (restored, revealed) == (text, 1)


@pytest.mark.parametrize(
    "text",
    [
        "0x0000000000000000000000000000000000000000",
        "SSN: 000-12-3456",
        "SSN: 666-12-3456",
        "CUIT 20-12345678-0",
        "CPF 111.111.111-11",
        "CPF 529.982.247-26",
        "RUT 12.345.678-4",
        "NSS 28/12345678/00",
        "mac 00:00:00:00:00:00 y ff:ff:ff:ff:ff:ff",
        "ping ::1 y fe80::1 y 2001:db8::1",
        "hora 12:30:45",
        "hf_short y npm_short",
        "Diagnóstico pendiente",
        "la ubicación es Madrid",
    ],
)
def test_new_detector_negatives(text):
    assert types_in(text) == [], text


def test_every_detector_type_has_a_positive_test():
    covered = {"EMAIL", "PHONE", "ES_DNI", "ES_NIE", "ES_CIF", "IBAN", "CARD", "IPV4", "BEARER",
               "URL_CRED", "OPENAI_KEY", "ANTHROPIC_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN",
               "SLACK_TOKEN", "GOOGLE_KEY", "AWS_KEY", "STRIPE_KEY", "SENDGRID_KEY",
               "TELEGRAM_BOT", "SLACK_WEBHOOK", "ZAPIER_WEBHOOK", "PRIVATE_KEY", "SECRET",
               "PERSON", "COMPANY", "ADDRESS", "JWT", "TERM"}
    covered |= {params[1] for params in test_new_detector_positives.pytestmark[0].args[1]}
    assert set(core.sensitive_types()) <= covered


def test_activity_log_is_off_by_default_and_never_stores_argument_values(monkeypatch, tmp_path):
    log_file = tmp_path / "activity.log"
    monkeypatch.setattr(server, "LOG_DIR", tmp_path)
    monkeypatch.setattr(server, "LOG_FILE", log_file)
    secret_cmd = "echo Bearer " + GITHUB
    monkeypatch.delenv("CODEINE_ACTIVITY_LOG", raising=False)
    server.run_pruned_command(secret_cmd, str(tmp_path))
    assert not log_file.exists()

    monkeypatch.setenv("CODEINE_ACTIVITY_LOG", "1")
    server.run_pruned_command(secret_cmd, str(tmp_path))
    logged = log_file.read_text(encoding="utf-8")
    assert "[run_pruned_command]" in logged
    assert GITHUB not in logged and "echo" not in logged


def test_activity_log_rotates(monkeypatch, tmp_path):
    log_file = tmp_path / "activity.log"
    monkeypatch.setattr(server, "LOG_DIR", tmp_path)
    monkeypatch.setattr(server, "LOG_FILE", log_file)
    monkeypatch.setattr(server, "LOG_MAX_BYTES", 10)
    monkeypatch.setenv("CODEINE_ACTIVITY_LOG", "1")
    log_file.write_text("x" * 50, encoding="utf-8")
    server._write_log("fresh\n")
    assert log_file.read_text(encoding="utf-8") == "fresh\n"
    assert (tmp_path / "activity.log.1").read_text(encoding="utf-8") == "x" * 50
