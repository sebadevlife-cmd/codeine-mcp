"""Conservative, local Tree-sitter rules for Python and JS/TS edits."""

import re
from collections import Counter

from .parser import get_cached_parser

FIX = {
    95: "Parse data instead of executing expressions.",
    78: "Use a fixed executable and argv without a shell.",
    89: "Bind SQL parameters separately.",
    79: "Render escaped text or sanitize HTML.",
    502: "Use JSON or yaml.safe_load.",
    918: "Validate scheme and destination against an allowlist.",
    22: "Resolve paths and enforce containment under a trusted root.",
}


def classify(node):
    if node.type == "jsx_attribute":
        if (
            node.text.startswith(b"dangerouslySetInnerHTML")
            and b"DOMPurify.sanitize(" not in node.text
        ):
            return 79
        return
    if node.type not in {"call", "call_expression"}:
        return
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if not fn or not args or not args.named_children:
        return
    name = fn.text.decode().replace(" ", "")
    first = args.named_children[0]
    value = first.text.decode()
    literal = first.type in {"string", "string_literal", "template_string"} and not any(
        c.type in {"interpolation", "template_substitution"} for c in first.named_children
    )
    if name in {"pickle.loads", "pickle.load"} or (
        name == "yaml.load" and not re.search(rb"\bLoader\s*=\s*(?:yaml\.)?SafeLoader\b", args.text)
    ):
        return 502
    if name in {
        "path.join",
        "os.path.join",
        "open",
        "fs.readFile",
        "fs.readFileSync",
        "send_file",
    } and re.search(r"(?i)\b(req|request|input|params|query|user\w*)\b", args.text.decode()):
        return 22
    if literal:
        return
    if name in {"eval", "Function"} or (name == "exec" and node.type == "call"):
        return 95
    if (
        name
        in {"os.system", "os.popen", "child_process.exec", "child_process.execSync", "execSync"}
        or (name == "exec" and node.type == "call_expression")
        or (name.startswith("subprocess.") and re.search(rb"shell\s*=\s*True", args.text))
    ):
        return 78
    if name.split(".")[-1] in {"execute", "executemany", "query", "raw"} and (
        first.type in {"binary_operator", "binary_expression", "template_string", "string"}
        or ".format(" in value
    ):
        return 89
    if name in {"fetch", "axios", "axios.get", "axios.post", "requests.get", "requests.post"}:
        return 918


def findings(source, lang):
    stack = [get_cached_parser(lang).parse(source.encode()).root_node]
    while stack:
        node = stack.pop()
        if cwe := classify(node):
            yield (cwe, node.text), node.start_point[0] + 1
        stack.extend(reversed(node.named_children))


def ast_security_guard(original, patched, lang):
    if lang not in {"python", "javascript", "typescript", "tsx", "jsx"}:
        return ""
    old = Counter(key for key, _ in findings(original, lang))
    for key, line in findings(patched, lang):
        if old[key]:
            old[key] -= 1
            continue
        cwe = key[0]
        return f"[REJECTED] L{line} CWE-{cwe}\n{FIX[cwe]}"
    return ""
