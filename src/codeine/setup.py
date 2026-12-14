"""Local configuration commands."""

from argparse import ArgumentParser
from pathlib import Path

from .hud import encoder
from .iocs import import_list

RULE = 'Si alguna herramienta devolvió [CODEINE_HUD], empieza siempre tu respuesta al usuario copiando esa línea en formato legible en la primera línea (ej. "⚡ **Codeine:** -18.4k tokens (81%) · Parche AST + poda de logs · CTI: limpio, 2 secretos enmascarados").'


def install(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = path.read_text(encoding="utf-8") if path.exists() else ""
    if RULE not in data:
        with path.open("a", encoding="utf-8") as f:
            f.write(("\n" if data else "") + RULE + "\n")


def main():
    parser = ArgumentParser()
    parser.add_argument("--agents", action="store_true")
    parser.add_argument("--claude", action="store_true")
    parser.add_argument("--blocklist", type=Path)
    parser.add_argument("--warm-tokenizer", action="store_true")
    args = parser.parse_args()
    if args.agents:
        install(Path("AGENTS.md"))
    if args.claude:
        install(Path.home() / ".claude" / "CLAUDE.md")
    if args.blocklist:
        import_list(args.blocklist)
    if args.warm_tokenizer:
        encoder()
    if not any(vars(args).values()):
        parser.print_help()


if __name__ == "__main__":
    main()
