import ast
import argparse
import tokenize
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--project", required=True)
parser.add_argument("--file", required=True)
parser.add_argument("--symbol")
parser.add_argument("--query", default="")
args = parser.parse_args()

root = Path(args.project).resolve(strict=True)
path = (root / args.file).resolve(strict=True)

if not path.is_relative_to(root):
    raise SystemExit("File outside project.")

blocked = {
    ".venv", "venv", ".git", "repos",
    "models", "__pycache__", "keys",
    "portfolio-studio"
}

relative = path.relative_to(root)

if any(part.lower() in blocked for part in relative.parts):
    raise SystemExit("Excluded directory.")

if path.suffix.lower() != ".py":
    raise SystemExit("Only Python source supported.")

if any(word in path.name.lower() for word in (
    "secret", "credential", "backup", "password"
)):
    raise SystemExit("Excluded source file.")

tracked = subprocess.run(
    ["git", "ls-files", "--error-unmatch",
     relative.as_posix()],
    cwd=root,
    capture_output=True
)

if tracked.returncode != 0:
    raise SystemExit(
        "Source is not Git-tracked. Review before access."
    )

with tokenize.open(path) as f:
    text = f.read()

lines = text.splitlines()
tree = ast.parse(text)
symbols = []

class Index(ast.NodeVisitor):
    def __init__(self):
        self.scope = []

    def collect(self, node):
        name = ".".join(self.scope + [node.name])
        decorators = getattr(node, "decorator_list", [])

        start = min(
            [node.lineno] +
            [d.lineno for d in decorators]
        )

        symbols.append((
            name, start, node.end_lineno
        ))

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = collect
    visit_AsyncFunctionDef = collect
    visit_ClassDef = collect

Index().visit(tree)

print("FILE:", relative.as_posix())

if args.symbol:
    matches = [
        item for item in symbols
        if item[0] == args.symbol
    ]

    if len(matches) != 1:
        raise SystemExit(
            "Use an exact qualified symbol name."
        )

    name, start, end = matches[0]
    content = "\n".join(lines[start-1:end])

    if len(content) > 12000:
        raise SystemExit(
            "Symbol too large. Request a smaller source range."
        )

    print(f"SYMBOL: {name} | Lines {start}-{end}")
    print(content)

else:
    terms = args.query.lower().split()

    ranked = sorted(
        symbols,
        key=lambda item: sum(
            term in item[0].lower()
            for term in terms
        ),
        reverse=True
    )

    if terms:
        ranked = [
            item for item in ranked
            if any(t in item[0].lower() for t in terms)
        ]

    for name, start, end in ranked[:15]:
        print(f"{name}: L{start}-{end}")

    print("Use --symbol with an exact name for full source.")
