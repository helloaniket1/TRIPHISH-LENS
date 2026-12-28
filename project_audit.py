
from pathlib import Path
import re

roots = [
    "App.py", "README.md", "requirements.txt", ".gitignore",
    "ml_models", "utils", "tests", "templates", "static"
]

extensions = {".py", ".md", ".txt", ".html", ".css", ".js", ".json"}
files = []

for item in roots:
    p = Path(item)
    if p.is_file():
        files.append(p)
    elif p.is_dir():
        files.extend(
            f for f in p.rglob("*")
            if f.is_file() and f.suffix.lower() in extensions
        )

parts = []

for p in sorted(set(files)):
    try:
        content = p.read_text(encoding="utf-8", errors="replace")

        content = re.sub(
            r"(?im)^([^\n]*(?:secret|password|token|api[_-]?key|smtp_pass)[^\n]*(?:=|:)\s*).+$",
            r"\1[REDACTED]",
            content
        )

        parts.append(
            f"\n\n========== {p} ==========\n{content}"
        )
    except Exception as error:
        parts.append(f"\nREAD ERROR: {p}: {error}")

Path("project_audit.txt").write_text(
    "\n".join(parts),
    encoding="utf-8"
)

print("Audit report created.")
print("Files scanned:", len(files))
print("Report size:", Path("project_audit.txt").stat().st_size, "bytes")
