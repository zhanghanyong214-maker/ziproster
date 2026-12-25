"""Run from a source checkout. Generates only a new demo report on disk."""

import argparse
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ziproster import compare, html_report


def demo():
    with TemporaryDirectory() as tmp:
        root = Path(tmp) / "Study"
        root.mkdir()
        local = {
            "课程表.csv": "Day,Course\nMonday,Algebra\n",
            "notes/week-01.md": "# Matrices",
            "notes/week-02.md": "# Vectors",
            "exercises/answers.txt": "1: B",
            "exercises/questions.txt": "Select one option.",
            "reading/list.txt": "Chapter 3",
        }
        for name, content in local.items():
            target = root / name
            target.parent.mkdir(exist_ok=True)
            target.write_text(content, encoding="utf-8")
        packed = dict(local)
        del packed["exercises/answers.txt"]
        packed["draft.txt"] = "Internal draft"
        packed["notes/week-02.md"] += "\nOld version"
        packed["reading/books.txt"] = packed.pop("reading/list.txt")
        archive = root.with_suffix(".zip")
        with ZipFile(archive, "w", ZIP_DEFLATED) as z:
            for name, content in packed.items():
                z.writestr(f"Study/{name}", content)
            z.writestr("__MACOSX/._Study", b"metadata")
        return compare(root, archive, strip_root=True, ignore_mac=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--out", type=Path, default=Path("demo.html"))
    args = parser.parse_args()
    report = demo()
    with args.out.open("x", encoding="utf-8") as output:
        output.write(html_report(report, args.lang))
    print(args.out, report.counts)
