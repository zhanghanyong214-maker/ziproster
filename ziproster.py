"""Compare a directory and a ZIP archive without extracting any members."""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import stat
import sys
import unicodedata
import zipfile
import zlib
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from html import escape
from pathlib import Path, PureWindowsPath
from typing import BinaryIO

__version__ = "0.1.0"
MIB = 1024 * 1024
DEFAULT_LIMIT = 8192
KINDS = ("missing", "extra", "changed", "moved", "same")


class CheckError(ValueError):
    """A complete, unambiguous comparison was impossible."""


@dataclass(frozen=True)
class Fingerprint:
    size: int
    sha256: str


@dataclass(frozen=True)
class Entry:
    status: str
    folder: str | None
    archive: str | None
    local: Fingerprint | None
    packed: Fingerprint | None


@dataclass
class Report:
    entries: list[Entry]
    stripped_root: str | None
    ignored_folder: int
    ignored_archive: int

    @property
    def counts(self):
        totals = Counter(row.status for row in self.entries)
        return {key: totals[key] for key in KINDS}

    @property
    def matches(self):
        return all(row.status == "same" for row in self.entries)

    def to_dict(self):
        return {"schema": 1, "matches": self.matches, "counts": self.counts, **asdict(self)}


def fingerprint(stream: BinaryIO) -> Fingerprint:
    digest = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: stream.read(MIB), b""):
        size += len(chunk)
        digest.update(chunk)
    return Fingerprint(size, digest.hexdigest())


def normalized(name: str) -> str:
    # ZIP member names use '/', including when the checker runs on Windows.
    if (
        not name
        or "\\" in name
        or "\x00" in name
        or PureWindowsPath(name).drive
        or any(p in ("", ".", "..") for p in name.split("/"))
    ):
        raise CheckError(f"Unsafe or ambiguous path: {name!r}")
    try:
        name.encode("utf-8")
    except UnicodeError as exc:
        raise CheckError(f"Non-Unicode filename: {name!r}") from exc
    return unicodedata.normalize("NFC", name)


def mac_metadata(name: str) -> bool:
    parts = name.split("/")
    return "__MACOSX" in parts or parts[-1] == ".DS_Store" or parts[-1].startswith("._")


def scan_folder(root: Path, ignore_mac: bool):
    if root.is_symlink() or not root.is_dir():
        raise CheckError(f"Expected a real directory: {root}")
    files = {}
    ignored = 0

    def fail(error):
        raise error

    for directory, dirs, names in os.walk(root, onerror=fail):
        for part in sorted(dirs + names):
            path = Path(directory) / part
            key = normalized(path.relative_to(root).as_posix())
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise CheckError(f"Link or special file in directory: {key!r}")
            if ignore_mac and mac_metadata(key):
                ignored += 1
                continue
            if key in files:
                raise CheckError(f"Duplicate normalized directory path: {key!r}")
            with path.open("rb") as stream:
                files[key] = fingerprint(stream)
                after = os.fstat(stream.fileno())
            if (
                not os.path.samestat(info, after)
                or info.st_size != after.st_size
                or info.st_mtime_ns != after.st_mtime_ns
            ):
                raise CheckError(f"File changed during scan: {key!r}")
    return files, ignored


def scan_zip(path: Path, strip_root: bool, ignore_mac: bool, max_mib: int):
    if max_mib <= 0:
        raise CheckError("The ZIP size limit must be positive.")
    members = {}
    ignored = total = 0
    prefix = None
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            raw = item.orig_filename
            key = normalized(raw.removesuffix("/"))
            mode = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            if mode and mode != (stat.S_IFDIR if item.is_dir() else stat.S_IFREG):
                raise CheckError(f"Link or special ZIP member: {key!r}")
            if item.is_dir():
                continue
            if ignore_mac and mac_metadata(key):
                ignored += 1
                continue
            if item.flag_bits & 1:
                raise CheckError(f"Encrypted ZIP member: {key!r}")
            if key in members:
                raise CheckError(f"Duplicate normalized ZIP path: {key!r}")
            total += item.file_size
            if total > max_mib * MIB:
                raise CheckError(f"Uncompressed ZIP exceeds {max_mib} MiB. See --max-mib.")
            members[key] = item
        if strip_root:
            roots = {key.split("/")[0] for key in members}
            if len(roots) != 1 or any("/" not in key for key in members):
                raise CheckError("--strip-root requires one common top-level ZIP directory.")
            prefix = roots.pop()
        files = {}
        for key, item in sorted(members.items()):
            relative = normalized(key.split("/", 1)[1]) if prefix else key
            with archive.open(item) as stream:
                files[relative] = fingerprint(stream)
            if files[relative].size != item.file_size:
                raise CheckError(f"ZIP size mismatch: {key!r}")
    return files, ignored, prefix


def compare(folder, archive, *, strip_root=False, ignore_mac=False, max_mib=DEFAULT_LIMIT):
    """Return a Report. Only unique unmatched content pairs qualify as moves."""
    root = Path(folder)
    path = Path(archive)
    if path.is_symlink() or not path.is_file():
        raise CheckError(f"Expected a regular ZIP file: {path}")
    if root.resolve() in path.resolve().parents:
        raise CheckError("Place the ZIP outside the directory being checked.")
    packed, skipped_zip, prefix = scan_zip(path, strip_root, ignore_mac, max_mib)
    local, skipped_local = scan_folder(root, ignore_mac)
    rows = []
    for key in local.keys() & packed.keys():
        status = "same" if local[key] == packed[key] else "changed"
        rows.append(Entry(status, key, key, local[key], packed[key]))

    def unmatched(left, right):
        groups = defaultdict(list)
        for key in left.keys() - right.keys():
            groups[left[key]].append(key)
        return groups

    missing = unmatched(local, packed)
    extra = unmatched(packed, local)
    for digest in missing.keys() | extra.keys():
        a, b = missing.get(digest, []), extra.get(digest, [])
        if len(a) == len(b) == 1:
            rows.append(Entry("moved", a[0], b[0], digest, digest))
        else:
            rows.extend(Entry("missing", key, None, digest, None) for key in a)
            rows.extend(Entry("extra", None, key, None, digest) for key in b)
    rows.sort(key=lambda row: (KINDS.index(row.status), row.folder or row.archive))
    return Report(rows, prefix, skipped_local, skipped_zip)


LABELS = {
    "en": ("Missing", "Extra", "Changed", "Possible move", "Identical"),
    "zh": ("缺失", "多出", "内容有变", "可能改名或移动", "一致"),
}


def html_report(report: Report, lang="en") -> str:
    """Produce a stand-alone report. No input path is embedded in script or CSS."""

    def tr(en, zh):
        return zh if lang == "zh" else en

    labels = dict(zip(KINDS, LABELS[lang]))
    counts = report.counts
    changes = len(report.entries) - counts["same"]
    title = (
        tr("Files match", "文件一致")
        if report.matches
        else tr(f"Differences found · {changes}", f"发现 {changes} 项差异")
    )
    cards = "".join(
        f'<button data-filter="{k}" aria-pressed="false"><i class="{k}"></i>'
        f"{labels[k]}<b>{counts[k]}</b></button>"
        for k in KINDS
    )
    note = tr("Ignored metadata", "已忽略的元数据文件")
    note += f" · {tr('Folder', '文件夹')} {report.ignored_folder} / ZIP {report.ignored_archive}"
    if report.stripped_root:
        note += tr(" · Removed prefix ", " · 已去除前缀 ") + escape(report.stripped_root) + "/"

    def cell(name, value):
        if value is None:
            return '<td class="muted">—</td>'
        return (
            f"<td><bdi>{escape(name)}</bdi><details><summary>{value.size:,} B</summary>"
            f"<code>SHA-256 {value.sha256}</code></details></td>"
        )

    rows = "".join(
        f'<tr data-kind="{r.status}"><td><i class="{r.status}"></i>{labels[r.status]}</td>'
        f"{cell(r.folder, r.local)}{cell(r.archive, r.packed)}</tr>"
        for r in report.entries
    )
    return f"""<!doctype html>
<html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>ZipRoster · {title}</title>
<style>{STYLE}</style>
<main>
<header><strong>▥ &nbsp; ZipRoster</strong><span>SHA-256 &nbsp;/&nbsp; v{
        __version__
    }</span></header>
<h1>{title}</h1><p>{note}</p>
<nav aria-label="{tr("Status", "状态")}">{cards}</nav>
<section><button data-filter="all" aria-pressed="true">{tr("All", "全部")}</button>
<button data-filter="differences" aria-pressed="false">{tr("Differences", "只看差异")}</button>
<input type="search" placeholder="{tr("Search paths", "搜索路径")}" aria-label="{
        tr("Search paths", "搜索路径")
    }">
<output aria-live="polite">{len(report.entries)} / {len(report.entries)}</output></section>
<table><thead><tr><th>{tr("Status", "状态")}</th><th>{tr("Folder", "文件夹")}</th>
<th>ZIP</th></tr></thead><tbody>{rows}</tbody></table>
<p>{
        tr(
            "Select a byte count to see its SHA-256 digest. A possible move pairs unique unmatched files with identical bytes.",
            "点击字节数查看 SHA-256。仅当两侧未匹配文件中各有一份相同内容时，才标记为可能改名或移动。",
        )
    }</p>
</main><script>{SCRIPT}</script></html>"""


STYLE = """
*{box-sizing:border-box}body{margin:0;color:#183633;background:#f6f8f6;font:15px/1.55 system-ui,sans-serif}
main{max-width:1080px;padding:0 4% 36px;margin:auto}header,section{display:flex;align-items:center;gap:10px}
header{padding:24px 0;border-bottom:1px solid #ccd8d5;justify-content:space-between}
strong{font-size:20px;letter-spacing:-.6px}span,output,code{font:13px ui-monospace,monospace}
h1{letter-spacing:-.04em;font-size:clamp(28px,4vw,42px);margin:32px 0 0}
p,summary,span,output,.muted{color:#506964}p{margin:6px 0 24px;font-size:14px}
nav{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
button,input{border:1px solid #cdd8d5;border-radius:9px;padding:9px 14px;background:white;font:inherit;color:inherit}
button{cursor:pointer;text-align:left}button:hover{border-color:#247b69}
button[aria-pressed=true]{background:#153d38;color:white}nav button{padding:14px}
b{display:block;font-size:28px;line-height:1.3;margin-top:8px;font-variant-numeric:tabular-nums}
i{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px}
.missing{background:#e65740}.extra{background:#5788d7}.changed{background:#e79719}
.moved{background:#a37cee}.same{background:#18a07f}
section{margin:28px 0 12px;flex-wrap:wrap}input{margin-left:auto;max-width:100%;min-width:0}
table{width:100%;table-layout:fixed;text-align:left;border-spacing:0;background:white;border:1px solid #d6dfdd;
border-radius:10px;overflow:hidden;margin-bottom:18px}td,th{padding:14px;overflow-wrap:anywhere;vertical-align:top}
td{border-top:1px solid #e1e8e6}th{font-size:14px;background:#eaf0ee}th:first-child{width:21%}
summary{font-size:13px;cursor:pointer;margin-top:4px}bdi{white-space:pre-wrap}code{font-size:12px}
@media(max-width:760px){nav{grid-template-columns:repeat(2,1fr)}nav button:last-child{grid-column:span 2}
nav button{padding:10px}b{float:right;margin:0;font-size:17px}table{font-size:13px}
td,th{padding:10px 6px}th:first-child{width:25%}input{order:4;width:100%}output{margin-left:auto}}
@media print{section{display:none}body{background:white}tr{break-inside:avoid}}
"""

SCRIPT = """
const buttons = document.querySelectorAll('[data-filter]');
const rows = [...document.querySelectorAll('tbody tr')];
const input = document.querySelector('input');
let filter = 'all';
function update() {
  const q = input.value.toLowerCase().normalize('NFC');
  let visible = 0;
  for (const row of rows) {
    const kind = row.dataset.kind;
    const match = filter === 'all' || filter === kind || (filter === 'differences' && kind !== 'same');
    row.hidden = !match || (q !== '' && ![...row.querySelectorAll('bdi')].some(
      el => el.textContent.toLowerCase().includes(q)));
    if (!row.hidden) visible++;
  }
  document.querySelector('output').textContent = visible + ' / ' + rows.length;
}
for (const button of buttons) {
  button.addEventListener('click', () => {
    filter = button.dataset.filter;
    for (const other of buttons) other.setAttribute('aria-pressed', String(button === other));
    update();
  });
}
input.addEventListener('input', update);
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="reference directory")
    parser.add_argument("zip", type=Path, help="ZIP to check, outside the reference directory")
    parser.add_argument(
        "--strip-root", action="store_true", help="remove a shared ZIP wrapper directory"
    )
    parser.add_argument(
        "--ignore-mac", action="store_true", help="skip .DS_Store, ._* and __MACOSX files"
    )
    parser.add_argument(
        "--max-mib", type=int, default=DEFAULT_LIMIT, help="ZIP uncompressed limit in MiB (8192)"
    )
    parser.add_argument(
        "--html", type=Path, help="create a new offline HTML report outside the input folder"
    )
    parser.add_argument(
        "--lang", choices=LABELS, default="en", help="language for report and status labels"
    )
    parser.add_argument("--json", action="store_true", help="write JSON to stdout")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        if args.html and args.folder.resolve() in args.html.resolve().parents:
            raise CheckError("Save the report outside the directory being checked.")
        report = compare(
            args.folder,
            args.zip,
            strip_root=args.strip_root,
            ignore_mac=args.ignore_mac,
            max_mib=args.max_mib,
        )
        if args.html:
            content = html_report(report, args.lang)
            with args.html.open("x", encoding="utf-8") as out:
                out.write(content)
    except (
        ValueError,
        OSError,
        EOFError,
        RuntimeError,
        zipfile.BadZipFile,
        zlib.error,
        lzma.LZMAError,
    ) as exc:
        print(f"ziproster: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        labels = dict(zip(KINDS, LABELS[args.lang]))
        for row in report.entries:
            if row.status == "same":
                continue
            path = repr(row.folder or row.archive)
            if row.status == "moved":
                path += f" -> {row.archive!r}"
            print(f"{labels[row.status]}: {path}")
        print(" | ".join(f"{labels[k]} {n}" for k, n in report.counts.items()))
    return 0 if report.matches else 1


if __name__ == "__main__":
    raise SystemExit(main())
