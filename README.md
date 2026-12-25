# ZipRoster

Check a ZIP against its source folder before sending it. ZipRoster reads both
locally, compares relative paths and SHA-256 hashes, and shows what changed.
It never extracts the archive. Python 3.9+ with no runtime dependencies.

[中文使用说明](README.zh-CN.md) · [Try the demo](examples/demo.py) · [MIT license](LICENSE)

## Quick start

Download [ziproster.py](https://raw.githubusercontent.com/zhanghanyong214-maker/ziproster/main/ziproster.py)
or clone this repository. Run from the directory containing the script.
On Windows, substitute `py` for `python3`.

```sh
python3 ziproster.py ./notes ./notes.zip --html check.html
```

Open `check.html` in a browser. Select a status, search for a path on either
side, or expand a byte count to see the full digest. Keep the ZIP and the
report outside the reference folder. Choose a new output filename each time.

For an example without your own files, run this from a checkout.

```sh
python3 examples/demo.py
```

Open `demo.html`. The sample uses a miniature study pack and has four differences.

| Status | Reference folder | ZIP |
| --- | --- | --- |
| Missing | exercises/answers.txt | — |
| Extra | — | draft.txt |
| Changed | notes/week-02.md (9 B) | notes/week-02.md (21 B) |
| Possible move | reading/list.txt | reading/books.txt |

A possible move means exactly one unmatched path on each side has the same
size and SHA-256. When multiple copies could pair up, each stays listed as
missing or extra. A changed file at an existing path takes precedence.

## Options

| Option | Effect |
| --- | --- |
| `--strip-root` | Drop one common outer ZIP directory. Fails if files do not share one. |
| `--ignore-mac` | Skip files named `.DS_Store`, files starting with `._` and files under `__MACOSX` on both sides. |
| `--max-mib 512` | Limit total declared uncompressed size of included ZIP files. Default 8192 MiB. |
| `--html PATH` | Create a self-contained report. Existing paths are never overwritten. |
| `--lang zh` | Chinese report and status labels. Default English. |
| `--json` | Write the complete machine-readable comparison to standard output. |

For example, if Finder put `notes/week1.txt` in the ZIP and `./notes` contains
`week1.txt`, use the following command.

```sh
python3 ziproster.py ./notes ./notes.zip --strip-root --ignore-mac --json
```

The exit status is **0** for a match, **1** for differences, **2** for a
usage or input error. JSON includes `matches`, `counts`, `entries`, ignored
file counts and any stripped prefix. Each entry contains two relative paths
and two fingerprints. An absent side is `null`. Errors go to stderr.

## Boundaries

* Checks regular files only. Empty directories, timestamps, permissions and
  compression levels do not affect the comparison. Paths are case-sensitive
  and normalized to Unicode NFC. Legacy ZIP names may decode differently.
* Symlinks, duplicate normalized file paths, traversal paths and encrypted
  payloads are rejected. Use a stable folder and trusted archives. The size
  limit does not cap entry count, memory use or CPU time.
* Reports include relative filenames and content hashes. Review them before
  sharing. File bodies stay on your machine.
* A matching report establishes agreement with the reference folder. It
  cannot establish who made a package or whether its contents are safe.

## Development

Run `python3 -m unittest discover -s tests -v` in a checkout. Optional installation
with `python3 -m pip install .` adds the `ziproster` command. To report a bug,
include the Python version, platform, command and a minimal example with synthetic
filenames. Please keep private archives out of issues.
