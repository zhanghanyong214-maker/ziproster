import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

import ziproster as zr


class CheckTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)
        self.root = self.base / "src"
        self.root.mkdir()
        self.archive = self.base / "out.zip"

    def folder(self, **items):
        for name, value in items.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)

    def pack(self, files):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr(name, data)

    def check(self, **options):
        return zr.compare(self.root, self.archive, **options)

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = zr.main([str(self.root), str(self.archive), *map(str, args)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_empty_and_directory_entries(self):
        self.pack({"empty/": b""})
        self.assertTrue(self.check().matches)

    def test_empty_file(self):
        self.folder(blank=b"")
        self.pack({"blank": b""})
        self.assertEqual(self.check().counts["same"], 1)

    def test_all_statuses_and_stable_order(self):
        self.folder(a=b"0", b=b"1", c=b"2", old=b"3")
        self.pack({"d": b"4", "b": b"X", "new": b"3", "a": b"0"})
        result = self.check()
        self.assertEqual([r.status for r in result.entries], list(zr.KINDS))
        self.assertEqual(result.entries[3].archive, "new")
        self.assertFalse(result.matches)

    def test_ambiguous_moves_are_separate(self):
        self.folder(a=b"x", b=b"x")
        self.pack({"c": b"x"})
        result = self.check()
        self.assertEqual(result.counts["moved"], 0)
        self.assertEqual(result.counts["missing"], 2)
        self.assertEqual(result.counts["extra"], 1)

    def test_nfc_and_chinese(self):
        self.folder(**{"课程/café": b"a"})
        self.pack({"课程/cafe\u0301": b"a"})
        self.assertTrue(self.check().matches)

    def test_case_sensitive(self):
        self.folder(a=b"x")
        self.pack({"A": b"x"})
        self.assertEqual(self.check().entries[0].status, "moved")

    def test_strip_root_is_explicit(self):
        self.folder(a=b"data")
        self.pack({"folder/a": b"data"})
        self.assertFalse(self.check().matches)
        self.assertTrue(self.check(strip_root=True).matches)

    def test_inconsistent_prefix(self):
        for files in ({"x/a": b"", "y/a": b""}, {"x": b""}, {}):
            self.pack(files)
            with self.assertRaises(zr.CheckError):
                self.check(strip_root=True)

    def test_ignores_only_requested_metadata(self):
        self.folder(**{".DS_Store": b"z", ".hidden": b"ok"})
        self.pack({"__MACOSX/a": b"z", "d/._x": b"z", ".hidden": b"ok"})
        self.assertFalse(self.check().matches)
        result = self.check(ignore_mac=True)
        self.assertTrue(result.matches)
        self.assertEqual((result.ignored_folder, result.ignored_archive), (1, 2))

    def test_duplicate_members(self):
        with warnings.catch_warnings(), zipfile.ZipFile(self.archive, "w") as z:
            warnings.simplefilter("ignore", UserWarning)
            z.writestr("a", "x")
            z.writestr("a", "y")
        with self.assertRaises(zr.CheckError):
            self.check()

    def test_unicode_collision(self):
        self.pack({"é": b"", "e\u0301": b""})
        with self.assertRaises(zr.CheckError):
            self.check()

    def test_unsafe_paths(self):
        for name in ("../x", "/x", "x//y", "a/./b", "C:/x", "a\\b", "a\0b"):
            with self.subTest(name=name), self.assertRaises(zr.CheckError):
                zr.normalized(name)

    def test_traversal_never_written(self):
        self.pack({"../escape": b"bad"})
        with self.assertRaises(zr.CheckError):
            self.check()
        self.assertFalse((self.base / "escape").exists())

    @unittest.skipIf(os.name == "nt", "symlink privileges vary")
    def test_folder_link_rejected(self):
        self.pack({})
        (self.root / "link").symlink_to(self.root)
        with self.assertRaises(zr.CheckError):
            self.check()

    def test_zip_link_rejected(self):
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.pack({link: b"target"})
        with self.assertRaises(zr.CheckError):
            self.check()

    def test_uncompressed_limit(self):
        self.pack({"huge": b"x" * (zr.MIB + 1)})
        with self.assertRaises(zr.CheckError):
            self.check(max_mib=1)

    def test_streamed_digest(self):
        blob = b"a" * (zr.MIB + 7)
        self.folder(a=blob)
        self.pack({"a": blob})
        self.assertTrue(self.check().matches)

    def test_bad_zip_and_missing_path(self):
        for value in (None, b"broken"):
            if value:
                self.archive.write_bytes(value)
            code, out, err = self.run_cli("--json")
            self.assertEqual((code, out), (2, ""))
            self.assertIn("ziproster:", err)

    def test_crc_error(self):
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("test", b"unique-content")
        data = self.archive.read_bytes()
        self.archive.write_bytes(data.replace(b"unique-content", b"Unique-content"))
        self.assertEqual(self.run_cli()[0], 2)

    def test_cli_json_and_exit_codes(self):
        self.pack({"a": b"x"})
        code, out, _ = self.run_cli("--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["counts"]["extra"], 1)
        self.folder(a=b"x")
        self.assertEqual(self.run_cli()[0], 0)

    def test_escaped_html(self):
        self.pack({"<img onerror=alert(1)>": b""})
        html = zr.html_report(self.check(), "zh")
        self.assertIn("&lt;img", html)
        self.assertNotIn("<img", html)
        self.assertNotIn(str(self.base), html)
        self.assertIn("发现 1 项差异", html)

    def test_report_creation_and_no_overwrite(self):
        self.pack({})
        out = self.base / "report.html"
        self.assertEqual(self.run_cli("--html", out)[0], 0)
        before = out.read_bytes()
        self.assertIn(b"Files match", before)
        self.assertEqual(self.run_cli("--html", out)[0], 2)
        self.assertEqual(out.read_bytes(), before)
        self.assertEqual(self.run_cli("--html", self.root / "r.html")[0], 2)
        self.assertFalse((self.root / "r.html").exists())

    def test_zip_inside_folder_rejected(self):
        self.archive = self.root / "out.zip"
        self.pack({})
        with self.assertRaises(zr.CheckError):
            self.check()


if __name__ == "__main__":
    unittest.main()
