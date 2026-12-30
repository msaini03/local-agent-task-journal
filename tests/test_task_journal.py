import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import task_journal as tj


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "workspace"
        self.root.mkdir()
        (self.root / "notes").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def plan(self, path="notes/result.txt", data=b"hello"):
        return tj.make_plan(self.root, path, data)

    def apply(self, plan, approval=None):
        return tj.apply(self.root, plan, approval or plan["approval_id"])

    def test_plan_deterministic_no_write(self):
        a, b = self.plan(), self.plan()
        self.assertEqual(a, b)
        self.assertFalse((self.root / "notes/result.txt").exists())
        self.assertFalse((self.root / tj.JOURNAL).exists())

    def test_apply_and_audit(self):
        self.assertEqual(self.apply(self.plan())["status"], "created")
        self.assertEqual((self.root / "notes/result.txt").read_bytes(), b"hello")
        state = tj.audit(self.root)
        self.assertEqual((state["records"], state["completed"], state["pending"]), (2, 1, 0))

    def test_empty_payload(self):
        self.apply(self.plan(data=b""))
        self.assertEqual((self.root / "notes/result.txt").read_bytes(), b"")

    def test_wrong_approval(self):
        with self.assertRaises(tj.Hold):
            self.apply(self.plan(), "0" * 64)

    def test_tampered_plan(self):
        a = self.plan()
        a["path"] = "notes/other.txt"
        with self.assertRaises(tj.Hold):
            self.apply(a)

    def test_tampered_version(self):
        a = self.plan()
        a["version"] = True
        with self.assertRaises(tj.Hold):
            self.apply(a)

    def test_unsupported_action(self):
        a = self.plan()
        a["operation"] = "execute"
        with self.assertRaises(tj.Hold):
            self.apply(a)

    def test_workspace_binding(self):
        another = Path(self.tmp.name) / "second"
        another.mkdir()
        a = self.plan()
        with self.assertRaises(tj.Hold):
            tj.apply(another, a, a["approval_id"])

    def test_path_restrictions(self):
        for p in ("../outside", "/etc/passwd", "notes/../outside", "notes//x", ".task-journal.jsonl", "notes\\x", "notes/CON.txt", "notes/x.", "notes/x:y"):
            with self.subTest(p=p), self.assertRaises(tj.Hold):
                self.plan(path=p)

    def test_large_content(self):
        with self.assertRaises(tj.Hold):
            self.plan(data=b"x" * (tj.LIMIT + 1))

    def test_existing_file(self):
        p = self.root / "notes/result.txt"
        p.write_bytes(b"existing")
        with self.assertRaises(tj.Hold):
            self.apply(self.plan())
        self.assertEqual(p.read_bytes(), b"existing")

    def test_symlink_parent(self):
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (self.root / "link").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            self.apply(self.plan(path="link/new.txt"))
        self.assertFalse((outside / "new.txt").exists())

    def test_symlink_target(self):
        outside = Path(self.tmp.name) / "outside"
        (self.root / "notes/result.txt").symlink_to(outside)
        with self.assertRaises(tj.Hold):
            self.apply(self.plan())
        self.assertFalse(outside.exists())

    def test_journal_symlink(self):
        outside = Path(self.tmp.name) / "outer"
        (self.root / tj.JOURNAL).symlink_to(outside)
        with self.assertRaises(OSError):
            self.apply(self.plan())
        self.assertFalse(outside.exists())

    def test_journal_hardlink(self):
        outside = Path(self.tmp.name) / "outer"
        outside.write_bytes(b"")
        outside.chmod(0o600)
        os.link(outside, self.root / tj.JOURNAL)
        with self.assertRaises(tj.Hold):
            self.apply(self.plan())
        self.assertEqual(outside.read_bytes(), b"")

    def test_replay(self):
        a = self.plan()
        self.apply(a)
        with self.assertRaisesRegex(tj.Hold, "no replay"):
            self.apply(a)

    def test_corrupt_journal(self):
        self.apply(self.plan())
        p = self.root / tj.JOURNAL
        p.write_bytes(p.read_bytes().replace(b'"created"', b'"invalid"'))
        with self.assertRaises(tj.Hold):
            tj.audit(self.root)

    def test_partial_journal(self):
        p = self.root / tj.JOURNAL
        p.write_bytes(b"{")
        p.chmod(0o600)
        with self.assertRaises(tj.Hold):
            tj.audit(self.root)

    def test_pending_after_failure_holds_new_actions(self):
        real_open = os.open
        def refuse(path, flags, *args, **kwargs):
            if path == "result.txt":
                raise OSError("synthetic create failure")
            return real_open(path, flags, *args, **kwargs)
        p = self.plan()
        with patch("task_journal.os.open", side_effect=refuse), self.assertRaises(OSError):
            self.apply(p)
        self.assertEqual(tj.audit(self.root)["pending"], 1)
        with self.assertRaisesRegex(tj.Hold, "unresolved"):
            self.apply(p)
        with self.assertRaisesRegex(tj.Hold, "unresolved"):
            self.apply(self.plan(path="notes/different.txt"))

    def test_duplicate_json_key(self):
        with self.assertRaises(tj.Hold):
            tj.strict_json(b'{"x":1,"x":2}')

    def test_cli_roundtrip(self):
        script = Path(tj.__file__).resolve()
        cmd = [sys.executable, str(script)]
        plan = subprocess.run(cmd + ["plan", "--root", str(self.root), "--path", "notes/result.txt", "--text", "नमस्ते"], check=True, capture_output=True, text=True)
        obj = json.loads(plan.stdout)
        target = Path(self.tmp.name) / "plan.json"
        target.write_text(plan.stdout)
        wrong = subprocess.run(cmd + ["apply", "--root", str(self.root), "--plan", str(target), "--approve", "wrong"], capture_output=True)
        self.assertEqual(wrong.returncode, 2)
        self.assertFalse((self.root / "notes/result.txt").exists())
        right = subprocess.run(cmd + ["apply", "--root", str(self.root), "--plan", str(target), "--approve", obj["approval_id"]], check=True, capture_output=True)
        self.assertEqual(json.loads(right.stdout)["status"], "created")
        self.assertEqual((self.root / "notes/result.txt").read_text(), "नमस्ते")
        audit = subprocess.run(cmd + ["audit", "--root", str(self.root)], check=True, capture_output=True)
        self.assertEqual(json.loads(audit.stdout)["completed"], 1)


if __name__ == "__main__":
    unittest.main()
