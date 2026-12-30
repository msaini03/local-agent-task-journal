#!/usr/bin/env python3
"""A local, explicitly approved create-only workspace operation with restart holds."""
from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

JOURNAL = ".task-journal.jsonl"
LIMIT = 64 * 1024
JOURNAL_LIMIT = 8 * 1024 * 1024
ZERO = "0" * 64
HEX = re.compile(r"^[0-9a-f]{64}$")
SEG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class Hold(ValueError):
    """Expected fail-closed condition."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise Hold("duplicate JSON key")
            result[k] = v
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(Hold("invalid JSON constant")))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise Hold("invalid JSON") from exc


def safe_path(path):
    if not isinstance(path, str) or len(path) > 512:
        raise Hold("invalid destination path")
    parts = path.split("/")
    if len(parts) > 16 or any(not SEG.fullmatch(s) or s.endswith(".") or s.split(".")[0].upper() in WINDOWS_RESERVED for s in parts):
        raise Hold("destination must be a bounded relative path of ordinary names")
    return parts


def root_identity(fd):
    st = os.fstat(fd)
    return f"{st.st_dev}:{st.st_ino}"


@contextlib.contextmanager
def root_handle(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        yield fd
    finally:
        os.close(fd)


def make_plan(root, path, content):
    safe_path(path)
    if not isinstance(content, bytes) or len(content) > LIMIT:
        raise Hold("content exceeds 64 KiB or is not bytes")
    with root_handle(root) as fd:
        core = {"version": 1, "operation": "create_new", "workspace": root_identity(fd), "path": path,
                "content_b64": base64.b64encode(content).decode("ascii"), "bytes": len(content),
                "content_sha256": hashlib.sha256(content).hexdigest()}
    return {**core, "approval_id": digest(core)}


def validate(plan, fd, approval):
    keys = {"version", "operation", "workspace", "path", "content_b64", "bytes", "content_sha256", "approval_id"}
    if not isinstance(plan, dict) or set(plan) != keys:
        raise Hold("plan has missing or unknown fields")
    if type(plan["version"]) is not int or plan["version"] != 1 or plan["operation"] != "create_new":
        raise Hold("unsupported version or operation")
    if plan["workspace"] != root_identity(fd):
        raise Hold("approved workspace does not match current workspace")
    parts = safe_path(plan["path"])
    if not isinstance(plan["content_b64"], str) or len(plan["content_b64"]) > ((LIMIT + 2) // 3) * 4:
        raise Hold("invalid content encoding or size")
    try:
        data = base64.b64decode(plan["content_b64"], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise Hold("invalid content encoding") from exc
    if len(data) > LIMIT or type(plan["bytes"]) is not int or plan["bytes"] != len(data) or plan["content_sha256"] != hashlib.sha256(data).hexdigest():
        raise Hold("payload size or content digest mismatch")
    calculated = digest({k: v for k, v in plan.items() if k != "approval_id"})
    if calculated != plan["approval_id"] or calculated != approval:
        raise Hold("approval does not match the exact plan")
    return parts, data


def open_parents(fd, parts):
    """Walk existing directory descriptors. Never follow symlinks."""
    cur = os.dup(fd)
    try:
        for name in parts[:-1]:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
            os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        os.close(cur)
        raise


def journal_records(f):
    f.seek(0)
    data = f.read(JOURNAL_LIMIT + 1)
    if len(data) > JOURNAL_LIMIT:
        raise Hold("journal size limit reached")
    if data and not data.endswith(b"\n"):
        raise Hold("journal is incomplete; inspect it before continuing")
    rows, states = [], {}
    tail = ZERO
    for line in data.splitlines():
        row = strict_json(line)
        fields = {"seq", "prev", "id", "event", "path", "content_sha256", "hash"}
        if not isinstance(row, dict) or set(row) != fields:
            raise Hold("invalid journal record")
        if type(row["seq"]) is not int or row["seq"] != len(rows) + 1 or row["prev"] != tail:
            raise Hold("broken journal sequence")
        if not isinstance(row["id"], str) or not HEX.fullmatch(row["id"]) or not isinstance(row["content_sha256"], str) or not HEX.fullmatch(row["content_sha256"]):
            raise Hold("invalid journal digest")
        safe_path(row["path"])
        calculated = digest({k: v for k, v in row.items() if k != "hash"})
        if calculated != row["hash"]:
            raise Hold("journal integrity check failed")
        prior = states.get(row["id"])
        if row["event"] == "intent":
            if prior is not None:
                raise Hold("duplicate journal intent")
        elif row["event"] == "created":
            if not prior or prior["event"] != "intent" or (prior["path"], prior["content_sha256"]) != (row["path"], row["content_sha256"]):
                raise Hold("invalid journal completion")
        else:
            raise Hold("unsupported journal event")
        states[row["id"]] = row
        rows.append(row)
        tail = calculated
    return rows, states, tail


@contextlib.contextmanager
def open_journal(fd):
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    jfd = os.open(JOURNAL, flags, 0o600, dir_fd=fd)
    try:
        info = os.fstat(jfd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise Hold("journal must be a private regular file with one link")
        fcntl.flock(jfd, fcntl.LOCK_EX)
        with os.fdopen(os.dup(jfd), "r+b", buffering=0) as f:
            yield f
    finally:
        os.close(jfd)


def append(f, rows, tail, plan, event):
    row = {"seq": len(rows) + 1, "prev": tail, "id": plan["approval_id"], "event": event,
           "path": plan["path"], "content_sha256": plan["content_sha256"]}
    row["hash"] = digest(row)
    payload = canonical(row) + b"\n"
    f.seek(0, os.SEEK_END)
    if f.tell() + len(payload) > JOURNAL_LIMIT:
        raise Hold("journal size limit reached")
    if f.write(payload) != len(payload):
        raise Hold("short journal write; manual inspection required")
    os.fsync(f.fileno())
    rows.append(row)
    return row["hash"]


def apply(root, plan, approval):
    with root_handle(root) as rootfd:
        parts, content = validate(plan, rootfd, approval)
        with open_journal(rootfd) as jf:
            rows, states, tail = journal_records(jf)
            if plan["approval_id"] in states:
                state = states[plan["approval_id"]]["event"]
                raise Hold("plan already created; no replay" if state == "created" else "unresolved prior intent; manual inspection required")
            if any(row["event"] == "intent" for row in states.values()):
                raise Hold("unresolved journal intent; manual inspection required")
            pfd = open_parents(rootfd, parts)
            try:
                # Preflight is not a replacement for the atomic exclusive open.
                try:
                    os.stat(parts[-1], dir_fd=pfd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise Hold("destination already exists; no overwrite")
                tail = append(jf, rows, tail, plan, "intent")
                os.fsync(rootfd)
                out = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=pfd)
                try:
                    view = memoryview(content)
                    while view:
                        n = os.write(out, view)
                        if n <= 0:
                            raise OSError("short output write")
                        view = view[n:]
                    os.fsync(out)
                finally:
                    os.close(out)
                os.fsync(pfd)
                append(jf, rows, tail, plan, "created")
                return {"status": "created", "path": plan["path"], "approval_id": approval, "bytes": len(content)}
            finally:
                os.close(pfd)


def audit(root):
    with root_handle(root) as fd:
        with open_journal(fd) as jf:
            rows, states, tail = journal_records(jf)
            return {"status": "hold" if any(r["event"] == "intent" for r in states.values()) else "ok",
                    "records": len(rows), "completed": sum(r["event"] == "created" for r in states.values()),
                    "pending": sum(r["event"] == "intent" for r in states.values()), "head": tail}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "apply", "audit"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--root", required=True, type=Path, help="existing, dedicated workspace directory")
        if name == "plan":
            cmd.add_argument("--path", required=True)
            cmd.add_argument("--text", required=True, help="text to put in the new file")
        if name == "apply":
            cmd.add_argument("--plan", required=True, type=Path)
            cmd.add_argument("--approve", required=True, help="exact plan approval_id")
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            result = make_plan(args.root, args.path, args.text.encode("utf-8"))
        elif args.command == "apply":
            with args.plan.open("rb") as f:
                raw = f.read(128 * 1024 + 1)
            if len(raw) > 128 * 1024:
                raise Hold("plan file too large")
            result = apply(args.root, strict_json(raw), args.approve)
        else:
            result = audit(args.root)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2 if result.get("status") == "hold" else 0
    except (Hold, OSError, ValueError) as exc:
        # OSError can contain a path. Never echo input data or raw exception text.
        reason = str(exc) if isinstance(exc, Hold) else f"operation refused: {type(exc).__name__}"
        print(json.dumps({"status": "hold", "reason": reason}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
