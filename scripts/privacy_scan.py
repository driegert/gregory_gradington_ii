#!/usr/bin/env python3
"""Keep private material out of the repository, and student data away from agents.

Standard library only, so hooks can run it with the system Python.

    privacy_scan.py --staged            every added or changed file (pre-commit)
    privacy_scan.py --commit-msg FILE   a commit message (commit-msg hook)
    privacy_scan.py --tree              every tracked file
    privacy_scan.py --history           every file version and message in every
                                        commit on any ref (pre-push hook)
    privacy_scan.py --hook [AGENT]      agent PreToolUse hook: tool call as JSON
                                        on stdin. Refusal is exit 2 plus a deny
                                        decision on stdout (Claude Code, Codex);
                                        with AGENT=agy, exit 0 and Antigravity's
                                        {"decision": "deny"} form

Built-in rules are generic (key shapes, e-mail addresses, home-directory
paths). Everything specific to one person lives in a private file outside the
repository, named by GG_PRIVACY_CONF (default ~/.config/gg2/privacy.conf):

    some-regex              refused in commits (host names, course codes, ...)
    pii: some-regex         refused in commits, and a file matching it may not
                            be read by an agent (student e-mail shapes, IDs)
    path: /some/directory   agents may not read anything under it

Lines starting with # are comments. Regexes are case-insensitive. A line in
the repository that ends with `privacy-scan: allow` is skipped. If the private
file is missing, everything is refused; an empty file is enough for someone who
holds no student data. Binary files are refused unless listed in BINARY_OK.

The agent hook is a net for accidents, not a sandbox. It reads the text of a
tool call, so it does not see paths built at run time, symlinks met during a
recursive search, or matching files inside a directory that is not listed.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ALLOW_MARK = "privacy-scan: allow"
SKIP_FILES = {"LICENSE"}  # names the copyright holder
LOCK_FILES = {"uv.lock"}  # private rules only, with the noise below removed
LOCK_NOISE = re.compile(r"sha256:[0-9a-f]{64}|https://files\.pythonhosted\.org/\S+|\bsize = \d+|upload-time = \S+")
BINARY_OK: set[str] = set()  # repository paths of binaries checked by eye
MAX_READ_BYTES = 20_000_000
MAX_BASES = 16  # keeps the agent hook well inside its timeout
COMPRESSED = (b"PK\x03\x04", b"%PDF", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"7z\xbc\xaf", b"\xd0\xcf\x11\xe0")
SCISSORS = "# ------------------------ >8 ------------------------"
# Commands that read below the directory they are given.
_WALKERS = r"(?:rg|ag|ack|[ef]?grep|find|fd|fdfind|tree|tar|zip|rsync|scp|cp|du)"
RECURSIVE = re.compile(rf"\b{_WALKERS}\b|\s-[a-zA-Z]*[rR][a-zA-Z]*\b|--recursive\b|\*\*")

_SAFE_EMAIL = r"(?![\w.+-]*@(?:example\.(?:com|org|net)|anthropic\.com)\b)"
GENERIC = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "API key shape": r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[abp]-[A-Za-z0-9-]{20,})",
    "assigned secret": r"(?:api[_-]?key|secret|token|passw(?:or)?d)\s*[:=]\s*[\"']?[A-Za-z0-9+/_-]{16,}",
    "e-mail address": _SAFE_EMAIL + r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b",
    "home-directory path": r"(?:/home|/Users)/(?!user\b|me\b|you\b)[a-z][\w.-]*/",
    "tailnet name": r"\b[\w-]+\.ts\.net\b",
}


class MissingConfig(Exception):
    pass


@dataclass
class Rules:
    commit: dict[str, re.Pattern] = field(default_factory=dict)
    pii: dict[str, re.Pattern] = field(default_factory=dict)
    deny_paths: list[Path] = field(default_factory=list)


def load_rules(conf: Path | None = None) -> Rules:
    rules = Rules({name: re.compile(rx, re.I) for name, rx in GENERIC.items()})
    conf = conf or Path(os.environ.get("GG_PRIVACY_CONF", "~/.config/gg2/privacy.conf")).expanduser()
    if not conf.is_file():
        raise MissingConfig(f"private rules file {conf.name} not found; create it, or set GG_PRIVACY_CONF")
    for n, raw in enumerate(conf.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("path:"):
            rules.deny_paths.append(Path(line[5:].strip()).expanduser().resolve())
        elif line.startswith("pii:"):
            rx = re.compile(line[4:].strip(), re.I | re.M)
            rules.pii[f"private pii rule (line {n})"] = rx
            rules.commit[f"private pii rule (line {n})"] = rx
        else:
            rules.commit[f"private rule (line {n})"] = re.compile(line, re.I)
    return rules


def scan_text(text: str, patterns: dict[str, re.Pattern]) -> list[tuple[int, str]]:
    """Return (line number, rule name) for every line that breaks a rule."""
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.rstrip().endswith(ALLOW_MARK):
            continue
        hits += [(n, name) for name, rx in patterns.items() if rx.search(line)]
    return hits


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def _fields(raw: bytes) -> list[str]:
    return [f.decode("utf-8", "surrogateescape") for f in raw.split(b"\0") if f]


def scan_blob(path: str, sha: str, rules: Rules) -> list[str]:
    """Check one file version, by name and by the bytes git has stored."""
    shown = path.encode("utf-8", "replace").decode()
    out = [f"{shown}: file name: {name}" for _, name in scan_text(path, rules.commit)]
    if path in SKIP_FILES:
        return out
    data = _git("cat-file", "blob", sha)
    if b"\0" in data and path not in BINARY_OK:
        return out + [f"{shown}: binary file, cannot be scanned"]
    text, patterns = data.decode("utf-8", "replace"), rules.commit
    if path in LOCK_FILES:
        text = LOCK_NOISE.sub("", text)
        patterns = {name: rx for name, rx in patterns.items() if name not in GENERIC}
    return out + [f"{shown}:{n}: {name}" for n, name in scan_text(text, patterns)]


def scan_tree(rules: Rules, only: set[str] | None = None) -> list[str]:
    """Scan the index; `only` limits it to the given paths."""
    out = []
    for entry in _fields(_git("ls-files", "--stage", "-z")):
        meta, path = entry.split("\t", 1)
        if only is None or path in only:
            out += scan_blob(path, meta.split()[1], rules)
    return out


def scan_staged(rules: Rules) -> list[str]:
    names = _git("diff", "--cached", "--name-only", "--no-renames", "--no-ext-diff", "--diff-filter=d", "-z")
    return scan_tree(rules, set(_fields(names)))


def scan_history(rules: Rules) -> list[str]:
    out, seen = [], set()
    for commit in _git("rev-list", "--all").decode().split():
        message = _git("show", "-s", "--format=%B", commit).decode("utf-8", "replace")
        out += [f"{commit[:9]} message:{n}: {name}" for n, name in scan_text(message, rules.commit)]
        for entry in _fields(_git("ls-tree", "-r", "-z", "--full-tree", commit)):
            meta, path = entry.split("\t", 1)
            sha = meta.split()[2]
            if (path, sha) not in seen:
                seen.add((path, sha))
                out += [f"{commit[:9]} {hit}" for hit in scan_blob(path, sha, rules)]
    return out


def _strings(value: object) -> list[str]:
    """Every string in a tool argument, however deeply nested."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = [*value.keys(), *value.values()]
    return [s for v in value for s in _strings(v)] if isinstance(value, list) else []


def _words(text: str) -> set[str]:
    """Everything in a tool argument that could be a path."""
    words = {text, *re.split(r"[\s;|&()<>`'\"]+", text)}
    try:
        words.update(shlex.split(text))
    except ValueError:
        pass
    words |= {part for word in words for part in word.split("=")}
    words = {word.strip("'\"`;|&()<>=") for word in words}
    return {word for word in words if word and len(word) < 4096 and "\n" not in word}


def _resolve(base: Path, word: str) -> Path | None:
    try:
        return (base / Path(os.path.expandvars(word)).expanduser()).resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _relation(target: Path, root: Path) -> str | None:
    """'inside' if target is root or below it, 'above' if it contains root.

    Compared part by part so that wildcards in the target count as matches.
    """
    for have, want in zip(target.parts, root.parts):
        if have == "**":
            return "inside"
        if have != want and not fnmatch.fnmatchcase(want, have):
            return None
    return "inside" if len(target.parts) >= len(root.parts) else "above"


def hook_verdict(event: dict, rules: Rules) -> str | None:
    """Reason to refuse an agent tool call, or None to allow it."""
    if "tool_input" in event:
        args = event["tool_input"]
    elif isinstance(event.get("toolCall"), dict):
        args = event["toolCall"].get("args")
    else:
        return "the tool call has no recognisable arguments to check"
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    if not isinstance(args, dict):
        args = {"value": args}
    cwd = Path(event.get("cwd") or os.getcwd())
    # Argument names differ between agents, so treat every string argument,
    # and every word of it (shell commands), as a possible path.
    strings = _strings(args)
    blob = " ".join(strings)
    words = set().union(*map(_words, strings))
    # Relative paths may start from the working directory, a search tool's
    # `path`, or wherever the command has just changed directory to.
    # Followed in order, these give the likely directories. Subshells and `cd -`
    # break that order, so anything that could end up inside student data is
    # checked from every combination instead.
    bases = [cwd.resolve()]
    possible = {*bases}
    moves = re.findall(r"\b(?:cd|pushd)\s+(?:--\s+)?[\"']?([^\s;|&\"')]+)", blob)
    for move in [args.get("path"), *moves]:
        if isinstance(move, str):
            bases += [b for b in [_resolve(bases[-1], move)] if b]
            possible |= {b for base in possible if (b := _resolve(base, move))}
            if len(possible) > MAX_BASES:
                return "the command changes directory too many times to check; split it up"
    # A lone / or ~ is usually division or an R formula, unless a search is given it.
    for lone in ("/", "~"):
        if not re.search(rf"\b{_WALKERS}\b[^|;&\n]*\s{lone}(?:\s|$)", blob) and args.get("path") != lone:
            words.discard(lone)
    targets = {*possible, *(t for base in possible for word in words if (t := _resolve(base, word)))}
    # Where a command only changes to is a base, not also a path it searches.
    searched = words - {move for move in moves if blob.count(move) == moves.count(move)}
    likely = {*bases, *(t for base in bases for word in searched if (t := _resolve(base, word)))}

    searches = "pattern" in args or bool(RECURSIVE.search(blob))
    for root in rules.deny_paths:
        if any(_relation(target, root) == "inside" for target in targets):
            return "that path is inside a directory marked as student data"
        if searches and any(_relation(target, root) == "above" for target in likely):
            return "that search would cover a directory marked as student data"
        if re.search(re.escape(str(root)) + r"(?![\w.-])", blob):
            return "the call names a directory marked as student data"
    if rules.pii:
        for target in targets:
            try:
                if not target.is_file():
                    continue
                with open(target, "rb") as fh:
                    data = fh.read(MAX_READ_BYTES + 1)
            except (OSError, ValueError):
                continue
            if data.startswith(b"\x7fELF"):
                continue  # programs named in shell commands
            if data.startswith(COMPRESSED):
                return "the file is compressed (PDF, Office or archive) and cannot be checked for student data"
            if len(data) > MAX_READ_BYTES:
                return "the file is too large to check for student data"
            text = data.replace(b"\0", b"").decode("utf-8", "ignore")  # also reads UTF-16 and SQLite
            if any(rx.search(text) for rx in rules.pii.values()):
                return "the file matches a student-data pattern"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--tree", action="store_true")
    mode.add_argument("--history", action="store_true")
    mode.add_argument("--commit-msg", metavar="FILE")
    mode.add_argument("--hook", nargs="?", const="claude", choices=["claude", "codex", "agy"])
    opts = ap.parse_args()

    if opts.hook:
        try:
            reason = hook_verdict(json.load(sys.stdin), load_rules())
        except MissingConfig as exc:
            reason = str(exc)
        except Exception as exc:  # fail closed: a broken guard must not look like a pass
            reason = f"privacy hook failed ({type(exc).__name__})"
        if not reason:
            if opts.hook == "agy":
                print("{}")
            return 0
        message = f"Refused: {reason}. Use a counts-only script or a local model."
        if opts.hook == "agy":
            print(json.dumps({"decision": "deny", "reason": message}))
            return 0
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": message,
        }}))
        print(message, file=sys.stderr)
        return 2

    try:
        rules = load_rules()
    except MissingConfig as exc:
        print(f"Refused: {exc}.", file=sys.stderr)
        return 1
    if opts.commit_msg:
        # Comment lines count: git keeps them under --cleanup=verbatim.
        body = Path(opts.commit_msg).read_text().split(SCISSORS)[0]
        hits = [f"commit message:{n}: {name}" for n, name in scan_text(body, rules.commit)]
    else:
        scan = scan_staged if opts.staged else scan_history if opts.history else scan_tree
        hits = scan(rules)
    for hit in hits:
        print(hit, file=sys.stderr)
    if hits:
        print(f"\n{len(hits)} privacy finding(s). Fix them, or end a line with `{ALLOW_MARK}`.", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
