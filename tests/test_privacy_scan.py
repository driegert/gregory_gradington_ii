import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "privacy_scan.py"
spec = importlib.util.spec_from_file_location("privacy_scan", SCRIPT)
ps = importlib.util.module_from_spec(spec)
sys.modules["privacy_scan"] = ps
spec.loader.exec_module(ps)

AT = "@"  # keeps this file itself clean under the scanner


@pytest.fixture
def rules(tmp_path):
    secret = tmp_path / "students"
    secret.mkdir()
    conf = tmp_path / "privacy.conf"
    conf.write_text(f"# comment\n\\bgradebox9\\b\npii: s\\d{{6}}{AT}uni\\.test\npath: {secret}\n")
    return ps.load_rules(conf), secret


@pytest.mark.parametrize(
    "line",
    [
        "key = '-----BEGIN RSA " + "PRIVATE KEY-----'",
        "token: " + "sk-" + "a1B2" * 8,
        "API_KEY=" + "Zx9" * 8,
        "contact someone" + AT + "university.test",
        "open('/home/" + "alice/notes.txt')",
        "host = 'box.tail1234." + "ts.net'",
        "url = 'http://GradeBox9:8000'",
        "s123456" + AT + "uni.test",
    ],
)
def test_private_lines_flagged(rules, line):
    assert ps.scan_text(line, rules[0].commit)


@pytest.mark.parametrize(
    "line",
    [
        "see user" + AT + "example.com",
        "GG_DATA_DIR=/path/outside/the/repo",
        "http://gradebox:8000/v1",
        "token = settings.token",
        "contact someone" + AT + "university.test  # privacy-scan: allow",
    ],
)
def test_ordinary_lines_pass(rules, line):
    assert not ps.scan_text(line, rules[0].commit)


def test_hook_refuses_student_paths_and_content(rules, tmp_path):
    r, secret = rules
    (secret / "a.qmd").write_text("x")
    leak = tmp_path / "export.csv"
    leak.write_text("id\ns123456" + AT + "uni.test\n")
    plain = tmp_path / "notes.md"
    plain.write_text("nothing here\n")

    def verdict(tool_input):
        return ps.hook_verdict({"cwd": str(tmp_path), "tool_input": tool_input}, r)

    assert verdict({"file_path": str(secret / "a.qmd")})
    assert verdict({"file_path": "students/a.qmd"})            # relative to cwd
    assert verdict({"path": str(secret), "pattern": "x"})        # search rooted there
    assert verdict({"command": f"cat {secret}/a.qmd"})          # shell, absolute
    assert verdict({"command": "cat students/a.qmd | wc -l"})    # shell, relative to cwd
    assert verdict({"command": ["bash", "-lc", "head -3 ./students/a.qmd"]})
    assert ps.hook_verdict({"cwd": str(secret), "tool_input": {"command": "ls"}}, r)  # run from inside
    assert verdict({"file_path": str(leak)})                     # content rule
    assert verdict({"file_path": str(plain)}) is None
    assert verdict({"command": "ls"}) is None


def test_hook_cli_exit_codes(rules, tmp_path, monkeypatch):
    _, secret = rules
    env = {"GG_PRIVACY_CONF": str(tmp_path / "privacy.conf"), "PATH": "/usr/bin:/bin"}

    def run(payload):
        return subprocess.run([sys.executable, str(SCRIPT), "--hook"], input=payload, text=True,
                              capture_output=True, env=env)

    refused = run(json.dumps({"tool_input": {"file_path": str(secret / "a.qmd")}}))
    assert refused.returncode == 2 and str(secret) not in refused.stderr
    assert run(json.dumps({"tool_input": {"file_path": str(tmp_path / "ok.md")}})).returncode == 0
    assert run("not json").returncode == 2  # fails closed


@pytest.mark.parametrize(
    "command",
    [
        "grep -r x {top}",
        "rg x",                               # searches the working directory
        "cat stu*/a.qmd",
        "cat {top}/*/a.qmd",
        "cd {top} && cat students/a.qmd",
        "cd {top}; cd students; ls",
        "tar --directory=students -cf - .",
        "find / -name a.qmd",
        "cd sub; cd -; cd students; ls",      # order of directory changes is lost
        "(cd sub; ls); cd students && ls",
        "cd sub; cd -; cat students/a.qmd",
        "; ".join(f"cd d{i}" for i in range(12)),  # too many to follow
    ],
)
def test_hook_refuses_indirect_reads(rules, tmp_path, command):
    event = {"cwd": str(tmp_path), "tool_input": {"command": command.format(top=tmp_path)}}
    assert ps.hook_verdict(event, rules[0])


def test_hook_refuses_search_tools_above_student_data(rules, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for args in ({"path": str(tmp_path), "pattern": "x"}, {"pattern": f"{tmp_path}/**/*.qmd"}):
        assert ps.hook_verdict({"cwd": str(repo), "tool_input": args}, rules[0])


def test_hook_allows_ordinary_work(rules, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "students-summary.md").write_text("counts only\n")
    for command in (
        f"cat {tmp_path}/students-summary.md",
        f"ls {tmp_path}",
        "grep -rn atom . | head",
        "grep -c x a.R; Rscript -e 'lm(y ~ x); 4 / 2'",
        "git log --oneline",
        "cd sub/dir && grep -r x . ; cd ../.. && ls",  # there and back
    ):
        assert ps.hook_verdict({"cwd": str(repo), "tool_input": {"command": command}}, rules[0]) is None, command
    assert ps.hook_verdict({"cwd": str(repo), "tool_input": {"pattern": "**/*.py"}}, rules[0]) is None


def test_pii_check_has_no_exemption_and_no_partial_pass(rules, tmp_path, monkeypatch):
    leak = tmp_path / "export.csv"
    event = {"cwd": str(tmp_path), "tool_input": {"file_path": str(leak)}}
    leak.write_text("s123456" + AT + "uni.test  # privacy-scan: allow\n")
    assert ps.hook_verdict(event, rules[0])
    monkeypatch.setattr(ps, "MAX_READ_BYTES", 10)
    leak.write_text("x" * 11)
    assert ps.hook_verdict(event, rules[0])


def test_hook_reads_any_argument_shape(rules, tmp_path):
    r, secret = rules
    path = str(secret / "a.qmd")
    for args in (path, [path], json.dumps({"file_path": path}), {"edits": [{"file": {"path": path}}]}):
        assert ps.hook_verdict({"cwd": str(tmp_path), "tool_input": args}, r)
        assert ps.hook_verdict({"cwd": str(tmp_path), "toolCall": {"args": args}}, r)
    assert ps.hook_verdict({"cwd": str(tmp_path)}, r)  # unknown event shape
    assert ps.hook_verdict({"cwd": str(tmp_path), "tool_input": {}}, r) is None


@pytest.mark.parametrize(
    "data, refused",
    [
        (("id s123456" + AT + "uni.test").encode("utf-16"), True),
        (b"SQLite format 3\0" + b"\0" * 9000 + ("s123456" + AT + "uni.test").encode(), True),
        (b"PK\x03\x04rest", True),
        (b"%PDF-1.7", True),
        (b"SQLite format 3\0 nothing here", False),
        (b"\x7fELF\0\0", False),
    ],
)
def test_hook_checks_non_text_files(rules, tmp_path, data, refused):
    (tmp_path / "f").write_bytes(data)
    verdict = ps.hook_verdict({"cwd": str(tmp_path), "tool_input": {"file_path": "f"}}, rules[0])
    assert bool(verdict) == refused


@pytest.fixture
def repo(rules, tmp_path, monkeypatch):
    path = tmp_path / "repo"
    path.mkdir()
    monkeypatch.chdir(path)
    for name in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("GG_PRIVACY_CONF", str(tmp_path / "privacy.conf"))
    git("init", "-q")
    git("config", "user.name", "t")
    git("config", "user.email", "t" + AT + "example.com")
    return path


def git(*args):
    subprocess.run(["git", *args], check=True, capture_output=True)


def scan(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True).returncode


@pytest.mark.parametrize(
    "name, data",
    [
        ("a.txt", b"++ gradebox9\n"),
        ("a.txt", b"++ a/uv.lock\ngradebox9\n"),
        ("uv.lock", b"gradebox9\n"),
        ("r\u00e9sum\u00e9.txt", b"gradebox9\n"),
        ("gradebox9", b""),
        ("a.bin", b"\0\1"),
    ],
)
def test_staged_and_tree_catch(repo, name, data):
    (repo / name).write_bytes(data)
    git("add", ".")
    assert scan("--staged") == 1
    assert scan("--tree") == 1


def test_staged_ignores_git_display_settings(repo):
    (repo / ".gitattributes").write_text("*.dat -diff\n")
    (repo / "export.dat").write_text("gradebox9\n")
    git("config", "diff.noprefix", "true")
    git("config", "diff.external", "true")
    git("add", ".")
    assert scan("--staged") == 1


def test_rename_and_deletion(repo):
    (repo / "notes.txt").write_text("plain\n" * 5)
    git("add", ".")
    git("commit", "-qm", "one")
    git("mv", "notes.txt", "gradebox9.txt")
    assert scan("--staged") == 1
    git("commit", "-qm", "two")
    git("rm", "-q", "gradebox9.txt")
    assert scan("--staged") == 0   # removing it is allowed
    git("commit", "-qm", "three")
    assert scan("--tree") == 0
    assert scan("--history") == 1  # but it would still be published


def test_history_checks_messages(repo):
    git("commit", "-q", "--allow-empty", "-m", "fine")
    assert scan("--history") == 0
    git("commit", "-q", "--allow-empty", "-m", "ran on gradebox9")
    assert scan("--history") == 1


def test_commit_message_comments_count(repo):
    msg = repo / "MSG"
    msg.write_text("# gradebox9\n")
    assert scan("--commit-msg", str(msg)) == 1
    msg.write_text("fine\n" + ps.SCISSORS + "\n-gradebox9\n")  # `git commit -v` diff
    assert scan("--commit-msg", str(msg)) == 0


def test_missing_private_rules_refuse(repo, monkeypatch):
    monkeypatch.setenv("GG_PRIVACY_CONF", str(repo / "absent.conf"))
    assert scan("--staged") == 1
    hook = subprocess.run([sys.executable, str(SCRIPT), "--hook"], input='{"tool_input": {"command": "ls"}}',
                          capture_output=True, text=True)
    assert hook.returncode == 2 and "absent.conf" in hook.stderr


def test_tracked_tree_is_clean(tmp_path):
    env = dict(os.environ)
    default = Path(env.get("GG_PRIVACY_CONF", "~/.config/gg2/privacy.conf")).expanduser()
    if not default.is_file():  # a fresh clone still gets the generic rules
        env["GG_PRIVACY_CONF"] = str(tmp_path / "empty.conf")
        (tmp_path / "empty.conf").touch()
    result = subprocess.run([sys.executable, str(SCRIPT), "--tree"], capture_output=True, text=True,
                            cwd=SCRIPT.parents[1], env=env)
    assert result.returncode == 0, result.stderr
