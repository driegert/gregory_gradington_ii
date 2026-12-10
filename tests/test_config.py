import pytest
from pydantic import ValidationError

from gg2.config import REPO_ROOT, NonLocalHostError, Settings, assert_local_host

ALLOWED = frozenset({"gradebox"})


@pytest.mark.parametrize(
    "url",
    [
        "http://gradebox:8000/v1",
        "http://GradeBox:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://127.8.8.8",
        "gradebox:8000",
        "http://[::1]:8000",
        "http://[::ffff:127.0.0.1]",      # IPv4-mapped loopback
        "https://gradebox/v1",
    ],
)
def test_local_hosts_pass(url):
    assert assert_local_host(url, ALLOWED)


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/v1",
        "http://gradebox.example.com",       # not an exact match
        "http://evil-gradebox:8000",         # substring must not pass
        "http://10.example.com",             # looks like a private prefix, is a name
        "http://example.com/?h=127.0.0.1",   # allowed text elsewhere in the URL
        "http://8.8.8.8",
        "http://10.0.0.5:8000",              # private ranges are not trusted by default
        "http://172.20.1.1",
        "http://192.168.1.10/v1",
        "http://100.64.0.1",
        "http://[fd12:3456::1]",
        "http://[::ffff:10.0.0.1]",
        "http://0.0.0.0:8000",
        "http://169.254.169.254",            # link-local (cloud metadata)
        "http://192.0.2.1",                  # documentation range
        "http://198.18.0.1",                 # benchmarking range
        "http://[fe80::1]",
        "http://[::ffff:8.8.8.8]",           # IPv4-mapped public address
        "http://gradebox@example.com",       # userinfo
        "http://gradebox:8000\\.example.com",  # backslash: parsers disagree
        "http://gradebox.",                  # trailing dot is not an exact match
        "http://127.1",                      # shorthand is a name to the parser
        "ftp://gradebox/file",
        "http://grade box",
        "",
    ],
)
def test_other_hosts_refused(url):
    with pytest.raises(NonLocalHostError):
        assert_local_host(url, ALLOWED)


def test_data_dir_must_be_outside_repo(tmp_path):
    assert Settings(data_dir=tmp_path, _env_file=None).data_dir == tmp_path.resolve()
    with pytest.raises(ValidationError):
        Settings(data_dir=REPO_ROOT / "data", _env_file=None)
    with pytest.raises(ValidationError):
        Settings(data_dir=REPO_ROOT, _env_file=None)


def test_allowed_hosts_parsed(tmp_path):
    s = Settings(data_dir=tmp_path, local_hosts=" GradeBox, other ,", _env_file=None)
    assert s.allowed_hosts == {"gradebox", "other"}


@pytest.mark.parametrize("hosts", ["http://gradebox:8000", "gradebox:8000", "gradebox/v1", "a b"])
def test_malformed_allowlist_entries_refused(tmp_path, hosts):
    with pytest.raises(ValidationError):
        Settings(data_dir=tmp_path, local_hosts=hosts, _env_file=None)


def test_blank_data_dir_refused():
    with pytest.raises(ValidationError):
        Settings(data_dir="", _env_file=None)
