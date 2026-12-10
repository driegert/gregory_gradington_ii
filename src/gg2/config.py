"""Configuration and the two safety checks everything else relies on.

1. The data directory lives outside the repository.
2. Student work is only sent to hosts that pass `assert_local_host`.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]

# The only addresses that may receive student work without being listed by
# name: this machine. Private-range addresses are not trusted by default; on a
# shared network they can be anyone's machine.
_LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))
_HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?")


class NonLocalHostError(RuntimeError):
    """Raised when student work would be sent to a host that is not allowed."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GG_", env_file=".env", extra="ignore")

    data_dir: Path
    local_hosts: str = ""

    @field_validator("data_dir", mode="before")
    @classmethod
    def _not_blank(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            raise ValueError("GG_DATA_DIR is empty")
        return value

    @field_validator("local_hosts")
    @classmethod
    def _bare_hostnames(cls, value: str) -> str:
        for entry in (h.strip().lower() for h in value.split(",")):
            if entry and not _HOSTNAME.fullmatch(entry):
                raise ValueError(
                    f"GG_LOCAL_HOSTS entry {entry!r} is not a bare hostname (no scheme, port or path)"
                )
        return value

    @field_validator("data_dir")
    @classmethod
    def _outside_repo(cls, value: Path) -> Path:
        resolved = value.expanduser().resolve()
        if resolved == REPO_ROOT or REPO_ROOT in resolved.parents:
            raise ValueError(f"GG_DATA_DIR must be outside the repository ({REPO_ROOT})")
        return resolved

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset(h.strip().lower() for h in self.local_hosts.split(",") if h.strip())


def assert_local_host(url: str, allowed_hosts: frozenset[str]) -> str:
    """Return the hostname of `url` if it may receive student work, else raise.

    Allowed: an exact (case-insensitive) match in `allowed_hosts`, `localhost`,
    or a loopback IP literal. Every other machine must be listed by name.
    Matching is on the parsed hostname, never on a substring of the URL.

    This checks the URL only. The client that sends the request must also
    refuse redirects and ignore proxy environment variables, or the check
    says nothing about where the request body ends up.
    """
    if "\\" in url or "@" in url or any(c.isspace() for c in url):
        raise NonLocalHostError(f"refusing ambiguous URL {url!r}")
    parts = urlsplit(url if "://" in url else f"//{url}")
    if parts.scheme not in ("", "http", "https"):
        raise NonLocalHostError(f"scheme {parts.scheme!r} is not http or https")
    host = (parts.hostname or "").lower()
    if not host:
        raise NonLocalHostError(f"no hostname in {url!r}")
    if host == "localhost" or host in allowed_hosts:
        return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise NonLocalHostError(f"{host!r} is not an allowed host") from None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if any(ip in net for net in _LOCAL_NETWORKS):
        return host
    raise NonLocalHostError(f"{host!r} is not a loopback address; list the machine by name")
