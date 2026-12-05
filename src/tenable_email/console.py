"""A local operator console: run triage, read the results, manage configuration.

``tenable-email-console`` serves a small web UI over ``http.server`` that wraps the
same CLI an operator would type, so what the page shows is the shipped code path and
not a parallel one. It adds three things the CLI alone does not give a newcomer:

*   **Triage menus.** Pull the last *N* user-reported messages from Google Alert
    Center, triage the offline sample corpus, a path on disk, or uploaded ``.eml``
    files. Every run gets its own directory with a case ledger, so each email's
    subject, sender, machine verdict, confidence and reasons are one click away.
*   **Settings.** Model endpoint URLs and knobs are written to
    ``~/.config/tenable-email/endpoints.env`` (mode 0600, not secret). API keys and
    Google credentials are written to ``pass`` - GPG-encrypted at rest - and are
    **write-only** here: the page shows whether a secret is set, never its value.
*   **Tools.** The demo's label agreement, contract validation, the test suite and
    the evaluation report, each behind a button with fixed arguments.

Security model, inherited from :mod:`tenable_email.webui` and tightened because this
process can write credentials:

*   Binds loopback only. There is deliberately no ``--allow-remote``.
*   ``Host`` must be the loopback address and port the console bound (blocks DNS
    rebinding); a POST with a foreign ``Origin`` is refused.
*   Every POST carries a CSRF token mirrored from an ``HttpOnly; SameSite=Strict``
    cookie.
*   The same deny-everything Content-Security-Policy, and no JavaScript at all.
    Running jobs refresh with ``<meta http-equiv="refresh">``.
*   Secrets reach a job only through the child process environment. They are never
    written to a run directory, a log, a page or a command line.
*   ``pass`` is driven with ``--batch --pinentry-mode error`` so a locked GPG key
    fails fast instead of hanging a request. Unlock once in the terminal at startup;
    ``gpg-agent`` caches the passphrase for its configured TTL.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, quote, unquote, urlparse

from .ledger import LEDGER_FILENAME, CaseLedger, LedgerError
from .verdict import Disposition
from .webui import (
    CSP,
    _STYLE,
    _disposition_pill,
    _timestamp,
    escape,
    render_agreement,
    render_case,
)

__all__ = [
    "ConsoleApp",
    "ConsoleHandler",
    "EndpointSettings",
    "SecretStore",
    "main",
    "serve",
    "shell_quote",
]

DEFAULT_PORT = 8770
HOST = "127.0.0.1"
TOKEN_COOKIE = "tenable_email_console_csrf"
JOB_TIMEOUT_SECONDS = 30 * 60
MAX_FORM_BYTES = 1 * 1024 * 1024
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_UPLOAD_FILES = 50
RUN_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

_DISPOSITIONS = tuple(d.value for d in Disposition)


def _default_config_dir() -> Path:
    raw = os.environ.get("TENABLE_EMAIL_CONFIG_DIR")
    return Path(raw).expanduser() if raw else Path.home() / ".config" / "tenable-email"


def _default_data_dir() -> Path:
    raw = os.environ.get("TENABLE_EMAIL_CONSOLE_DIR")
    if raw:
        return Path(raw).expanduser()
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "tenable-email" / "console"


def _repo_root() -> Path:
    """The checkout this package runs from: where stages.yaml and fixtures/ live."""
    here = Path(__file__).resolve()
    for candidate in (here.parents[2], Path.cwd()):
        if (candidate / "stages.yaml").exists():
            return candidate
    return Path.cwd()


# --------------------------------------------------------------------------
# endpoint settings (not secret)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: str  # url | text | int | float | bool | email | path
    hint: str = ""


ENDPOINT_GROUPS: tuple[tuple[str, str, tuple[Field, ...]], ...] = (
    ("llm", "LLM - adjudicates the ambiguous residual", (
        Field("TENABLE_EMAIL_LLM_URL", "base URL", "url",
              "OpenAI-compatible base, e.g. http://127.0.0.1:8000/v1"),
        Field("TENABLE_EMAIL_LLM_MODEL", "model name", "text"),
        Field("TENABLE_EMAIL_LLM_MAX_TOKENS", "max tokens", "int"),
        Field("TENABLE_EMAIL_LLM_THINKING", "thinking enabled", "bool"),
        Field("TENABLE_EMAIL_LLM_CHAT_TEMPLATE_KWARGS", "server accepts chat_template_kwargs", "bool"),
    )),
    ("vlm", "Vision model - reads image-only lures", (
        Field("TENABLE_EMAIL_VLM_URL", "base URL", "url",
              "OpenAI-compatible base, e.g. http://127.0.0.1:8001/v1"),
        Field("TENABLE_EMAIL_VLM_MODEL", "model name", "text"),
        Field("TENABLE_EMAIL_VLM_MAX_TOKENS", "max tokens", "int"),
        Field("TENABLE_EMAIL_VLM_THINKING", "thinking enabled", "bool"),
        Field("TENABLE_EMAIL_VLM_CHAT_TEMPLATE_KWARGS", "server accepts chat_template_kwargs", "bool"),
    )),
    ("spam", "Spam classifier", (
        Field("TENABLE_EMAIL_SPAM_CLASSIFIER_URL", "base URL", "url"),
        Field("TENABLE_EMAIL_SPAM_CLASSIFIER_MODEL", "model name", "text"),
    )),
    ("injection", "Prompt-injection classifier", (
        Field("TENABLE_EMAIL_INJECTION_CLASSIFIER_URL", "base URL", "url"),
        Field("TENABLE_EMAIL_INJECTION_CLASSIFIER_MODEL", "model name", "text"),
    )),
    ("reputation", "URL reputation and security models", (
        Field("TENABLE_EMAIL_FRAUDFOX_URL", "URL reputation base URL", "url"),
        Field("TENABLE_EMAIL_SECMODELS_URL", "security-model estate base URL", "url"),
    )),
    ("network", "Network behaviour", (
        Field("TENABLE_EMAIL_TIMEOUT_SECONDS", "per-call timeout (seconds)", "float"),
        Field("TENABLE_EMAIL_RETRIES", "retries", "int"),
    )),
    ("google", "Google Workspace", (
        Field("TENABLE_EMAIL_GOOGLE_SUBJECT", "admin user to impersonate", "email",
              "required with a service-account key (domain-wide delegation)"),
    )),
    ("attachments", "Deep attachment analysis (needs the external rea CLI)", (
        Field("TENABLE_EMAIL_DEEP_ATTACHMENT_ANALYSIS", "enabled", "bool"),
        Field("TENABLE_EMAIL_ATTACHMENT_ANALYSIS_COMMAND", "rea binary path", "path",
              "empty = find rea on PATH"),
        Field("TENABLE_EMAIL_ATTACHMENT_ANALYSIS_TIMEOUT_SECONDS", "timeout (seconds)", "float"),
    )),
)

ENDPOINT_FIELDS: dict[str, Field] = {
    f.name: f for _, _, fields in ENDPOINT_GROUPS for f in fields
}

#: Variables that must never land in endpoints.env: they are secrets.
SECRET_ENV_NAMES = frozenset({
    "TENABLE_EMAIL_LLM_API_KEY",
    "TENABLE_EMAIL_VLM_API_KEY",
    "TENABLE_EMAIL_GOOGLE_ACCESS_TOKEN",
})


def shell_quote(value: str) -> str:
    """Single-quote ``value`` for a POSIX shell, so the file stays sourceable."""
    return "'" + value.replace("'", "'\\''") + "'"


def _shell_unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    if raw.startswith("'"):
        out, i = [], 0
        # Concatenated quoted chunks: 'a'\''b'
        while i < len(raw):
            if raw[i] == "'":
                end = raw.find("'", i + 1)
                if end == -1:
                    out.append(raw[i + 1:])
                    break
                out.append(raw[i + 1:end])
                i = end + 1
            elif raw.startswith("\\'", i):
                out.append("'")
                i += 2
            else:
                out.append(raw[i])
                i += 1
        return "".join(out)
    return raw


def validate_field(field: Field, value: str) -> str | None:
    """An error message, or ``None`` when ``value`` is acceptable. Empty means unset."""
    if value == "":
        return None
    if any(ord(c) < 32 for c in value) or len(value) > 2048:
        return f"{field.label}: control characters or over-long value"
    if field.kind == "url":
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return f"{field.label}: must be an http:// or https:// URL"
    elif field.kind == "int":
        if not re.fullmatch(r"\d{1,7}", value):
            return f"{field.label}: must be a whole number"
    elif field.kind == "float":
        try:
            if float(value) <= 0:
                raise ValueError
        except ValueError:
            return f"{field.label}: must be a positive number"
    elif field.kind == "bool":
        if value not in ("1", "0"):
            return f"{field.label}: must be on or off"
    elif field.kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            return f"{field.label}: must be an email address"
    elif field.kind == "path":
        if not value.startswith("/"):
            return f"{field.label}: must be an absolute path"
    return None


class EndpointSettings:
    """``endpoints.env``: a sourceable ``KEY='value'`` file, mode 0600."""

    HEADER = (
        "# tenable-email endpoint settings (NOT secrets). Managed by tenable-email-console;\n"
        "# safe to edit by hand. Values are single-quoted so bash can source this file.\n"
        "# Secrets live in `pass` under tenable-email/ and are never written here.\n"
    )

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, str]:
        values: dict[str, str] = {}
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return values
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].lstrip()
            key, _, raw = line.partition("=")
            key = key.strip()
            if ENV_NAME_RE.match(key) and key not in SECRET_ENV_NAMES:
                values[key] = _shell_unquote(raw)
        return values

    def save(self, values: Mapping[str, str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        lines = [self.HEADER]
        for key in sorted(values):
            value = values[key]
            if not value or key in SECRET_ENV_NAMES or not ENV_NAME_RE.match(key):
                continue
            lines.append(f"{key}={shell_quote(value)}\n")
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)


# --------------------------------------------------------------------------
# google intake config (not secret)
# --------------------------------------------------------------------------

GOOGLE_TOKEN_KEYS = (
    "token", "token_file", "alert_center_token", "gmail_token",
    "service_account_file", "subject",
)
GOOGLE_EDITABLE = (
    ("alert_type", "alert type", "text"),
    ("alert_source", "alert source", "text"),
    ("order_by", "order by", "text"),
    ("limit", "default pull size", "int"),
    ("timeout_seconds", "API timeout (seconds)", "int"),
)


def load_google_config(path: Path, repo: Path) -> dict[str, Any]:
    for candidate in (path, repo / "google-intake.example.json"):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            continue
    return {}


def save_google_config(path: Path, data: dict[str, Any]) -> None:
    """Credential fields are always blanked: the token arrives through the env."""
    clean = dict(data)
    for key in GOOGLE_TOKEN_KEYS:
        clean[key] = ""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(clean, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# secrets, in pass
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SecretSpec:
    name: str
    label: str
    kind: str  # password | json
    env: str | None
    hint: str


SECRETS: tuple[SecretSpec, ...] = (
    SecretSpec("llm-api-key", "LLM API key", "password", "TENABLE_EMAIL_LLM_API_KEY",
               "sent as a Bearer token to the LLM endpoint; leave unset if it has no auth"),
    SecretSpec("vlm-api-key", "Vision model API key", "password", "TENABLE_EMAIL_VLM_API_KEY",
               "sent as a Bearer token to the vision endpoint"),
    SecretSpec("google/service-account.json", "Google service-account key (JSON)", "json", None,
               "preferred: a fresh access token is minted for every run"),
    SecretSpec("google/access-token", "Google access token (pre-minted)", "password", None,
               "used only when no service-account key is stored; expires after ~1 hour"),
)
SECRET_BY_NAME = {s.name: s for s in SECRETS}


class SecretStoreError(RuntimeError):
    pass


class SecretStore:
    """GPG-encrypted secrets via ``pass``, under the ``tenable-email/`` prefix."""

    prefix = "tenable-email"

    def __init__(self, store_dir: Path | None = None, pass_bin: str | None = None) -> None:
        raw = os.environ.get("PASSWORD_STORE_DIR")
        self.store_dir = store_dir or (Path(raw).expanduser() if raw else Path.home() / ".password-store")
        self._pass_bin = pass_bin
        self._unlock_cache: tuple[float, bool, str] | None = None

    @property
    def pass_bin(self) -> str | None:
        return self._pass_bin or shutil.which("pass")

    def available(self) -> bool:
        return self.pass_bin is not None

    def initialized(self) -> bool:
        return (self.store_dir / ".gpg-id").exists()

    def _entry(self, name: str) -> str:
        if name not in SECRET_BY_NAME:
            raise SecretStoreError(f"unknown secret {name!r}")
        return f"{self.prefix}/{name}"

    def exists(self, name: str) -> bool:
        return (self.store_dir / f"{self._entry(name)}.gpg").exists()

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PASSWORD_STORE_DIR"] = str(self.store_dir)
        # Never prompt from a server thread: a locked key fails fast and says so.
        env["PASSWORD_STORE_GPG_OPTS"] = "--batch --pinentry-mode error"
        return env

    def _run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
        if not self.pass_bin:
            raise SecretStoreError("pass is not installed - see Setup")
        return subprocess.run(
            [self.pass_bin, *args], input=input_text, capture_output=True, text=True,
            env=self._env(), timeout=30,
            stdin=None if input_text is not None else subprocess.DEVNULL,
        )

    def get(self, name: str) -> str | None:
        if not self.exists(name):
            return None
        proc = self._run(["show", self._entry(name)])
        if proc.returncode != 0:
            raise SecretStoreError(
                "could not decrypt the secret store (GPG key locked?). Unlock it in a "
                "terminal: pass show tenable-email/" + name + " >/dev/null"
            )
        value = proc.stdout
        return value.rstrip("\n") if SECRET_BY_NAME[name].kind != "json" else value

    def set(self, name: str, value: str) -> None:
        if not self.initialized():
            raise SecretStoreError("the pass store is not initialised - see Setup")
        proc = self._run(["insert", "-m", "-f", self._entry(name)], input_text=value)
        if proc.returncode != 0:
            raise SecretStoreError("pass insert failed: " + _first_line(proc.stderr))
        self._unlock_cache = None

    def delete(self, name: str) -> None:
        if not self.exists(name):
            return
        proc = self._run(["rm", "-f", self._entry(name)])
        if proc.returncode != 0:
            raise SecretStoreError("pass rm failed: " + _first_line(proc.stderr))

    def unlocked(self) -> tuple[bool, str]:
        """Whether a stored secret decrypts without a prompt (cached for 30 s)."""
        now = time.monotonic()
        if self._unlock_cache and now - self._unlock_cache[0] < 30:
            return self._unlock_cache[1], self._unlock_cache[2]
        present = [s.name for s in SECRETS if self.exists(s.name)]
        if not present:
            result = (True, "no secrets stored yet")
        else:
            try:
                self.get(present[0])
                result = (True, "unlocked")
            except (SecretStoreError, subprocess.SubprocessError) as exc:
                result = (False, str(exc))
        self._unlock_cache = (now, result[0], result[1])
        return result

    def warm(self) -> None:
        """Decrypt one secret with the terminal attached, so gpg-agent caches the key."""
        present = [s.name for s in SECRETS if self.exists(s.name)]
        if not present or not self.pass_bin or not sys.stdin.isatty():
            return
        env = dict(os.environ)
        env["PASSWORD_STORE_DIR"] = str(self.store_dir)
        try:
            env.setdefault("GPG_TTY", os.ttyname(sys.stdin.fileno()))
        except OSError:
            pass
        print("Unlocking the secret store (GPG passphrase prompt may appear)...", flush=True)
        subprocess.run([self.pass_bin, "show", self._entry(present[0])],
                       stdout=subprocess.DEVNULL, env=env)


def _first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0][:300] if (text or "").strip() else "no detail"


def validate_secret(spec: SecretSpec, value: str) -> str | None:
    if not value.strip():
        return "the value is empty"
    if len(value) > 64 * 1024:
        return "the value is too large"
    if spec.kind == "json":
        try:
            data = json.loads(value)
        except ValueError:
            return "not valid JSON - paste the whole key file"
        if not isinstance(data, dict) or data.get("type") != "service_account":
            return 'not a service-account key (expected "type": "service_account")'
        if not data.get("client_email") or not data.get("private_key"):
            return "the key is missing client_email or private_key"
    elif any(c in value for c in "\r\n\0"):
        return "the value must be a single line"
    return None


# --------------------------------------------------------------------------
# the environment a job runs with
# --------------------------------------------------------------------------

_MINT = (
    "import os\n"
    "from tenable_email.google_intake import mint_access_token as m\n"
    "t, e = m('/dev/stdin', subject=os.environ.get('TENABLE_EMAIL_GOOGLE_SUBJECT') or None)\n"
    "print(t); print(e)\n"
)


class Credentials:
    """Builds a job's environment: endpoints from the file, secrets from pass."""

    def __init__(self, settings: EndpointSettings, store: SecretStore) -> None:
        self.settings = settings
        self.store = store
        self._token: tuple[str, float, str] | None = None  # token, expiry, key digest
        self._lock = threading.Lock()

    def google_token(self, subject: str | None) -> str | None:
        """A Google access token, minted from the stored key or read as stored."""
        if self.store.exists("google/service-account.json"):
            key = self.store.get("google/service-account.json") or ""
            digest = str(hash((key, subject)))
            with self._lock:
                if self._token and self._token[2] == digest and self._token[1] - time.time() > 300:
                    return self._token[0]
            env = dict(os.environ)
            env.pop("TENABLE_EMAIL_GOOGLE_SUBJECT", None)
            if subject:
                env["TENABLE_EMAIL_GOOGLE_SUBJECT"] = subject
            proc = subprocess.run(
                [sys.executable, "-c", _MINT], input=key, capture_output=True,
                text=True, env=env, timeout=60,
            )
            if proc.returncode != 0:
                tail = (proc.stderr or "").strip().splitlines()
                raise SecretStoreError(
                    "minting a Google token failed: " + (tail[-1][:400] if tail else "no detail")
                )
            lines = proc.stdout.strip().splitlines()
            token, expiry = lines[0], float(lines[1]) if len(lines) > 1 else time.time() + 3600
            with self._lock:
                self._token = (token, expiry, digest)
            return token
        return self.store.get("google/access-token")

    def environment(self, *, google: bool, keys: bool) -> dict[str, str]:
        env = dict(os.environ)
        # A stale value in the console's own environment must not leak into a job.
        for name in SECRET_ENV_NAMES:
            env.pop(name, None)
        for key in list(env):
            if key.startswith("TENABLE_EMAIL_") and key in ENDPOINT_FIELDS:
                env.pop(key)
        env.update(self.settings.load())
        for spec in SECRETS if keys else ():
            if spec.env and self.store.exists(spec.name):
                value = self.store.get(spec.name)
                if value:
                    env[spec.env] = value
        if google:
            token = self.google_token(env.get("TENABLE_EMAIL_GOOGLE_SUBJECT"))
            if not token:
                raise SecretStoreError(
                    "no Google credential is stored - add a service-account key or an "
                    "access token in Settings"
                )
            env["TENABLE_EMAIL_GOOGLE_ACCESS_TOKEN"] = token
        env["PYTHONUNBUFFERED"] = "1"
        return env


# --------------------------------------------------------------------------
# jobs
# --------------------------------------------------------------------------


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


class Jobs:
    """Background subprocesses, one directory per run."""

    def __init__(self, runs_dir: Path, repo: Path, credentials: Credentials) -> None:
        self.runs_dir = runs_dir
        self.repo = repo
        self.credentials = credentials
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runs_dir, 0o700)
        self._recover()

    def _recover(self) -> None:
        """A run left 'running' by a previous console process can never finish."""
        for meta_path in self.runs_dir.glob("*/meta.json"):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if meta.get("status") in ("queued", "running"):
                meta.update(status="failed", error="the console stopped while this ran")
                _write_json(meta_path, meta)

    def new_run_dir(self) -> tuple[str, Path]:
        run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        path = self.runs_dir / run_id
        path.mkdir(mode=0o700)
        return run_id, path

    def run_dir(self, run_id: str) -> Path | None:
        if not RUN_ID_RE.match(run_id):
            return None
        path = self.runs_dir / run_id
        return path if (path / "meta.json").exists() else None

    def meta(self, run_id: str) -> dict[str, Any] | None:
        path = self.run_dir(run_id)
        if path is None:
            return None
        try:
            return json.loads((path / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def list(self) -> list[dict[str, Any]]:
        out = []
        for child in sorted(self.runs_dir.iterdir(), reverse=True):
            if child.is_dir() and RUN_ID_RE.match(child.name):
                meta = self.meta(child.name)
                if meta:
                    out.append(meta)
        return out

    def delete(self, run_id: str) -> bool:
        path = self.run_dir(run_id)
        meta = self.meta(run_id)
        if path is None or (meta and meta.get("status") == "running"):
            return False
        shutil.rmtree(path)
        return True

    def start(
        self,
        *,
        kind: str,
        title: str,
        argv: list[str],
        google: bool = False,
        keys: bool = False,
        run: tuple[str, Path] | None = None,
        params: dict[str, Any] | None = None,
    ) -> str:
        run_id, path = run or self.new_run_dir()
        meta = {
            "id": run_id, "kind": kind, "title": title, "status": "running",
            "argv": [a if not a.startswith(str(Path.home())) else "~" + a[len(str(Path.home())):]
                     for a in argv[1:]],
            "params": params or {}, "started": time.time(), "finished": None,
            "returncode": None, "error": None,
        }
        _write_json(path / "meta.json", meta)
        thread = threading.Thread(
            target=self._execute, args=(path, meta, argv, google, keys), daemon=True
        )
        thread.start()
        return run_id

    def _execute(self, path: Path, meta: dict[str, Any], argv: list[str], google: bool,
                 keys: bool) -> None:
        try:
            env = self.credentials.environment(google=google, keys=keys)
        except (SecretStoreError, subprocess.SubprocessError, OSError) as exc:
            meta.update(status="failed", error=str(exc), finished=time.time())
            _write_json(path / "meta.json", meta)
            return
        try:
            with open(path / "stdout.txt", "wb") as out, open(path / "stderr.txt", "wb") as err:
                proc = subprocess.run(
                    argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=env,
                    cwd=str(self.repo), timeout=JOB_TIMEOUT_SECONDS,
                )
            meta.update(
                status="done" if proc.returncode == 0 else "failed",
                returncode=proc.returncode,
                error=None if proc.returncode == 0 else f"exited with status {proc.returncode}",
            )
        except subprocess.TimeoutExpired:
            meta.update(status="failed", error=f"timed out after {JOB_TIMEOUT_SECONDS}s")
        except OSError as exc:
            meta.update(status="failed", error=f"could not start: {exc}")
        meta["finished"] = time.time()
        _write_json(path / "meta.json", meta)


# --------------------------------------------------------------------------
# the application: what the menus can do
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    argv: Callable[["ConsoleApp"], list[str]]
    output: str = "text"  # text | demo


TOOLS: tuple[Tool, ...] = (
    Tool("demo", "Offline demo with label agreement",
         "Triage the 14 labelled synthetic fixtures from committed recordings and "
         "compare each verdict with its label. No network, no credentials.",
         lambda app: [sys.executable, "-m", "tenable_email", "demo", "--format", "json"],
         output="demo"),
    Tool("validate-contract", "Validate the stage contract",
         "Check stages.yaml against the code and README: stage order, the approval "
         "gate on the write stage, and the declared capabilities.",
         lambda app: [sys.executable, "-m", "tenable_email", "validate-contract"]),
    Tool("tests", "Run the test suite",
         "pytest over tests/. Takes a minute or two; everything is offline.",
         lambda app: [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
    Tool("eval-report", "Evaluation report",
         "Measure the pipeline against the committed corpora (eval/run.py) and print "
         "the Markdown report.",
         lambda app: [sys.executable, str(app.repo / "eval" / "run.py")]),
    Tool("rea-check", "Check the attachment analyzer",
         "Report whether the external rea CLI used by deep attachment analysis is "
         "installed and which version.",
         lambda app: [sys.executable, "-c",
                      "import shutil,subprocess,os;"
                      "b=os.environ.get('TENABLE_EMAIL_ATTACHMENT_ANALYSIS_COMMAND') or shutil.which('rea');"
                      "print('rea: not found on PATH' if not b else b);"
                      "b and subprocess.run([b,'--version'])"]),
)
TOOL_BY_NAME = {t.name: t for t in TOOLS}

SAMPLE_CORPORA = (
    ("synthetic", "fixtures/synthetic", "14 labelled synthetic messages (threat, spam, clean)"),
    ("adversarial", "fixtures/adversarial", "adversarial messages built to evade the pipeline"),
)


class ConsoleApp:
    def __init__(
        self,
        *,
        config_dir: Path | None = None,
        data_dir: Path | None = None,
        store: SecretStore | None = None,
        repo: Path | None = None,
    ) -> None:
        self.config_dir = config_dir or _default_config_dir()
        self.data_dir = data_dir or _default_data_dir()
        self.repo = repo or _repo_root()
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for directory in (self.config_dir, self.data_dir):
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass
        self.settings = EndpointSettings(self.config_dir / "endpoints.env")
        self.google_config_path = self.config_dir / "google-intake.json"
        self.store = store or SecretStore()
        self.credentials = Credentials(self.settings, self.store)
        self.jobs = Jobs(self.data_dir / "runs", self.repo, self.credentials)

    # -- triage -----------------------------------------------------------

    def _triage_argv(self, target: str, out: Path, *, live: bool) -> list[str]:
        argv = [sys.executable, "-m", "tenable_email", "run", target,
                "--format", "json", "--provider", "ledger", "--out", str(out)]
        if live:
            argv.append("--live")
        return argv

    def google_ready(self) -> bool:
        return self.store.exists("google/service-account.json") or self.store.exists(
            "google/access-token"
        )

    def triage_google(self, limit: int, *, live: bool) -> str:
        if not self.google_config_path.exists():
            save_google_config(self.google_config_path,
                               load_google_config(self.google_config_path, self.repo))
        run = self.jobs.new_run_dir()
        argv = self._triage_argv(str(self.google_config_path), run[1], live=live)
        argv += ["--source", "google-alerts", "--limit", str(limit)]
        return self.jobs.start(
            kind="triage", title=f"Google Alert Center: last {limit} reported",
            argv=argv, google=True, keys=live, run=run,
            params={"source": "google-alerts", "limit": limit, "live": live},
        )

    def triage_sample(self, corpus: str, *, live: bool) -> str:
        rel = dict((k, p) for k, p, _ in SAMPLE_CORPORA)[corpus]
        run = self.jobs.new_run_dir()
        return self.jobs.start(
            kind="triage", title=f"Sample corpus: {rel}",
            argv=self._triage_argv(rel, run[1], live=live), keys=live, run=run,
            params={"path": rel, "live": live},
        )

    def triage_path(self, target: Path, *, live: bool) -> str:
        run = self.jobs.new_run_dir()
        return self.jobs.start(
            kind="triage", title=f"Path: {target}",
            argv=self._triage_argv(str(target), run[1], live=live), keys=live, run=run,
            params={"path": str(target), "live": live},
        )

    def triage_upload(self, files: list[tuple[str, bytes]], *, live: bool) -> str:
        run_id, path = self.jobs.new_run_dir()
        inbox = path / "input"
        inbox.mkdir(mode=0o700)
        used: set[str] = set()
        for index, (name, data) in enumerate(files):
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)[:80] or f"message{index}"
            if not safe.lower().endswith(".eml"):
                safe += ".eml"
            while safe in used:
                safe = f"{index}_{safe}"
            used.add(safe)
            (inbox / safe).write_bytes(data)
        return self.jobs.start(
            kind="triage", title=f"Upload: {len(files)} message(s)",
            argv=self._triage_argv(str(inbox), path, live=live), keys=live, run=(run_id, path),
            params={"uploaded": sorted(used), "live": live},
        )

    def run_tool(self, tool: Tool) -> str:
        return self.jobs.start(kind=f"tool:{tool.name}", title=tool.title, argv=tool.argv(self))

    # -- status -----------------------------------------------------------

    def configured_tiers(self) -> list[tuple[str, str]]:
        values = self.settings.load()
        out = []
        for key, title, fields in ENDPOINT_GROUPS:
            urls = [values[f.name] for f in fields if f.kind == "url" and values.get(f.name)]
            if urls:
                out.append((title.split(" - ")[0], ", ".join(urls)))
        return out

    def check_endpoints(self) -> list[tuple[str, str, bool, str]]:
        """Reachability for every configured URL; chat endpoints also check the key."""
        values = self.settings.load()
        results = []
        for group, title, fields in ENDPOINT_GROUPS:
            for field in fields:
                url = values.get(field.name)
                if field.kind != "url" or not url:
                    continue
                headers = {"Accept": "application/json"}
                target = url
                if group in ("llm", "vlm"):
                    target = url.rstrip("/") + "/models"
                    try:
                        key = self.store.get(f"{group}-api-key")
                    except SecretStoreError as exc:
                        results.append((title, url, False, str(exc)))
                        continue
                    if key:
                        headers["Authorization"] = f"Bearer {key}"
                ok, detail = _probe(target, headers)
                results.append((title.split(" - ")[0], target, ok, detail))
        return results

    def check_google(self) -> tuple[bool, str]:
        subject = self.settings.load().get("TENABLE_EMAIL_GOOGLE_SUBJECT")
        try:
            if self.store.exists("google/service-account.json"):
                self.credentials._token = None
                self.credentials.google_token(subject)
                expiry = self.credentials._token[1] if self.credentials._token else time.time()
                minutes = max(0, int((expiry - time.time()) / 60))
                who = f" impersonating {subject}" if subject else " (no subject set: Alert Center will refuse it)"
                return True, f"token minted from the service-account key{who}; valid ~{minutes} min"
            if self.store.exists("google/access-token"):
                token = self.store.get("google/access-token") or ""
                ok, detail = _probe(
                    "https://oauth2.googleapis.com/tokeninfo?access_token=" + quote(token, safe=""),
                    {"Accept": "application/json"},
                )
                return ok and detail.startswith("HTTP 200"), (
                    "stored token is valid" if detail.startswith("HTTP 200")
                    else "stored token rejected or expired (" + detail + ")"
                )
            return False, "no Google credential stored"
        except (SecretStoreError, subprocess.SubprocessError, OSError, ValueError) as exc:
            return False, str(exc)


def _probe(url: str, headers: dict[str, str]) -> tuple[bool, str]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - http(s) only, validated
            return True, f"HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        hint = " - check the API key" if exc.code in (401, 403) else ""
        # Any HTTP answer proves the server is reachable.
        return exc.code not in (401, 403), f"HTTP {exc.code}{hint}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return False, f"unreachable: {reason}"


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

_EXTRA_STYLE = """
.menu-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
             gap: 16px; align-items: start; }
.menu-grid .card { margin-bottom: 0; }
.card h3 { margin: 0 0 6px; font: 600 15px/1.35 var(--sans); color: var(--ink); }
.card p { margin: 0 0 10px; color: var(--ink-soft); }
.ok { color: var(--clean); } .bad { color: var(--threat); } .warnc { color: var(--spam); }
button.primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent);
                 font-weight: 600; }
button.primary:hover { background: var(--link); color: var(--accent-ink); }
button.danger-btn { border-color: var(--threat); color: var(--threat); }
.form-grid { display: grid; grid-template-columns: minmax(180px, 260px) minmax(0, 1fr);
             gap: 8px 14px; align-items: center; margin-bottom: 12px; }
.form-grid label { color: var(--ink-soft); font: 500 12.5px/1.4 var(--sans); }
.form-grid input[type=text], .form-grid input[type=password], .form-grid input[type=number],
.form-grid select, .form-grid textarea { width: 100%; }
.form-grid .hint { margin: 0; grid-column: 2; }
.row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; }
.counts { display: flex; flex-wrap: wrap; gap: 10px 18px; margin: 4px 0 2px; }
.counts span { font: 500 13px/1.5 var(--mono); }
.log { max-height: 420px; overflow: auto; background: var(--bg-inset); padding: 10px 12px;
       border: 1px solid var(--line); border-radius: 6px; }
fieldset { border: 1px solid var(--line-soft); border-radius: 8px; margin: 0 0 14px;
           padding: 10px 14px 4px; }
legend { padding: 0 6px; font: 600 12px/1.4 var(--sans); color: var(--head); }
code { font: 400 12.5px/1.5 var(--mono); color: var(--ink); }
pre.cmd { background: var(--bg-inset); padding: 8px 10px; border-radius: 6px;
          border: 1px solid var(--line); margin: 4px 0 12px; }
@media (max-width: 700px) {
  .form-grid { grid-template-columns: 1fr; }
  .form-grid .hint { grid-column: 1; }
}
"""

NAV = (
    ("/", "home", "Dashboard"),
    ("/triage", "triage", "Triage"),
    ("/runs", "runs", "Runs"),
    ("/settings", "settings", "Settings"),
    ("/tools", "tools", "Tools"),
    ("/setup", "setup", "Setup help"),
)

NOTICES = {
    "saved": "Settings saved.",
    "secret-saved": "Secret stored, encrypted with your GPG key.",
    "secret-deleted": "Secret removed from the store.",
    "google-saved": "Google intake options saved.",
    "deleted": "Run deleted.",
}


def render_shell(title: str, body: str, *, active: str = "", notice: str = "",
                 error: str = "", refresh: int | None = None) -> str:
    links = " ".join(
        f'<a href="{escape(href)}"' + (' aria-current="page"' if key == active else "")
        + f">{escape(label)}</a>"
        for href, key, label in NAV
    )
    flash = f'<div class="flash" role="status">{escape(notice)}</div>' if notice else ""
    if error:
        flash += f'<div class="danger" role="alert"><strong>Error:</strong> {escape(error)}</div>'
    meta_refresh = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
{meta_refresh}
<title>{escape(title)} - tenable-email console</title>
<style>{_STYLE}{_EXTRA_STYLE}</style>
</head>
<body>
<header>
<div class="header-row">
<div>
<h1 class="page-title">tenable-email <span class="dash">&mdash;</span> operator console</h1>
<div class="sub">local only &middot; secrets are write-only and GPG-encrypted &middot;
no message body is stored</div>
</div>
</div>
</header>
<nav>{links}</nav>
<main>
{flash}
{body}
</main>
<footer>
Bound to loopback. No script, and no external stylesheet, font, image or favicon.
Results come from the same CLI an operator would run.
</footer>
</body>
</html>
"""


def _csrf(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{escape(token)}">'


def _status_word(ok: bool | None, good: str, bad: str, warn: bool = False) -> str:
    if ok:
        return f'<span class="ok">&#10003; {escape(good)}</span>'
    cls = "warnc" if warn else "bad"
    return f'<span class="{cls}">&#10007; {escape(bad)}</span>'


def _ago(ts: float | None) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _duration(meta: Mapping[str, Any]) -> str:
    start, end = meta.get("started"), meta.get("finished") or time.time()
    if not start:
        return "-"
    seconds = int(end - start)
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


def _run_status(meta: Mapping[str, Any]) -> str:
    status = meta.get("status", "?")
    cls = {"done": "ok", "failed": "bad", "running": "warnc"}.get(status, "muted")
    return f'<span class="{cls}">{escape(status)}</span>'


def _google_form(app: ConsoleApp, token: str, *, default_limit: int) -> str:
    live_default = bool(app.configured_tiers())
    return f"""<form method="post" action="/triage/google">{_csrf(token)}
<div class="row"><label for="g-limit">messages</label>
<input id="g-limit" type="number" name="limit" min="1" max="500" value="{default_limit}" size="5">
<label><input type="checkbox" name="live" value="1"{' checked' if live_default else ''}>
use live model endpoints</label>
<button class="primary" type="submit">Pull &amp; triage</button></div></form>"""


def render_dashboard(app: ConsoleApp, token: str) -> str:
    store = app.store
    pass_ok = store.available()
    init_ok = store.initialized()
    unlocked, unlock_detail = store.unlocked() if (pass_ok and init_ok) else (False, "")
    secrets_rows = "".join(
        f"<dt>{escape(s.label)}</dt><dd>"
        + _status_word(store.exists(s.name), "stored", "not set", warn=True) + "</dd>"
        for s in SECRETS
    )
    tiers = app.configured_tiers()
    tier_rows = "".join(
        f"<dt>{escape(name)}</dt><dd>{escape(urls)}</dd>" for name, urls in tiers
    ) or '<dt>model tiers</dt><dd class="muted">none configured: only the deterministic chain runs live</dd>'
    google_limit = int(load_google_config(app.google_config_path, app.repo).get("limit") or 20)
    google_card = (
        _google_form(app, token, default_limit=google_limit)
        if app.google_ready()
        else '<p class="warnc">No Google credential stored yet. Add a service-account key '
             'or an access token in <a href="/settings#secrets">Settings</a>.</p>'
    )
    recent = app.jobs.list()[:6]
    recent_rows = "".join(
        f'<tr><td data-label="run"><a href="/runs/{escape(m["id"])}">{escape(m["title"])}</a></td>'
        f'<td data-label="status">{_run_status(m)}</td>'
        f'<td data-label="started">{escape(_ago(m.get("started")))}</td></tr>'
        for m in recent
    ) or '<tr><td colspan="3" class="muted">no runs yet</td></tr>'

    store_line = (
        _status_word(pass_ok, "pass installed", "pass not installed")
        + " &middot; " + _status_word(init_ok, "store initialised", "store not initialised")
        + (" &middot; " + _status_word(unlocked, "unlocked", "locked") if pass_ok and init_ok else "")
    )
    locked_hint = (
        f'<p class="hint warnc">{escape(unlock_detail)}</p>' if pass_ok and init_ok and not unlocked else ""
    )
    setup_hint = (
        '<p class="hint">Finish the <a href="/setup">secret store setup</a> before storing keys.</p>'
        if not (pass_ok and init_ok) else ""
    )
    return f"""<h2 class="section-title">Dashboard</h2>
<p class="hint">Start with a quick test: pull the latest user-reported messages, or run
the offline sample to see how classification looks without any credentials.</p>
<div class="menu-grid">
<div class="card"><h3>Pull reported emails from Google</h3>
<p>Fetches the most recent "User reported phishing" alerts from Google Alert Center,
reads each message read-only through Gmail, and triages it.</p>
{google_card}</div>
<div class="card"><h3>Offline sample (no credentials)</h3>
<p>Triage the labelled synthetic corpus from committed model recordings.</p>
<form method="post" action="/triage/sample">{_csrf(token)}
<input type="hidden" name="corpus" value="synthetic">
<div class="row"><button class="primary" type="submit">Run sample</button>
<a href="/triage">more triage options &rarr;</a></div></form></div>
<div class="card"><h3>Secret store</h3>
<p>{store_line}</p>{locked_hint}{setup_hint}
<dl>{secrets_rows}</dl>
<div class="row"><a href="/settings#secrets">manage secrets &rarr;</a></div></div>
<div class="card"><h3>Model endpoints</h3>
<dl>{tier_rows}</dl>
<div class="row"><a href="/settings">configure endpoints &rarr;</a></div></div>
</div>
<div class="card" style="margin-top:16px"><h2>recent runs</h2>
<div class="table-wrap"><table><thead><tr><th>run</th><th>status</th><th>started</th></tr></thead>
<tbody>{recent_rows}</tbody></table></div></div>"""


def render_triage(app: ConsoleApp, token: str) -> str:
    google_limit = int(load_google_config(app.google_config_path, app.repo).get("limit") or 20)
    google = (
        _google_form(app, token, default_limit=google_limit)
        if app.google_ready()
        else '<p class="warnc">Needs a Google credential: <a href="/settings#secrets">add one</a>.</p>'
    )
    options = "".join(
        f'<option value="{escape(k)}">{escape(p)} - {escape(d)}</option>' for k, p, d in SAMPLE_CORPORA
    )
    live = '<label><input type="checkbox" name="live" value="1"> use live model endpoints</label>'
    return f"""<h2 class="section-title">Triage</h2>
<p class="hint">Each run gets its own case ledger. Without "live", model tiers answer
from committed recordings, so messages that were never recorded show those tiers as
unavailable and only the deterministic chain decides.</p>
<div class="menu-grid">
<div class="card"><h3>Google Alert Center</h3>
<p>The last N user-reported phishing messages. Read-only scopes; nothing is labelled.</p>
{google}</div>
<div class="card"><h3>Sample corpus</h3>
<p>Committed fixtures; works offline with no credentials.</p>
<form method="post" action="/triage/sample">{_csrf(token)}
<select name="corpus">{options}</select>
<div class="row">{live}<button class="primary" type="submit">Run</button></div></form></div>
<div class="card"><h3>Upload .eml files</h3>
<p>Up to {MAX_UPLOAD_FILES} files, {MAX_UPLOAD_BYTES // (1024 * 1024)} MB in total.
Saved only inside this run's directory.</p>
<form method="post" action="/triage/upload" enctype="multipart/form-data">{_csrf(token)}
<input type="file" name="files" accept=".eml,message/rfc822" multiple required>
<div class="row">{live}<button class="primary" type="submit">Upload &amp; triage</button></div></form></div>
<div class="card"><h3>A path on this machine</h3>
<p>An absolute path to one .eml file or a directory of them.</p>
<form method="post" action="/triage/path">{_csrf(token)}
<input type="text" name="path" placeholder="/home/you/reported-mail" size="34" required>
<div class="row">{live}<button class="primary" type="submit">Triage</button></div></form></div>
</div>"""


def render_runs(app: ConsoleApp, token: str) -> str:
    rows = "".join(
        f'<tr><td data-label="run"><a href="/runs/{escape(m["id"])}">{escape(m["title"])}</a></td>'
        f'<td data-label="kind">{escape(m.get("kind"))}</td>'
        f'<td data-label="status">{_run_status(m)}</td>'
        f'<td data-label="started">{escape(_ago(m.get("started")))}</td>'
        f'<td data-label="took">{escape(_duration(m))}</td></tr>'
        for m in app.jobs.list()
    ) or '<tr><td colspan="5" class="muted">no runs yet</td></tr>'
    return f"""<h2 class="section-title">Runs</h2>
<p class="hint">Stored under {escape(str(app.jobs.runs_dir))}. Each holds the case
records, the ledger and the command's output. Secrets are never written here.</p>
<div class="card"><div class="table-wrap"><table><thead><tr><th>run</th><th>kind</th>
<th>status</th><th>started</th><th>took</th></tr></thead><tbody>{rows}</tbody></table></div></div>"""


def _read(path: Path, limit: int = 400_000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    text = data[-limit:].decode("utf-8", "replace")
    return ("[... earlier output truncated ...]\n" if len(data) > limit else "") + text


def _cases_table(run_id: str, cases: list[Any]) -> str:
    rows = []
    for record in cases:
        short = record.case_id[5:] if record.case_id.startswith("rcpt-") else record.case_id
        href = f"/runs/{run_id}/case/{quote(short, safe='')}"
        flags = []
        if record.escalated:
            flags.append('<span class="pill d-spam">escalated</span>')
        if record.truncated:
            flags.append('<span class="pill d-spam">partial</span>')
        human = _disposition_pill(record.human_disposition) if record.human_disposition else '<span class="muted">open</span>'
        rows.append(
            f'<tr><td data-label="subject" class="cell-subject"><a href="{escape(href)}">'
            f'{escape(record.subject or "(no subject)")}</a></td>'
            f'<td data-label="sender" class="cell-sender">{escape(record.sender)}</td>'
            f'<td data-label="machine">{_disposition_pill(record.disposition)}</td>'
            f'<td data-label="conf" class="cell-conf">{escape(f"{record.confidence:.2f}")}</td>'
            f'<td data-label="attack">{escape(record.attack_type or "-")}</td>'
            f'<td data-label="human">{human}</td>'
            f'<td data-label="flags"><div class="flags">{"".join(flags)}</div></td></tr>'
        )
    return (
        '<div class="table-wrap"><table class="queue"><colgroup><col><col style="width:190px">'
        '<col style="width:120px"><col style="width:58px"><col style="width:150px">'
        '<col style="width:110px"><col style="width:96px"></colgroup>'
        "<thead><tr><th>subject</th><th>sender</th><th>machine</th><th>conf</th>"
        "<th>attack type</th><th>human</th><th>flags</th></tr></thead><tbody>"
        + ("".join(rows) or '<tr><td colspan="7" class="muted">no cases recorded</td></tr>')
        + "</tbody></table></div>"
    )


def _json_prefix(text: str) -> dict[str, Any] | None:
    """The JSON document at the start of ``text``, ignoring anything printed after it."""
    try:
        value, _ = json.JSONDecoder().raw_decode(text.lstrip())
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _demo_block(stdout: str) -> str:
    payload = _json_prefix(stdout)
    if payload is None:
        return ""
    agreement = payload.get("agreement") or {}
    counts = payload.get("dispositions") or {}
    rows = "".join(
        f'<tr><td data-label="message">{escape(r.get("case"))}</td>'
        f'<td data-label="label">{_disposition_pill(str(r.get("label")))}</td>'
        f'<td data-label="machine">{_disposition_pill(str(r.get("disposition")))}</td>'
        f'<td data-label="conf" class="cell-conf">{escape(r.get("confidence"))}</td>'
        f'<td data-label="attack">{escape(r.get("attack_type"))}</td>'
        f'<td data-label="result" class="{"ok" if r.get("agreement") == "agree" else "warnc"}">'
        f'{escape(r.get("agreement"))}</td></tr>'
        for r in payload.get("rows") or []
    )
    count_html = "".join(
        f'<span>{_disposition_pill(k)} {escape(v)}</span>' for k, v in sorted(counts.items())
    )
    return f"""<div class="card"><h2>label agreement</h2>
<p class="metric">{escape(agreement.get('agree'))} / {escape(agreement.get('total'))} agree</p>
<p class="stat-context">{escape(agreement.get('escalated_on_threat_label'))} escalated to a
human on a threat label (not counted as agreement or as a miss),
{escape(agreement.get('disagree'))} disagreed.</p>
<div class="counts">{count_html}</div></div>
<div class="card"><h2>per message</h2><div class="table-wrap"><table><thead><tr>
<th>message</th><th>label</th><th>machine</th><th>conf</th><th>attack type</th><th>result</th>
</tr></thead><tbody>{rows}</tbody></table></div></div>"""


def render_run(app: ConsoleApp, run_id: str, meta: Mapping[str, Any], token: str) -> str:
    path = app.jobs.run_dir(run_id)
    assert path is not None
    stdout = _read(path / "stdout.txt")
    stderr = _read(path / "stderr.txt")
    running = meta.get("status") == "running"
    head = f"""<h2 class="section-title">{escape(meta.get('title'))}</h2>
<p class="hint">{_run_status(meta)} &middot; started {escape(_ago(meta.get('started')))}
&middot; {escape(_duration(meta))}</p>
<p class="hint">command: <code>python {escape(' '.join(meta.get('argv', [])))}</code></p>"""
    if meta.get("error"):
        head += f'<div class="danger"><strong>Failed:</strong> {escape(meta["error"])}</div>'
    if running:
        head += '<div class="flash">Running&hellip; this page refreshes every 2 seconds.</div>'

    body = ""
    if meta.get("kind") == "triage" and not running:
        summary = (_json_prefix(stdout) or {}).get("summary") or {}
        ledger_path = path / LEDGER_FILENAME
        cases: list[Any] = []
        if ledger_path.exists():
            store = CaseLedger(ledger_path)
            try:
                cases = store.list_cases()
            finally:
                store.close()
        counts = summary.get("dispositions") or {}
        count_html = "".join(
            f'<span>{_disposition_pill(k)} {escape(v)}</span>' for k, v in sorted(counts.items())
        )
        refusals = summary.get("refusals") or []
        refusal_html = (
            '<div class="warn"><strong>Refused receipts:</strong><ul class="reasons">'
            + "".join(f"<li>{escape(json.dumps(r))}</li>" for r in refusals) + "</ul></div>"
            if refusals else ""
        )
        if summary:
            body += f"""<div class="card"><h2>summary</h2>
<p class="metric">{escape(summary.get('messages'))} message(s) &middot; {escape(summary.get('closed'))} closed</p>
<div class="counts">{count_html}</div>
<p class="stat-context">replay corpus: {escape(summary.get('replay_corpus') or 'none (live)')}
&middot; provider: {escape(summary.get('provider'))}
{(' &middot; ' + escape(summary.get('corpus_note'))) if summary.get('corpus_note') else ''}</p>
{refusal_html}
<div class="row"><a href="/runs/{escape(run_id)}/agreement">machine vs human agreement &rarr;</a></div></div>"""
        body += f'<div class="card"><h2>cases &mdash; click a subject for the full verdict</h2>{_cases_table(run_id, cases)}</div>'
    elif meta.get("kind") == "tool:demo" and not running:
        body += _demo_block(stdout)
    elif not running and stdout.strip():
        body += f'<div class="card"><h2>output</h2><pre class="log">{escape(stdout)}</pre></div>'

    if stderr.strip():
        body += (
            f'<div class="card"><h2>{"progress" if running else "log (stderr)"}</h2>'
            f'<pre class="log">{escape(stderr)}</pre></div>'
        )
    if not running:
        body += f"""<form method="post" action="/runs/{escape(run_id)}/delete">{_csrf(token)}
<button class="danger-btn" type="submit">Delete this run</button></form>"""
    return head + body


def render_settings(app: ConsoleApp, token: str, *, checks: str = "") -> str:
    values = app.settings.load()
    groups = []
    for key, title, fields in ENDPOINT_GROUPS:
        rows = []
        for field in fields:
            current = values.get(field.name, "")
            fid = "f-" + field.name.lower()
            if field.kind == "bool":
                options = "".join(
                    f'<option value="{v}"{" selected" if current == v else ""}>{label}</option>'
                    for v, label in (("", "default"), ("1", "on"), ("0", "off"))
                )
                control = f'<select id="{fid}" name="{escape(field.name)}">{options}</select>'
            else:
                control = (
                    f'<input id="{fid}" type="text" name="{escape(field.name)}" '
                    f'value="{escape(current)}" autocomplete="off" spellcheck="false">'
                )
            rows.append(f'<label for="{fid}">{escape(field.label)}</label>{control}')
            if field.hint:
                rows.append(f'<p class="hint">{escape(field.hint)}</p>')
        groups.append(
            f'<fieldset><legend>{escape(title)}</legend><div class="form-grid">'
            + "".join(rows) + "</div></fieldset>"
        )

    store = app.store
    store_ready = store.available() and store.initialized()
    secret_cards = []
    for spec in SECRETS:
        exists = store.exists(spec.name)
        if spec.kind == "json":
            control = ('<textarea name="value" rows="5" placeholder="paste the full service-account '
                       'key JSON" autocomplete="off" spellcheck="false" required></textarea>')
        else:
            control = ('<input type="password" name="value" size="40" autocomplete="new-password" '
                       'spellcheck="false" required>')
        delete = (
            f'<form method="post" action="/settings/secret/delete" class="inline">{_csrf(token)}'
            f'<input type="hidden" name="name" value="{escape(spec.name)}">'
            f'<button class="danger-btn" type="submit">Remove</button></form>'
            if exists else ""
        )
        secret_cards.append(f"""<div class="card"><h3>{escape(spec.label)}</h3>
<p>{_status_word(exists, "stored (value hidden)", "not set", warn=True)}
<span class="muted"> &middot; pass: tenable-email/{escape(spec.name)}</span></p>
<p class="hint">{escape(spec.hint)}</p>
<form method="post" action="/settings/secret">{_csrf(token)}
<input type="hidden" name="name" value="{escape(spec.name)}">
{control}
<div class="row"><button class="primary" type="submit"{'' if store_ready else ' disabled'}>
{'Replace' if exists else 'Store'}</button></div></form>{delete}</div>""")
    store_note = (
        "" if store_ready else
        '<div class="warn"><strong>The secret store is not ready.</strong> Install and '
        'initialise <code>pass</code> first: see <a href="/setup">Setup help</a>.</div>'
    )

    google = load_google_config(app.google_config_path, app.repo)
    google_rows = "".join(
        f'<label for="g-{k}">{escape(label)}</label>'
        f'<input id="g-{k}" type="text" name="{escape(k)}" value="{escape(google.get(k, ""))}">'
        for k, label, _ in GOOGLE_EDITABLE
    )
    scopes = ", ".join(google.get("scopes") or [])
    return f"""<h2 class="section-title">Settings</h2>
{checks}
<div class="card"><h2>model endpoints &amp; behaviour</h2>
<p class="hint">Saved to {escape(str(app.settings.path))} (mode 0600). Empty means unset:
that tier records UNAVAILABLE instead of calling anything. URLs here are not secret;
API keys go in the secret store below.</p>
<form method="post" action="/settings/endpoints">{_csrf(token)}
{''.join(groups)}
<div class="row"><button class="primary" type="submit">Save endpoints</button></div></form>
<form method="post" action="/settings/test" class="inline">{_csrf(token)}
<button type="submit">Test connections</button>
<span class="hint" style="margin:0">checks every configured URL, and the API key for the LLM and vision endpoints</span></form>
</div>

<h2 class="section-title" id="secrets" style="margin-top:22px">Secrets</h2>
<p class="hint">Stored with <code>pass</code>, encrypted with your GPG key in
{escape(str(store.store_dir))}. Values are write-only here: this page can tell you a
secret exists, never what it is.</p>
{store_note}
<div class="menu-grid">{''.join(secret_cards)}</div>
<form method="post" action="/settings/test-google" class="inline" style="margin-top:12px">{_csrf(token)}
<button type="submit">Test Google credential</button></form>

<div class="card" style="margin-top:22px"><h2>Google intake options</h2>
<p class="hint">Saved to {escape(str(app.google_config_path))}. Credential fields in that
file are always left empty; the token reaches a run through its environment only.
Scopes (read-only): <code>{escape(scopes)}</code></p>
<form method="post" action="/settings/google">{_csrf(token)}
<div class="form-grid">{google_rows}</div>
<button class="primary" type="submit">Save Google options</button></form></div>"""


def render_checks(results: list[tuple[str, str, bool, str]], google: tuple[bool, str] | None) -> str:
    rows = "".join(
        f'<tr><td data-label="tier">{escape(t)}</td><td data-label="url">{escape(u)}</td>'
        f'<td data-label="result">{_status_word(ok, d, d)}</td></tr>'
        for t, u, ok, d in results
    )
    if google is not None:
        rows += (
            f'<tr><td data-label="tier">Google</td><td data-label="url">oauth2.googleapis.com</td>'
            f'<td data-label="result">{_status_word(google[0], google[1], google[1])}</td></tr>'
        )
    if not rows:
        rows = '<tr><td colspan="3" class="muted">nothing configured to test</td></tr>'
    return (
        '<div class="card"><h2>connection test</h2><div class="table-wrap"><table><thead><tr>'
        "<th>tier</th><th>address</th><th>result</th></tr></thead><tbody>"
        + rows + "</tbody></table></div></div>"
    )


def render_tools(app: ConsoleApp, token: str) -> str:
    cards = "".join(
        f"""<div class="card"><h3>{escape(t.title)}</h3><p>{escape(t.description)}</p>
<form method="post" action="/tools/{escape(t.name)}">{_csrf(token)}
<button class="primary" type="submit">Run</button></form></div>"""
        for t in TOOLS
    )
    return f"""<h2 class="section-title">Tools</h2>
<p class="hint">Each tool runs with fixed arguments in the repository at
{escape(str(app.repo))}; output appears under Runs.</p>
<div class="menu-grid">{cards}</div>
<div class="card" style="margin-top:16px"><h2>case ledger viewer</h2>
<p class="prose">Every triage run has its own ledger. Open a run and use
"machine vs human agreement", or serve one ledger with the standalone viewer:</p>
<pre class="cmd">tenable-email ledger --root {escape(str(app.jobs.runs_dir))}/&lt;run-id&gt; serve</pre></div>"""


def render_setup(app: ConsoleApp) -> str:
    store = app.store
    status = (
        _status_word(store.available(), "pass installed", "pass not installed") + " &middot; "
        + _status_word(store.initialized(), f"store initialised at {store.store_dir}", "store not initialised")
    )
    return f"""<h2 class="section-title">Setup help</h2>
<p>{status}</p>
<div class="card prose-card"><h2>1. install pass and set up GPG for a terminal</h2>
<pre class="cmd">sudo apt update &amp;&amp; sudo apt install -y pass</pre>
<pre class="cmd">echo 'export GPG_TTY=$(tty)' &gt;&gt; ~/.bashrc &amp;&amp; source ~/.bashrc</pre>
<pre class="cmd">printf 'pinentry-program /usr/bin/pinentry-curses\\ndefault-cache-ttl 28800\\nmax-cache-ttl 28800\\n' &gt; ~/.gnupg/gpg-agent.conf
chmod 700 ~/.gnupg &amp;&amp; gpgconf --kill gpg-agent</pre></div>
<div class="card prose-card"><h2>2. create a GPG key and the store</h2>
<pre class="cmd">gpg --full-generate-key</pre>
<pre class="cmd">gpg --list-secret-keys --keyid-format=long</pre>
<pre class="cmd">pass init &lt;YOUR_KEY_FINGERPRINT&gt;</pre></div>
<div class="card prose-card"><h2>3. store secrets</h2>
<p class="prose">Use <a href="/settings#secrets">Settings</a>, or the terminal:</p>
<pre class="cmd">pass insert -m tenable-email/google/service-account.json &lt; ~/Downloads/key.json &amp;&amp; shred -u ~/Downloads/key.json</pre></div>
<div class="card prose-card"><h2>4. back up the GPG key (without it nothing decrypts)</h2>
<pre class="cmd">gpg --export-secret-keys --armor &lt;FINGERPRINT&gt; &gt; tenable-gpg-backup.asc</pre>
<p class="prose">Keep that file offline. The store itself is
<code>~/.password-store</code>; <code>pass git init</code> versions it.</p></div>
<div class="card prose-card"><h2>locked store?</h2>
<p class="prose">The console never prompts for your passphrase. If the dashboard shows
the store as locked, unlock it once in a terminal; <code>gpg-agent</code> then caches it:</p>
<pre class="cmd">pass show tenable-email/google/service-account.json &gt;/dev/null</pre></div>"""


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


class ConsoleHandler(BaseHTTPRequestHandler):
    app: ConsoleApp
    port: int = DEFAULT_PORT
    server_version = "tenable-email-console"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[console] {fmt % args}\n")

    # -- guards -----------------------------------------------------------

    def _allowed_hosts(self) -> set[str]:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"}

    def _host_ok(self) -> bool:
        """Blocks DNS rebinding: a hostile name pointed at 127.0.0.1 has the wrong Host."""
        return (self.headers.get("Host") or "").lower() in self._allowed_hosts()

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return origin is None
        parsed = urlparse(origin)
        return parsed.netloc.lower() in self._allowed_hosts()

    def _token(self) -> str:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie") or "")
        except Exception:
            jar = SimpleCookie()
        existing = jar.get(TOKEN_COOKIE)
        if existing and len(existing.value) >= 32:
            return existing.value
        return secrets.token_urlsafe(32)

    def _cookie(self, token: str) -> str:
        return f"{TOKEN_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400"

    # -- responses --------------------------------------------------------

    def _send(self, body: str, *, status: int = 200, token: str | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if token:
            self.send_header("Set-Cookie", self._cookie(token))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _page(self, title: str, body: str, *, active: str = "", token: str | None = None,
              notice: str = "", error: str = "", refresh: int | None = None, status: int = 200) -> None:
        self._send(render_shell(title, body, active=active, notice=notice, error=error,
                                refresh=refresh), status=status, token=token)

    def _fail(self, status: int, message: str) -> None:
        self._page("error", '<p><a href="/">back to the dashboard</a></p>', error=message,
                   status=status)

    def _redirect(self, location: str, notice: str = "", error: str = "") -> None:
        query = []
        if notice:
            query.append(f"n={quote(notice, safe='')}")
        if error:
            query.append(f"e={quote(error[:400], safe='')}")
        target = location + ("?" + "&".join(query) if query else "")
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", target)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- GET --------------------------------------------------------------

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._fail(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        notice = NOTICES.get((query.get("n") or [""])[0], "")
        error = (query.get("e") or [""])[0][:400]
        token = self._token()
        app = self.app
        try:
            if path == "/":
                self._page("dashboard", render_dashboard(app, token), active="home",
                           token=token, notice=notice, error=error)
            elif path == "/triage":
                self._page("triage", render_triage(app, token), active="triage",
                           token=token, notice=notice, error=error)
            elif path == "/runs":
                self._page("runs", render_runs(app, token), active="runs", token=token,
                           notice=notice, error=error)
            elif path == "/settings":
                self._page("settings", render_settings(app, token), active="settings",
                           token=token, notice=notice, error=error)
            elif path == "/tools":
                self._page("tools", render_tools(app, token), active="tools", token=token,
                           notice=notice, error=error)
            elif path == "/setup":
                self._page("setup", render_setup(app), active="setup", token=token)
            elif path.startswith("/runs/"):
                self._get_run(path[len("/runs/"):], token, notice, error)
            else:
                self._fail(HTTPStatus.NOT_FOUND, "no such page")
        except (LedgerError, OSError) as exc:
            self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def _get_run(self, rest: str, token: str, notice: str, error: str) -> None:
        parts = rest.split("/", 2)
        run_id = parts[0]
        meta = self.app.jobs.meta(run_id)
        if meta is None:
            self._fail(HTTPStatus.NOT_FOUND, "no such run")
            return
        if len(parts) == 1:
            running = meta.get("status") == "running"
            self._page(meta.get("title", "run"), render_run(self.app, run_id, meta, token),
                       active="runs", token=token, notice=notice, error=error,
                       refresh=2 if running else None)
            return
        path = self.app.jobs.run_dir(run_id)
        assert path is not None
        ledger_path = path / LEDGER_FILENAME
        if not ledger_path.exists():
            self._fail(HTTPStatus.NOT_FOUND, "this run has no case ledger")
            return
        store = CaseLedger(ledger_path)
        try:
            back = f'<p><a href="/runs/{escape(run_id)}">&larr; back to the run</a></p>'
            if parts[1] == "agreement" and len(parts) == 2:
                body = back + render_agreement(store.agreement_summary())
                self._page("agreement", body, active="runs", token=token)
                return
            if parts[1] == "case" and len(parts) == 3:
                record = self._find(store, unquote(parts[2]))
                if record is None:
                    self._fail(HTTPStatus.NOT_FOUND, "no such case in this run")
                    return
                html_case = render_case(record, token=token)
                # The shared renderer posts to /case/...; route those forms to this run.
                html_case = html_case.replace(
                    'action="/case/', f'action="/runs/{run_id}/case/'
                )
                self._page(record.subject or record.case_id, back + html_case,
                           active="runs", token=token, notice=notice, error=error)
                return
            self._fail(HTTPStatus.NOT_FOUND, "no such page")
        finally:
            store.close()

    @staticmethod
    def _find(store: CaseLedger, wanted: str) -> Any:
        for candidate in (wanted, f"rcpt-{wanted}"):
            record = store.get_case(candidate)
            if record is not None:
                return record
        return None

    # -- POST -------------------------------------------------------------

    def _read_body(self, limit: int) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return None
        if length < 0 or length > limit:
            return None
        return self.rfile.read(length)

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok() or not self._origin_ok():
            self._fail(HTTPStatus.FORBIDDEN, "cross-origin request refused")
            return
        path = urlparse(self.path).path.rstrip("/")
        ctype = self.headers.get("Content-Type") or ""
        multipart = ctype.startswith("multipart/form-data")
        body = self._read_body(MAX_UPLOAD_BYTES + 65536 if multipart else MAX_FORM_BYTES)
        if body is None:
            self._fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
            return
        files: list[tuple[str, bytes]] = []
        if multipart:
            fields, files = parse_multipart(ctype, body)
        else:
            parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            fields = {k: v[0] for k, v in parsed.items()}
        form_token = fields.get("csrf", "")
        if not form_token or not secrets.compare_digest(form_token, self._token()):
            self._fail(HTTPStatus.FORBIDDEN, "missing or stale form token - reload the page and try again")
            return
        try:
            self._post(path, fields, files)
        except (SecretStoreError, LedgerError, subprocess.SubprocessError) as exc:
            self._redirect(self._back_for(path), error=str(exc))

    @staticmethod
    def _back_for(path: str) -> str:
        if path.startswith("/settings"):
            return "/settings"
        if path.startswith("/triage"):
            return "/triage"
        if path.startswith("/tools"):
            return "/tools"
        if path.startswith("/runs/"):
            parts = path.split("/")
            return "/runs/" + parts[2] if len(parts) > 2 and RUN_ID_RE.match(parts[2]) else "/runs"
        return "/"

    def _post(self, path: str, fields: dict[str, str], files: list[tuple[str, bytes]]) -> None:
        app = self.app
        live = fields.get("live") == "1"
        if path == "/triage/google":
            try:
                limit = int(fields.get("limit", "20"))
            except ValueError:
                limit = 0
            if not 1 <= limit <= 500:
                self._redirect("/triage", error="messages must be between 1 and 500")
                return
            if not app.google_ready():
                self._redirect("/settings", error="store a Google credential first")
                return
            self._redirect(f"/runs/{app.triage_google(limit, live=live)}")
        elif path == "/triage/sample":
            corpus = fields.get("corpus", "")
            if corpus not in {k for k, _, _ in SAMPLE_CORPORA}:
                self._redirect("/triage", error="unknown sample corpus")
                return
            self._redirect(f"/runs/{app.triage_sample(corpus, live=live)}")
        elif path == "/triage/path":
            raw = fields.get("path", "").strip()
            target = Path(raw).expanduser()
            if not raw or not target.is_absolute():
                self._redirect("/triage", error="give an absolute path")
                return
            if not target.exists():
                self._redirect("/triage", error=f"{target} does not exist")
                return
            if target.is_file() and target.suffix.lower() != ".eml":
                self._redirect("/triage", error="a single file must be a .eml")
                return
            self._redirect(f"/runs/{app.triage_path(target.resolve(), live=live)}")
        elif path == "/triage/upload":
            files = [(n, d) for n, d in files if d]
            if not files:
                self._redirect("/triage", error="choose at least one .eml file")
                return
            if len(files) > MAX_UPLOAD_FILES:
                self._redirect("/triage", error=f"at most {MAX_UPLOAD_FILES} files per upload")
                return
            self._redirect(f"/runs/{app.triage_upload(files, live=live)}")
        elif path.startswith("/tools/"):
            tool = TOOL_BY_NAME.get(path[len("/tools/"):])
            if tool is None:
                self._fail(HTTPStatus.NOT_FOUND, "no such tool")
                return
            self._redirect(f"/runs/{app.run_tool(tool)}")
        elif path == "/settings/endpoints":
            current = app.settings.load()
            errors = []
            for name, field in ENDPOINT_FIELDS.items():
                value = fields.get(name, "").strip()
                problem = validate_field(field, value)
                if problem:
                    errors.append(problem)
                current[name] = value
            if errors:
                self._redirect("/settings", error="; ".join(errors))
                return
            app.settings.save(current)
            self._redirect("/settings", notice="saved")
        elif path == "/settings/secret":
            spec = SECRET_BY_NAME.get(fields.get("name", ""))
            if spec is None:
                self._redirect("/settings", error="unknown secret")
                return
            value = fields.get("value", "")
            if spec.kind != "json":
                value = value.strip()
            problem = validate_secret(spec, value)
            if problem:
                self._redirect("/settings", error=f"{spec.label}: {problem}")
                return
            app.store.set(spec.name, value)
            app.credentials._token = None
            self._redirect("/settings", notice="secret-saved")
        elif path == "/settings/secret/delete":
            spec = SECRET_BY_NAME.get(fields.get("name", ""))
            if spec is None:
                self._redirect("/settings", error="unknown secret")
                return
            app.store.delete(spec.name)
            app.credentials._token = None
            self._redirect("/settings", notice="secret-deleted")
        elif path == "/settings/google":
            data = load_google_config(app.google_config_path, app.repo)
            for key, label, kind in GOOGLE_EDITABLE:
                value = fields.get(key, "").strip()
                if any(ord(c) < 32 for c in value) or len(value) > 200:
                    self._redirect("/settings", error=f"{label}: invalid value")
                    return
                if kind == "int":
                    if not re.fullmatch(r"\d{1,3}", value) or not 1 <= int(value) <= 500:
                        self._redirect("/settings", error=f"{label}: a number from 1 to 500")
                        return
                    data[key] = int(value)
                else:
                    data[key] = value
            save_google_config(app.google_config_path, data)
            self._redirect("/settings", notice="google-saved")
        elif path in ("/settings/test", "/settings/test-google"):
            token = self._token()
            if path == "/settings/test":
                checks = render_checks(app.check_endpoints(), None)
            else:
                checks = render_checks([], app.check_google())
            self._page("settings", render_settings(app, token, checks=checks),
                       active="settings", token=token)
        elif path.startswith("/runs/"):
            self._post_run(path[len("/runs/"):], fields)
        else:
            self._fail(HTTPStatus.NOT_FOUND, "no such action")

    def _post_run(self, rest: str, fields: dict[str, str]) -> None:
        parts = rest.split("/")
        run_id = parts[0]
        path = self.app.jobs.run_dir(run_id)
        if path is None:
            self._fail(HTTPStatus.NOT_FOUND, "no such run")
            return
        if parts[1:] == ["delete"]:
            if self.app.jobs.delete(run_id):
                self._redirect("/runs", notice="deleted")
            else:
                self._redirect(f"/runs/{run_id}", error="a running job cannot be deleted")
            return
        if len(parts) == 4 and parts[1] == "case" and parts[3] in ("resolve", "note"):
            short = unquote(parts[2])
            store = CaseLedger(path / LEDGER_FILENAME)
            try:
                record = self._find(store, short)
                if record is None:
                    self._fail(HTTPStatus.NOT_FOUND, "no such case in this run")
                    return
                target = f"/runs/{run_id}/case/{quote(short, safe='')}"
                if parts[3] == "resolve":
                    disposition = fields.get("disposition", "")
                    if disposition not in _DISPOSITIONS:
                        self._redirect(target, error="choose a disposition")
                        return
                    store.resolve(record.case_id, disposition=disposition,
                                  note=fields.get("note", "")[:4000],
                                  resolver=fields.get("resolver", "")[:200])
                else:
                    text = fields.get("body", "").strip()
                    if not text:
                        self._redirect(target, error="the note is empty")
                        return
                    store.add_note(record.case_id, text[:8000],
                                   author=fields.get("author", "")[:200])
                self._redirect(target)
            finally:
                store.close()
            return
        self._fail(HTTPStatus.NOT_FOUND, "no such action")


def parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], list[tuple[str, bytes]]]:
    """Fields and files from a multipart/form-data body.

    Split by hand rather than with :mod:`email`: an uploaded ``message/rfc822`` part
    would otherwise be parsed as a nested message, and the triage pipeline must see
    the bytes exactly as they were reported.
    """
    header = Message()
    header["Content-Type"] = content_type
    boundary = header.get_param("boundary")
    fields: dict[str, str] = {}
    files: list[tuple[str, bytes]] = []
    if not isinstance(boundary, str) or not boundary:
        return fields, files
    delimiter = b"--" + boundary.encode("latin-1")
    for chunk in body.split(delimiter)[1:]:
        if chunk.startswith(b"--"):
            break
        chunk = chunk[2:] if chunk.startswith(b"\r\n") else chunk
        head, sep, content = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        part = Message()
        for line in head.decode("utf-8", "replace").split("\r\n"):
            key, colon, value = line.partition(":")
            if colon:
                part[key.strip()] = value.strip()
        name = part.get_param("name", header="content-disposition")
        if not isinstance(name, str):
            continue
        filename = part.get_param("filename", header="content-disposition")
        if isinstance(filename, str):
            files.append((filename, content))
        else:
            fields[name] = content.decode("utf-8", "replace")
    return fields, files


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------


def serve(app: ConsoleApp, *, port: int = DEFAULT_PORT, block: bool = True) -> ThreadingHTTPServer:
    class Bound(ConsoleHandler):
        pass

    Bound.app = app
    httpd = ThreadingHTTPServer((HOST, port), Bound)
    httpd.daemon_threads = True
    Bound.port = httpd.server_address[1]
    print(f"tenable-email console on http://{HOST}:{Bound.port}/  (Ctrl-C to stop)", flush=True)
    if block:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped")
        finally:
            httpd.server_close()
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tenable-email-console",
        description="Local web console: run triage, read results, manage endpoints and secrets. "
                    "Binds 127.0.0.1 only.",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"TCP port (default {DEFAULT_PORT})")
    parser.add_argument("--config-dir", type=Path, default=None,
                        help="settings directory (default ~/.config/tenable-email)")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="where runs are kept (default ~/.local/share/tenable-email/console)")
    parser.add_argument("--no-unlock", action="store_true",
                        help="do not ask for the GPG passphrase at startup")
    args = parser.parse_args(argv)
    os.umask(0o077)
    app = ConsoleApp(config_dir=args.config_dir, data_dir=args.data_dir)
    if not args.no_unlock:
        app.store.warm()
    try:
        serve(app, port=args.port)
    except OSError as exc:
        print(f"ERROR: cannot listen on {HOST}:{args.port}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
