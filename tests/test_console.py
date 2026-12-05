"""The operator console: settings round-trip, guards, secrets and a real triage run.

A fake ``pass`` stands in for the real one so the suite needs no GPG key; it
stores plaintext in a temp directory, which is fine for a test and is exactly
why the real console only ever drives the real ``pass``.
"""

from __future__ import annotations

import http.client
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

from tenable_email import console
from tenable_email.console import (
    ConsoleApp,
    EndpointSettings,
    SecretStore,
    parse_multipart,
    shell_quote,
)

REPO = Path(__file__).resolve().parents[1]

FAKE_PASS = """#!/bin/bash
store="$PASSWORD_STORE_DIR"
cmd=$1; shift
name="${@: -1}"
case $cmd in
  insert) mkdir -p "$store/$(dirname "$name")"; cat > "$store/$name.gpg";;
  show) cat "$store/$name.gpg";;
  rm) rm -f "$store/$name.gpg";;
  *) exit 2;;
esac
"""

SECRET_VALUE = "placeholder-value-DO-NOT-RENDER"


@pytest.fixture()
def app(tmp_path: Path) -> ConsoleApp:
    fake = tmp_path / "pass"
    fake.write_text(FAKE_PASS)
    fake.chmod(0o755)
    store_dir = tmp_path / "store"
    store_dir.mkdir()
    (store_dir / ".gpg-id").write_text("TESTKEY\n")
    store = SecretStore(store_dir=store_dir, pass_bin=str(fake))
    return ConsoleApp(config_dir=tmp_path / "config", data_dir=tmp_path / "data",
                      store=store, repo=REPO)


@pytest.fixture()
def server(app: ConsoleApp):
    httpd = console.serve(app, port=0, block=False)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


class Client:
    def __init__(self, port: int) -> None:
        self.port = port
        self.cookie = ""

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        hdrs.update(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", "replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if "set-cookie" in resp_headers:
            self.cookie = resp_headers["set-cookie"].split(";", 1)[0]
        conn.close()
        return resp.status, resp_headers, text

    def get(self, path: str):
        return self.request("GET", path)

    def token(self) -> str:
        _, _, text = self.get("/")
        return self.cookie.split("=", 1)[1]

    def post(self, path: str, fields: dict[str, str], *, token: bool = True,
             headers: dict[str, str] | None = None):
        data = dict(fields)
        if token:
            data["csrf"] = self.token()
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        h.update(headers or {})
        return self.request("POST", path, urlencode(data).encode(), h)


def _wait(app: ConsoleApp, run_id: str, timeout: float = 180) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        meta = app.jobs.meta(run_id)
        if meta and meta["status"] != "running":
            return meta
        time.sleep(0.3)
    raise AssertionError("job did not finish")


# -- settings ----------------------------------------------------------------


def test_endpoint_file_round_trips_and_is_sourceable(tmp_path: Path) -> None:
    settings = EndpointSettings(tmp_path / "endpoints.env")
    tricky = "it's a \"model\" $(whoami) `id`"
    settings.save({"TENABLE_EMAIL_LLM_MODEL": tricky,
                   "TENABLE_EMAIL_LLM_URL": "http://127.0.0.1:8000/v1",
                   "TENABLE_EMAIL_LLM_API_KEY": "must-not-be-written"})
    assert settings.load()["TENABLE_EMAIL_LLM_MODEL"] == tricky
    assert "must-not-be-written" not in settings.path.read_text()
    assert oct(settings.path.stat().st_mode & 0o777) == "0o600"
    out = subprocess.run(
        ["bash", "-c", f'set -a; . {shell_quote(str(settings.path))}; printf %s "$TENABLE_EMAIL_LLM_MODEL"'],
        capture_output=True, text=True, check=True,
    ).stdout
    assert out == tricky


def test_job_environment_carries_keys_only_when_asked(app: ConsoleApp) -> None:
    app.store.set("llm-api-key", SECRET_VALUE)
    app.settings.save({"TENABLE_EMAIL_LLM_URL": "http://127.0.0.1:9/v1"})
    without = app.credentials.environment(google=False, keys=False)
    assert "TENABLE_EMAIL_LLM_API_KEY" not in without
    assert without["TENABLE_EMAIL_LLM_URL"] == "http://127.0.0.1:9/v1"
    with_keys = app.credentials.environment(google=False, keys=True)
    assert with_keys["TENABLE_EMAIL_LLM_API_KEY"] == SECRET_VALUE


def test_multipart_parser_reads_fields_and_files() -> None:
    boundary = "XyZ"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nabc\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a.eml\"\r\n"
        f"Content-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\nbody\r\n--{boundary}--\r\n"
    ).encode()
    fields, files = parse_multipart(f"multipart/form-data; boundary={boundary}", body)
    assert fields == {"csrf": "abc"}
    assert files and files[0][0] == "a.eml" and b"Subject: hi" in files[0][1]


# -- HTTP guards -------------------------------------------------------------


def test_foreign_host_is_refused(server) -> None:
    client = Client(server.server_address[1])
    status, _, _ = client.request("GET", "/", headers={"Host": "attacker.example"})
    assert status == 421


def test_post_needs_token_and_same_origin(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, _, _ = client.post("/triage/sample", {"corpus": "synthetic"}, token=False)
    assert status == 403
    status, _, _ = client.post("/triage/sample", {"corpus": "synthetic"},
                               headers={"Origin": "http://attacker.example"})
    assert status == 403
    assert app.jobs.list() == []


def test_every_page_has_csp_and_no_script(server) -> None:
    client = Client(server.server_address[1])
    for path in ("/", "/triage", "/runs", "/settings", "/tools", "/setup"):
        status, headers, text = client.get(path)
        assert status == 200, path
        assert "script-src 'none'" in headers["content-security-policy"]
        assert "<script" not in text.lower()


# -- secrets -----------------------------------------------------------------


def test_secret_is_write_only(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, headers, _ = client.post("/settings/secret",
                                     {"name": "llm-api-key", "value": SECRET_VALUE})
    assert status == 303 and "n=secret-saved" in headers["location"]
    assert app.store.get("llm-api-key") == SECRET_VALUE
    _, _, page = client.get("/settings")
    assert SECRET_VALUE not in page
    assert "stored (value hidden)" in page
    assert SECRET_VALUE not in app.settings.path.read_text() if app.settings.path.exists() else True


def test_bad_service_account_json_is_rejected(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, headers, _ = client.post("/settings/secret",
                                     {"name": "google/service-account.json", "value": '{"a": 1}'})
    assert status == 303 and "e=" in headers["location"]
    assert not app.store.exists("google/service-account.json")


def test_invalid_endpoint_url_is_rejected(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, headers, _ = client.post("/settings/endpoints",
                                     {"TENABLE_EMAIL_LLM_URL": "javascript:alert(1)"})
    assert status == 303 and "e=" in headers["location"]
    assert "TENABLE_EMAIL_LLM_URL" not in app.settings.load()


# -- a real run --------------------------------------------------------------


def test_sample_triage_end_to_end(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, headers, _ = client.post("/triage/sample", {"corpus": "synthetic"})
    assert status == 303
    run_id = headers["location"].rsplit("/", 1)[1]
    meta = _wait(app, run_id)
    assert meta["status"] == "done", (app.jobs.run_dir(run_id) / "stderr.txt").read_text()

    _, _, page = client.get(f"/runs/{run_id}")
    assert "14 message(s)" in page
    assert "d-threat" in page
    links = re.findall(rf'href="(/runs/{run_id}/case/[^"]+)"', page)
    assert len(links) == 14

    status, _, case_page = client.get(links[0])
    assert status == 200 and "machine verdict" in case_page
    assert f'action="/runs/{run_id}/case/' in case_page
    assert 'action="/case/' not in case_page

    status, headers, _ = client.post(links[0] + "/resolve",
                                     {"disposition": "threat", "resolver": "tester"})
    assert status == 303
    _, _, case_page = client.get(links[0])
    assert "resolved by" in case_page

    status, _, agreement = client.get(f"/runs/{run_id}/agreement")
    assert status == 200


def test_upload_triage(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    token = client.token()
    eml = (REPO / "fixtures" / "synthetic" / "threat_lookalike_credential_harvest.eml").read_bytes()
    boundary = "b0undary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{token}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"../../x.eml\"\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
    ).encode() + eml + f"\r\n--{boundary}--\r\n".encode()
    status, headers, _ = client.request(
        "POST", "/triage/upload", body,
        {"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert status == 303
    run_id = headers["location"].rsplit("/", 1)[1]
    assert _wait(app, run_id)["status"] == "done"
    stored = list((app.jobs.run_dir(run_id) / "input").iterdir())
    assert [p.name for p in stored] == ["x.eml"]
    _, _, page = client.get(f"/runs/{run_id}")
    assert "1 message(s)" in page


def test_google_pull_without_credential_is_refused(server, app: ConsoleApp) -> None:
    client = Client(server.server_address[1])
    status, headers, _ = client.post("/triage/google", {"limit": "20"})
    assert status == 303 and headers["location"].startswith("/settings")
    assert app.jobs.list() == []
