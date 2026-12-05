# Operator console

`tenable-email-console` is a local web UI over the same CLI an operator would type.
It needs nothing beyond the standard library.

```bash
.venv/bin/tenable-email-console            # http://127.0.0.1:8770/
```

At startup it asks once for your GPG passphrase (in the terminal) so `gpg-agent`
can decrypt stored secrets for the rest of the session. Pass `--no-unlock` to skip.

## Menus

| Page | What it does |
|---|---|
| **Dashboard** | One-click "pull last N reported emails from Google" and "offline sample"; secret-store, credential and endpoint status; recent runs. |
| **Triage** | Google Alert Center (last N), sample corpora (`fixtures/synthetic`, `fixtures/adversarial`), uploaded `.eml` files, or an absolute path. "Use live model endpoints" adds `--live`. |
| **Runs** | Every run, with its summary, disposition counts, a table of cases (subject, sender, machine verdict, confidence, attack type, human verdict, flags), the log, and per-case pages where an analyst can resolve a case or add notes. Each run also has a machine-vs-human agreement view. |
| **Settings** | Model endpoint URLs and knobs, Google intake options, and secrets (LLM/VLM API keys, Google service-account key or access token). "Test connections" and "Test Google credential" check them. |
| **Tools** | Demo with label agreement, contract validation, the test suite, the evaluation report, and an `rea` check. |
| **Setup help** | The `pass` / GPG setup commands. |

## Where things live

| What | Where | Protection |
|---|---|---|
| Endpoint URLs and knobs | `~/.config/tenable-email/endpoints.env` | mode 0600; sourceable by bash; never holds a secret |
| Google intake options | `~/.config/tenable-email/google-intake.json` | mode 0600; credential fields always blank |
| API keys, Google credentials | `pass` under `tenable-email/` (`~/.password-store`) | GPG-encrypted; write-only in the UI |
| Runs (ledger, receipts, logs) | `~/.local/share/tenable-email/console/runs/` | mode 0700; no secrets, no message bodies in the ledger |

Override with `--config-dir`, `--data-dir`, `TENABLE_EMAIL_CONFIG_DIR`,
`TENABLE_EMAIL_CONSOLE_DIR` or `PASSWORD_STORE_DIR`.

`~/.local/bin/tenable-email-secure` runs any CLI command with the same endpoints
and secrets, e.g. `tenable-email-secure run ~/.config/tenable-email/google-intake.json --source google-alerts --limit 20 --live --out run-root`.

## Security properties

- Binds `127.0.0.1` only; there is no option to bind elsewhere.
- Rejects any request whose `Host` is not the console's own loopback address (DNS rebinding) and any POST with a foreign `Origin`.
- CSRF token on every form (`HttpOnly; SameSite=Strict` cookie mirrored into a hidden field).
- The ledger view's deny-all Content-Security-Policy; no JavaScript. Running jobs refresh with a meta tag.
- Secrets reach a job only through the child process environment, and only when it needs them (Google runs, or `--live`). They are never put on a command line, in a run directory, in a log or on a page.
- `pass` is run with `--batch --pinentry-mode error`, so a locked key fails with a clear message instead of hanging.
- A Google service-account key is piped from `pass` to `google-auth` through stdin; it never touches disk in plaintext. Minted tokens are cached in memory until 5 minutes before expiry.
