# ARC credential broker

The broker is the only process on an ARC host that can read ARC's secrets. ARC's runtime,
timers and gateway ask it for one named secret at a time; it answers only what the root-owned
policy grants to the account that is calling. Taking over the account that runs ARC gives an
attacker that account's grants, never the vault, a vault token or another workload's secrets.

Code: `arc_cli/broker.py`, `bin/arc-broker`. Unit: `systemd/arc-broker.service`. Tests:
`tests/test_broker.py` (every platform with Unix sockets) and `tests/test_broker_live.py`
(real accounts on Linux, run in CI as root).

## How it works

```
 ARC runtime (account arc) ──┐                       ┌── keyservice vault (0700, arc-broker)
 library timers (arc)      ──┼─ /run/arc-broker/ ──▶ broker (account arc-broker)
 gateway (arc-gateway)     ──┘   broker.sock 0660    └── or OpenBao (one AppRole per workload)
                                 group arc-broker-clients
```

1. A client connects to the socket. Only members of `arc-broker-clients` can reach it.
2. The kernel reports the caller's uid (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS and
   the BSDs). The client cannot claim an identity.
3. The request names a workload and a secret. The broker serves it only if the caller's
   account is listed for that workload and the secret is in that workload's grant. Every
   refusal, whether the workload, the account or the secret was wrong, gets the same answer:
   `denied`.
4. The value goes back on the socket with its lifetime (`expires_in`, at most 15 minutes).
   Clients don't cache it beyond that.
5. Every request, granted or not, goes to an HMAC-chained audit log. The log records the uid,
   pid, account, workload, secret name, decision and version, never a value.
   `arc-broker verify-audit` checks the chain.

A request is a single JSON line of at most 4 KiB. Each caller account is limited to
`rate_per_minute` requests (default 120). The broker refuses to run as root, and it never
replaces a file that isn't a socket.

## Backends

| `backend.type` | Holds the secrets | Extra enforcement |
|---|---|---|
| `keyservice` | The ARC Key Service vault (docs/KEY-SERVICE.md), owned by `arc-broker`, mode 0700. Its passphrase arrives as the systemd encrypted credential `arc-keys-passphrase`. | Unix permissions: no other account can read the vault. |
| `openbao` | OpenBao KV v2 under `mount` (default `arc`), at `<mount>/data/<secret-name>`, with the value in field `value` (`"encoding": "base64"` for binary). | OpenBao checks every read again against the workload's own AppRole policy. Tokens live only inside the broker, for 15 minutes at most. |

The OpenBao address must be `https://`, or `http://` on loopback only. The broker sends
requests through no proxy and follows no redirects. The AppRole ids arrive as systemd
encrypted credentials named `openbao-<workload>.role-id` and `openbao-<workload>.secret-id`.

## Configuration

`/etc/arc/broker.json` must be owned by root and must not be writable by group or other. The
broker refuses unknown settings and any setting it can't validate.

```json
{
  "version": 1,
  "backend": {"type": "keyservice", "vault": "/var/lib/arc-broker/keys"},
  "socket": "/run/arc-broker/broker.sock",
  "audit": "/var/lib/arc-broker/audit.jsonl",
  "rate_per_minute": 120,
  "workloads": {
    "library": {"accounts": ["arc"], "secrets": ["library-signing-key"], "ttl_seconds": 900},
    "netrunner-gateway": {"accounts": ["arc-gateway"], "secrets": ["netrunner-gateway-token"]}
  }
}
```

`root` is never a workload account, and `ttl_seconds` can be at most 900. Run
`arc-broker check --config /etc/arc/broker.json` to validate a configuration before you
restart the broker.

## Clients

- **Library** (`LibraryStore`) and the **NetRunner gateway** (`--token-key`) use the broker
  whenever its socket exists, as workloads `library` and `netrunner-gateway`. Without a
  broker they fall back to the account's own key service, for desktops and single-user
  installs.
- **Registered commands** can declare credentials in the registry:

  ```json
  {"id": "...", "provider": "process", "argv": ["tool", "sync"],
   "workload": "tool-sync", "secrets": {"TOOL_TOKEN": "tool-sync-token"}}
  ```

  ARC fetches each value just before it starts the program and passes it only in that
  program's environment. The environment is built fresh for each child process
  (docs/CLI-ARCHITECTURE.md §5). Values never appear in argv, logs or results.
- Clients can only read. To create, rotate or revoke a secret, run `arc-keys` as the broker
  account, in a transient unit that receives the same sealed passphrase:

  ```bash
  sudo systemd-run --pipe --wait -p User=arc-broker \
    -p LoadCredentialEncrypted=arc-keys-passphrase:/etc/credstore.encrypted/arc-keys-passphrase \
    -p Environment=ARC_KEYS_DIR=/var/lib/arc-broker/keys \
    /usr/bin/python3 -I /opt/arc/bin/arc-keys put NAME --generate 32
  ```

  Nobody needs to know the passphrase. It is a random value sealed to the host, and systemd
  hands it to the broker and to these transient units only. The vault uses the passphrase
  protector, not `systemd-creds` directly, because only root can use the host's credential
  key and TPM; the broker never runs as root.

## Install

1. Install the code **owned by root**, outside every service account's home. The unit runs
   `/usr/bin/python3 -I /opt/arc/bin/arc-broker`. If ARC's own account owned the broker's
   code, it could change that code.

   ```bash
   sudo install -d -o root -g root -m 0755 /opt/arc
   sudo cp -r arc_cli bin /opt/arc/
   sudo chown -R root:root /opt/arc
   ```

2. Create the accounts. Install `systemd/arc-broker.sysusers.conf` to
   `/etc/sysusers.d/arc-broker.conf`, then run `sudo systemd-sysusers`. Add each client
   account to the client group:

   ```bash
   sudo usermod -aG arc-broker-clients ACCOUNT
   ```

3. Seal the broker's credentials to the host:

   ```bash
   sudo systemd-creds encrypt --name=arc-keys-passphrase - /etc/credstore.encrypted/arc-keys-passphrase
   sudo systemd-creds encrypt --name=broker-audit-key - /etc/credstore.encrypted/arc-broker-audit-key
   ```

   Feed each one a fresh random value on stdin.
4. Write `/etc/arc/broker.json` (root, 0644), then run `arc-broker check`.
5. Install and start `arc-broker.service`. Initialize the vault (`arc-keys init --protector
   passphrase`) and add secrets the way Clients shows.
6. Move each existing secret into the broker vault. Then remove it from the ARC account's own
   vault with `arc-keys revoke`. Revoking it there is what takes the ARC account's copy away.

## Limits

- The broker trusts the kernel's account for the caller, not the program. Any process
  running as a workload's account can read that workload's grant. Give workloads that must be
  separated from each other their own accounts.
- The audit chain is keyed, so nobody without the key can rewrite it unnoticed. The broker
  account holds the key, so the chain isn't anchored outside the host; ship the log off the
  host if that matters.
- Windows hosts have no broker. There, ARC uses the account's key service (DPAPI).
