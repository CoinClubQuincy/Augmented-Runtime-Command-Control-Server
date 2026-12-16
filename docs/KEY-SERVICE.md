# ARC Key Service

ARC keeps every secret it needs in its own key service: the Library signing key, gateway tokens, provider API keys and anything an operator adds. No secret value lives in the repository, in an environment variable, in a plain file or in a log.

The service is part of ARC and runs on the ARC host alone. It needs no network service, no account and no other product. NetRunner has its own independent key service on each of its devices; the two never share key material.

## How a secret is held

ARC never stores a secret value itself. A **protector** bound to the machine or account seals each version of each secret, and the vault keeps only the sealed form.

| Protector | Platform | What protects the value |
|---|---|---|
| `systemd-creds` | Linux hosts | systemd credential encryption: TPM2-bound when the host has a TPM, otherwise the host key |
| `macos-keychain` | macOS | the user's Keychain (the value stays in the Keychain; the vault keeps a reference) |
| `windows-dpapi` | Windows | DPAPI, scoped to the user account and bound to the secret's name and version |
| `secret-service` | Linux desktops | the Secret Service (GNOME Keyring, KWallet) via `secret-tool` |
| `passphrase` | anywhere | scrypt-derived key, AES-256-GCM; needs the optional `cryptography` package |
| `aws-kms` | optional | AWS KMS Encrypt/Decrypt with an encryption context per secret; needs `boto3` and an explicit key id |

`arc-keys init` picks the first available protector in the order shown, never AWS KMS. AWS KMS is used only when chosen explicitly (`--protector aws-kms --aws-key-id …`), because it is billed per key and per request.

Values reach a protector on stdin or in memory, never in argv or the environment, so they do not show in process listings.

## Vault

The vault is `$ARC_KEYS_DIR` or `~/.config/arc/keys` (`%APPDATA%\arc\keys` on Windows). On POSIX hosts the directory must be owned by the ARC account with mode 0700, and every file must be owner-only; symlinks are refused. It holds:

- `vault.json`: the vault id and protector, plus the passphrase protector's salt and verifier;
- `secrets/<name>.json`: name, version, purpose, timestamps and the sealed current and previous versions;
- `audit.jsonl`: one line per operation (time, actor, action, name, version, result), each chained to the previous line by SHA-256. It never contains a value.

## Using it

```bash
arc-keys init
```

```bash
arc-keys put gateway-token --generate 32 --purpose "NetRunner gateway bearer token"   # 32 random bytes, stored base64url-encoded
```

```bash
printf '%s' "$VALUE_FROM_YOUR_PASSWORD_MANAGER" | arc-keys put provider-api-key --purpose "model provider"
```

```bash
arc-keys rotate gateway-token --generate 32
```

```bash
arc-keys audit --verify
```

- `put` reads the value from stdin, or prompts without echo on a terminal. A secret is never given as an argument.
- `get` writes to `--to-fd N`, to `--to-file PATH` (created owner-only, never overwritten), or to stdout only when stdout is not a terminal.
- `rotate` makes a new version current and keeps exactly one previous version (`get --previous`) so in-flight readers can finish. The version before that is destroyed.
- `revoke` destroys every version. The name can be reused later at a higher version number.
  With the systemd-creds, Keychain, DPAPI and Secret Service protectors the sealing key or item is
  destroyed too. With the passphrase protector (and AWS KMS) the sealing key outlives the record,
  so a copy of the vault taken before the revocation can still be opened by someone who also has
  the passphrase: after revoking because of a suspected leak, also move to a new vault
  with a new passphrase (initialize it and put each remaining value again) and treat old vault
  backups as holding the old value.
- `import NAME --from-file PATH --remove-source` moves an existing owner-only secret file into the service. The source is removed only after the imported value reads back.
- `status` reports the protector, whether the hardware or key store is available, the number of secrets and whether the audit chain is intact.

## What uses it

- **Library signing key.** The default Library store uses `library-signing-key` from the service whenever a vault is initialized.
  - An existing `library.signing-key` file is imported once, so earlier signatures still verify. Remove the file after checking the import.
  - If the service cannot return the key, the Library refuses to write rather than signing with anything else.
  - `ARC_LIBRARY_SIGNING_KEY` is no longer read: setting it is refused.
- **NetRunner gateway token.** Start the gateway with `--token-key gateway-token` instead of `--token-file`.
- **systemd services.** Units can use `LoadCredentialEncrypted=` with credentials made by `systemd-creds encrypt`. The value then reaches the service in its private credentials directory, never in its environment.

## Threat model in one paragraph

The service protects secrets at rest and against exposure through the repository, the environment, process listings, logs and backups of the vault directory. A sealed blob copied off the host is useless without that host's TPM, account key, Keychain or passphrase.

It does not protect against code already running as the ARC account, which can ask the protector just as ARC does. Keep that account's code paths few and reviewed.

The audit chain makes edits to the log detectable. On its own it cannot catch an attacker who rewrites the whole file and re-links every line, so anchor it: `arc-keys audit --checkpoint` prints the head of the chain (`arc-keys-checkpoint/v1:<vault>:<entries>:<hash>`). Keep checkpoints where the ARC account cannot write: another machine, a signed commit, a printout. `arc-keys audit --verify --anchor <checkpoint>` then fails if any entry up to that point was changed or removed. The credential broker's own decision log is HMAC-chained under a key only the broker holds.

## Filesystem and diagnostic boundaries

Initialization and later operations refuse symlinked vault and secrets directories and insecure existing POSIX permissions rather than silently changing them. Secret-record names must match the entire allowed pattern. Bounded reads reject oversized data instead of silently truncating it; POSIX special files and unsafe vault locks are refused. External protector stderr and exception details are not emitted, because they may contain sensitive input or output. This hardening is not a claim of protection from a compromised same-user process, a globally transactional key rotation protocol, or complete Windows ACL/reparse-point enforcement. Validate native protectors and concurrency on each supported platform before operational acceptance.
