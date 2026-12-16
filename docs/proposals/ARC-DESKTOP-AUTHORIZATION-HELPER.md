# ARC Desktop human-authorization helper: security architecture

Status: **proposal, not built, not installed.** This document is presented for review before any
build, signing or installation. Nothing here is active, and ARC Desktop sends no approval decisions
until the helper's properties are independently verified and the owner adopts it.

## 1. What it is for

Some ARC actions need a person's approval. AIP binds each approval to an exact `request_hash`. The
helper makes sure that an approval can come only from a person who is physically present, who was
shown exactly what the hash covers, and whose decision is bound to that one action.

ARC Desktop itself is not trusted for this. It is a Python program that any process running as the
same user can modify. The helper is designed so that a compromised Desktop, or a worker process on
the same machine, can at worst cause a refusal, never an approval.

## 2. Components

- **Helper.** A small native macOS program, signed with the owner's Developer ID, hardened runtime,
  notarized, installed in `/Applications`. It has no network access (App Sandbox, no network
  entitlement), opens no listening socket and runs no background service. It is started once per
  decision and exits.
- **Decision key.** A P-256 key created inside the Secure Enclave by the helper on first enrollment.
  - The private key never leaves the Secure Enclave and cannot be exported, even by the helper.
  - Access control: `privateKeyUsage` + `biometryCurrentSet`. There is **no** device-passcode
    fallback and no Apple Watch fallback.
  - Protection class: when unlocked, this device only.
  - It is stored in a Keychain access group that only binaries signed with the owner's Team ID and
    the helper's entitlement can use.
- **Runtime.** It records the key's public part in its credential ledger and verifies every signed
  decision. The credential ledger stays the only identity authority. The helper adds a credential to
  it, not a second identity store.

## 3. The decision flow

1. The runtime reports a pending approval. Under AIP 0.2 the approval carries:
   - `subject_canonical`: the exact bytes it hashed;
   - `request_hash`;
   - `decision_challenge`: a single-use random value that expires within 120 seconds.
2. Desktop starts the helper and writes one request to its standard input: runtime origin,
   objective id, approval id, the proposed decision, `subject_canonical`, `request_hash` and the
   challenge.
3. The helper checks the request on its own:
   - hashes `subject_canonical` as received and compares the hash with `request_hash` in constant
     time;
   - checks that the challenge has not expired by the helper's own clock;
   - refuses anything else: an oversized request, a mismatch, or a second request while a prompt is
     already open.
4. The helper shows the subject in its own window. Then it asks for Touch ID. The `localizedReason`
   the system displays in its own sheet names:
   - the decision;
   - the action summary and its effect class;
   - the first 12 hex digits of the request hash.

   The system draws that sheet, not the helper's window.
5. On a successful fingerprint, the Secure Enclave signs the **decision envelope**. The envelope is
   canonical JSON built by the helper:

   ```json
   {"v":"aip-decision/1","origin":"...","objective_id":"...","approval_id":"...",
    "decision":"approve|deny","request_hash":"sha256:...","plan_sha256":"sha256:...",
    "principal_id":"...","challenge":"...","signed_at":"...",
    "key_id":"sha256:<digest of the public key>","reason_sha256":"sha256:... (only if a reason is sent)"}
   ```

   `plan_sha256` must equal `request_hash`. `principal_id` is the human principal the key is enrolled for.

6. The helper writes the envelope (as a string) and the signature to standard output and exits.
   Desktop sends both to the runtime with the decide request.
7. The runtime accepts the decision only if every check below passes:
   - the key is active in the ledger, belongs to a human principal and holds `approvals:decide`;
   - the signature verifies over the envelope bytes as sent;
   - the envelope's fields equal the request path and the pending approval;
   - `request_hash` and `plan_sha256` both equal the pending approval's current plan hash;
   - `signed_at` is within 120 seconds of the runtime's clock;
   - if a reason is sent, its sha256 equals `reason_sha256`;
   - the challenge was issued for this approval, has not expired and has not been used. It is
     consumed on first use, whether the decision succeeds or not.

The challenge lives in the runtime's existing approval record, not in a new store. It is issued with the pending approval and consumed under the same lock as the decision. The decision record keeps `key_id`, the envelope's sha256 and the signature as evidence.

A denial is signed the same way, so a forged "deny" cannot cancel work silently either.

## 4. Threats from worker processes and a compromised Desktop

| Threat | Why it fails |
|---|---|
| A process asks the helper to sign | Signing needs a fresh fingerprint for that one envelope, shown with its summary and hash prefix. |
| A process uses the key directly | Only signed binaries with the helper's entitlement can find the key. Even those need a fingerprint to use it. It cannot be exported. |
| A process synthesizes the gesture | Touch ID cannot be produced by synthetic input. There is no passcode fallback, so accessibility automation cannot type a password instead. |
| Desktop shows one thing and asks for another | The helper verifies the subject's hash itself and shows the subject itself. What is shown is what is hashed. What is hashed is what is signed. What is signed is what the runtime checks against the pending approval. |
| Desktop invents an approval | The runtime has no pending approval with that id, hash and challenge, so it refuses. |
| Replay of a signed decision | The challenge is single-use, bound to one approval, and expires within 120 seconds. |
| Replacing the helper binary | A replaced binary loses the owner's signature and Team ID, so the Keychain refuses it the key. |
| Enrolling an extra fingerprint | `biometryCurrentSet` invalidates the key when the enrolled fingerprints change. The device must be enrolled again with the runtime. |
| A worker on the runtime host | The key is on the person's Mac and never on the host. Server-side workers have no route to the Secure Enclave. |
| Stealing the session bearer | A bearer alone cannot decide on a runtime that requires signed decisions. |

## 5. What it does not protect against

- **A compromised operating system or kernel** on the person's Mac.
- **A person approving something they did not read or understand.** The helper guarantees what is
  bound, not that the decision is wise.
- **A same-user process covering the helper's window with a convincing overlay.** The system Touch ID
  sheet, which shows the summary and hash prefix, is drawn by macOS above application windows. The
  person should read the sheet, not only the window.
- **Loss of the Mac while it is unlocked**, combined with the owner's fingerprint.

## 6. Scope and switch-over

- The helper covers approvals of objective plans served through AIP, and nothing else. A runtime's other approval paths are outside it, and the helper does not claim to cover them.
- Requiring signatures (`approvals.signed`) changes the only working human approval path, so turning it on is an owner decision. Order: signed decisions work first; then any bearer that can decide on its own is rotated or narrowed.
- Each device (each Mac, later each other device) has its own key and its own ledger record.

## 7. Enrollment

1. The helper creates the key in the Secure Enclave. Creating it needs one Touch ID.
2. The helper prints the public key and its digest. It never prints the private key, which is not
   exportable anyway.
3. The owner gives the public key to the runtime's credential ledger through the ledger's own
   enrollment path. The ledger records:
   - the public key and its digest;
   - the human principal;
   - the single scope `approvals:decide`;
   - an expiry.

   No secret ever travels.
4. Revocation is a ledger operation. Deleting the key on the Mac also ends it.
5. Recovery after the key is lost (for example when fingerprints change) is a fresh enrollment by the owner, on the runtime side. The ledger record is a new credential kind in the existing ledger: a device key with its public key, the key's digest and the single scope. A record without a token digest never matches bearer authentication.

## 8. What it needs from others

- **Runtime (ARC Runtime owner):**
  - the AIP 0.2 fields `subject_canonical` and `decision_challenge`;
  - a decide request carrying the envelope and signature;
  - a ledger record type for a device public key;
  - P-256 signature verification, failing closed if it is unavailable;
  - refusing bearer-only decisions when signed decisions are declared.
- **The owner:**
  - A Developer ID certificate and a provisioning profile that grants the Keychain access group. An
    Apple Developer Program membership is required for this. If there is none, that is a purchase
    decision for the owner.
  - Signing, notarization and installation are the owner's actions.
- **Independent verification:** a reviewer who did not write the helper confirms each item in
  section 9 on a real Mac before any decision is sent.

## 9. Verification checklist (for the independent reviewer)

1. Code signature, hardened runtime, notarization and App Sandbox without network are as stated
   (`codesign -dv --entitlements -`, `spctl -a -vv`).
2. A process without the entitlement cannot find or use the key.
3. With Touch ID unavailable or cancelled, nothing is signed. No passcode prompt appears.
4. Synthetic input (accessibility, AppleScript, CGEvent) cannot complete a decision.
5. A subject that does not hash to `request_hash` is refused before any prompt.
6. The runtime refuses each of these:
   - a valid signature over an altered envelope;
   - a reused challenge;
   - a `plan_sha256` or `signed_at` that does not match;
   - an expired challenge;
   - a decision on a different approval;
   - a bearer-only decision.
7. Changing the enrolled fingerprints makes the key unusable.
8. A replaced or re-signed helper cannot use the key.

Desktop's own tests cover the client half without a Secure Enclave: subject verification, envelope
construction and refusal paths. They are not evidence for items 1–8.
