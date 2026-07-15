#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${ARC_SPINE_DEST:-/home/q/home-cloud/arc/spine}"
ACTOR="${ARC_INSTALL_ACTOR:-codex}"
HOLDER="/srv/home-cloud/arc/seats/executor.seat/holder"
GO=0
[[ "${1:-}" == "--go" ]] && GO=1

holder="$(sed -n 's/^holder=//p' "$HOLDER" 2>/dev/null || true)"
expires="$(sed -n 's/^expires=//p' "$HOLDER" 2>/dev/null || true)"
if [[ "$holder" != "$ACTOR" || -z "$expires" || "$expires" -le "$(date -u +%s)" ]]; then
  echo "REFUSED: active executor seat must be held by '$ACTOR'." >&2
  echo "Acquire explicitly: /home/q/home-cloud/arc/bin/arc-seat acquire executor '$ACTOR' 1800" >&2
  exit 4
fi

echo "source      $ROOT"
echo "destination $DEST"
echo "entrypoints /usr/local/bin/arc-spine /usr/local/bin/jr-spine /usr/local/bin/arc-index-v3"
echo "legacy jr   preserved at /usr/local/bin/jr"

if [[ "$GO" != 1 ]]; then
  echo "DRY-RUN: pass --go after reviewing the file plan."
  rsync -ani --delete --exclude '__pycache__' --exclude '*.pyc' --exclude '.git' "$ROOT/" "$DEST/"
  exit 0
fi

mkdir -p "$DEST"
rsync -a --delete --exclude '__pycache__' --exclude '*.pyc' --exclude '.git' "$ROOT/" "$DEST/"
sudo -n install -d -m 0750 -o q -g q /srv/home-cloud/arc/library
sudo -n ln -sfn "$DEST/bin/arc" /usr/local/bin/arc-spine
sudo -n ln -sfn "$DEST/bin/jr" /usr/local/bin/jr-spine
sudo -n ln -sfn "$DEST/bin/arc-index" /usr/local/bin/arc-index-v3
sudo -n install -D -m 0644 "$DEST/systemd/arc-library-nightly.service" /etc/systemd/system/arc-library-nightly.service
sudo -n install -D -m 0644 "$DEST/systemd/arc-library-nightly.timer" /etc/systemd/system/arc-library-nightly.timer
sudo -n systemctl daemon-reload
if [[ -f /srv/home-cloud/arc/library/nightly.session ]]; then
  sudo -n systemctl enable --now arc-library-nightly.timer
else
  echo "Nightly timer installed but not enabled: provision bounded /srv/home-cloud/arc/library/nightly.session first."
fi

state="$(mktemp /tmp/arc-spine-install.XXXXXX.sqlite3)"
ARC_CLI_STATE="$state" ARC_CLI_EVENTS=/tmp/arc-spine-install-events.jsonl \
  /usr/local/bin/arc-spine --json system doctor | jq -e '.ok and .data.healthy' >/dev/null
ARC_CLI_STATE="$state" ARC_CLI_EVENTS=/tmp/arc-spine-install-events.jsonl \
  /usr/local/bin/arc-spine --json coverage status | jq -e '.ok and (.data.uncovered|length==0)' >/dev/null
ARC_CLI_STATE="$state" ARC_CLI_EVENTS=/tmp/arc-spine-install-events.jsonl \
  /usr/local/bin/arc-spine --json surface audit | jq -e \
  '.ok and .data.passed and (.data.unmapped_classes|length==0) and (.data.inspect_unready_classes|length==0) and (.data.managed_executables.unclassified_count==0)' >/dev/null
echo "INSTALLED side-by-side. Public arc/jr were not changed."
echo "Next: run the read-only parity checklist in docs/TRANSFER-RUNBOOK.md."
