#!/usr/bin/env bash
# Deploy Second Opinion to the Fly.io Sprite and make the service public.
# Usage: ORG=vladimir-vujosevic SPRITE=second-opinion scripts/deploy.sh
set -euo pipefail

ORG="${ORG:-vladimir-vujosevic}"
SPRITE="${SPRITE:-second-opinion}"
REMOTE_DIR="${REMOTE_DIR:-/home/sprite/second-opinion}"
FLY="${FLY:-fly}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Optional local secrets (gitignored): OPENCODE_API_KEY, OPENCODE_GO_MODEL.
if [[ -f "$ROOT/.env.sprite" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env.sprite"
  set +a
fi

APP_FILES=(
  app.py
  config.py
  connectors.py
  rules.py
  store.py
  views.py
  fixtures
  scripts
  README.md
)

"$FLY" sprites exec -o "$ORG" -s "$SPRITE" -- \
  mkdir -p "$REMOTE_DIR" "$REMOTE_DIR/data/audio"

"$FLY" sprites file push -o "$ORG" -s "$SPRITE" -r -p \
  "${APP_FILES[@]/#/$ROOT/}" "$REMOTE_DIR/"

# flyctl copies files as root; hand them back to the sprite user so the
# service can read and write its data directory.
"$FLY" sprites exec -o "$ORG" -s "$SPRITE" -- \
  sudo chown -R sprite:sprite "$REMOTE_DIR"

register_args=(
  -o "$ORG" -s "$SPRITE"
  http
  --port 8080
  --cwd "$REMOTE_DIR"
  -e "SECOND_OPINION_DATA_DIR=$REMOTE_DIR/data"
)
if [[ -n "${OPENCODE_API_KEY:-}" ]]; then
  register_args+=(-e "OPENCODE_API_KEY=$OPENCODE_API_KEY")
fi
if [[ -n "${OPENCODE_GO_MODEL:-}" ]]; then
  register_args+=(-e "OPENCODE_GO_MODEL=$OPENCODE_GO_MODEL")
fi

"$FLY" sprites services register "${register_args[@]}" -- \
  /usr/bin/python3 "$REMOTE_DIR/app.py"

"$FLY" sprites config update -o "$ORG" "$SPRITE" --url-auth public
"$FLY" sprites info -o "$ORG" -s "$SPRITE"
