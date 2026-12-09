#!/usr/bin/env bash
# Build the portfolio PDF locally with headless Edge (or Chrome).
# Usage: bash scripts/make-pdf.sh [output.pdf]   (default: out/portfolio.pdf)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BROWSER=""
for c in \
  "/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" \
  "/c/Program Files/Microsoft/Edge/Application/msedge.exe" \
  "/c/Program Files/Google/Chrome/Application/chrome.exe" \
  "/c/Program Files (x86)/Google/Chrome/Application/chrome.exe"; do
  if [ -x "$c" ]; then BROWSER="$c"; break; fi
done
if [ -z "$BROWSER" ]; then
  echo "error: neither Microsoft Edge nor Google Chrome was found." >&2
  exit 1
fi

OUT="${1:-$ROOT/out/portfolio.pdf}"
mkdir -p "$(dirname "$OUT")"
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
rm -f "$OUT"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Windows-style paths (C:/...) for the browser; encode spaces for the URL.
WIN_SITE="$(cygpath -m "$ROOT/site")"
WIN_OUT="$(cygpath -m "$OUT")"
WIN_PROFILE="$(cygpath -m "$TMP/profile")"
URL="file:///${WIN_SITE// /%20}/index.html"

"$BROWSER" --headless=new --disable-gpu --no-pdf-header-footer \
  --user-data-dir="$WIN_PROFILE" --virtual-time-budget=15000 \
  --print-to-pdf="$WIN_OUT" "$URL" >/dev/null 2>&1 || true

if [ ! -s "$OUT" ]; then
  echo "error: PDF was not created or is empty: $OUT" >&2
  exit 1
fi

SIZE="$(wc -c < "$OUT" | tr -d ' ')"
PAGES="$(grep -a -o '/Count [0-9]*' "$OUT" | head -1 | grep -o '[0-9]*' || true)"
[ -n "$PAGES" ] || PAGES="$(grep -a -c '/Type */Page[^s]' "$OUT" || true)"
echo "PDF: $OUT"
echo "size: $SIZE bytes, pages: ${PAGES:-?} (best effort)"
