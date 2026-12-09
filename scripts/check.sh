#!/usr/bin/env bash
set -euo pipefail
command -v iconv >/dev/null 2>&1 || { printf 'check: iconv is required for fail-closed text scanning\n' >&2; exit 1; }
# Pin a UTF-8 locale: GNU grep 3.0 in some Git Bash installs aborts (exit 134) on -Fi otherwise.
for _loc in C.UTF-8 en_US.UTF-8; do
  if [[ "$(LC_ALL="$_loc" locale charmap 2>/dev/null)" == UTF-8 ]]; then export LC_ALL="$_loc"; break; fi
done
# Self-test: grep -Fi must work (match = 0, non-match = exactly 1) or the denylist would silently never fire.
_rc=0; printf 'Kakao' | grep -Fiq -- kakao >/dev/null 2>&1 || _rc=$?
_rc2=0; printf 'Kakao' | grep -Fiq -- zzqx >/dev/null 2>&1 || _rc2=$?
if [[ "$_rc" != 0 || "$_rc2" != 1 ]]; then printf 'check: grep -Fi self-test failed (match rc=%s, non-match rc=%s); refusing to scan (fail closed)\n' "$_rc" "$_rc2" >&2; exit 1; fi
GREP_ERR_FLAG=""
# Run grep quietly: 0 = match, 1 = no match, anything else is a hard error (also from pipeline subshells, via flag file).
grep_rc() { local rc=0; grep "$@" >/dev/null 2>&1 || rc=$?; if (( rc > 1 )); then printf 'check: grep failed with status %d (fail closed)\n' "$rc" >&2; : > "$GREP_ERR_FLAG"; exit 1; fi; return "$rc"; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mode=staged
if [[ "${1:-}" == "--all" ]]; then mode=all; elif [[ $# -gt 0 ]]; then printf 'usage: scripts/check.sh [--all]\n' >&2; exit 2; fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
GREP_ERR_FLAG="$tmp/grep-error"
list="$tmp/paths"
if [[ "$mode" == all ]]; then git ls-files -co --exclude-standard -z > "$list"; else git diff --cached --name-only --diff-filter=ACMR -z > "$list"; fi
errors=0
count=0
deny_count=0
fail() { printf 'check: %s\n' "$*" >&2; errors=$((errors + 1)); }
SECRET_PATTERN='AGE-'
SECRET_PATTERN+="SECRET-KEY-|AIza[0-9A-Za-z_-]{35}|gl"
SECRET_PATTERN+="pat-[A-Za-z0-9_-]+|A"
SECRET_PATTERN+="KIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|-----BEGIN "
SECRET_PATTERN+="PRIVATE KEY-----|BEGIN "
SECRET_PATTERN+="[A-Za-z0-9_-]+([[:space:]][A-Za-z0-9_-]+)* PRIVATE KEY"
has_nul() { od -An -v -tx1 "$1" | grep_rc -Eq '(^|[[:space:]])00([[:space:]]|$)'; }
declare -a deny_terms=()
deny_file="$ROOT/scripts/denylist.txt"
if [[ "$mode" == staged ]] && git ls-files --error-unmatch -- scripts/denylist.txt >/dev/null 2>&1; then
  git cat-file blob ':scripts/denylist.txt' > "$tmp/denylist" 2>/dev/null && deny_file="$tmp/denylist"
fi
while IFS= read -r term || [[ -n "$term" ]]; do
  term="${term%$'\r'}"
  [[ -z "$term" || "$term" == \#* ]] && continue
  deny_terms+=("$term")
  deny_count=$((deny_count + 1))
done < "$deny_file"
(( deny_count > 0 )) || fail 'scripts/denylist.txt has no terms'
scan_secrets() {
  local file="$1" encoding converted=0
  if LC_ALL=C grep_rc -aEq "$SECRET_PATTERN" "$file"; then fail "secret-like value found: $path"; fi
  has_nul "$file" || return 0
  for encoding in UTF-16LE UTF-16BE; do
    if iconv -c -f "$encoding" -t UTF-8 "$file" > "$tmp/utf8" 2>/dev/null; then converted=1
    elif [[ -s "$tmp/utf8" ]]; then converted=1
    fi
    if (( converted )); then
      if LC_ALL=C grep_rc -aEq "$SECRET_PATTERN" "$tmp/utf8"; then fail "secret-like value found after $encoding conversion: $path"; fi
    fi
  done
  if (( converted == 0 )); then
    case "$lower_path" in *.png|*.jpg|*.jpeg|*.webp|*.gif|*.mp4|*.pdf) : ;; *) fail "NUL-containing file could not be scanned as UTF-16: $path" ;; esac
  fi
}
scan_utf16_denylist() {
  local file="$1" encoding term converted=0
  has_nul "$file" || return 0
  for encoding in UTF-16LE UTF-16BE; do
    if iconv -c -f "$encoding" -t UTF-8 "$file" > "$tmp/utf8" 2>/dev/null; then converted=1
    elif [[ -s "$tmp/utf8" ]]; then converted=1
    fi
    if (( converted )); then
      for term in "${deny_terms[@]}"; do if grep_rc -Fiq -- "$term" "$tmp/utf8"; then fail "denylisted term '$term' found after $encoding conversion: $path"; fi; done
    fi
  done
  if (( converted == 0 )); then
    case "$lower_path" in *.png|*.jpg|*.jpeg|*.webp|*.gif|*.mp4|*.pdf) : ;; *) fail "NUL-containing file could not be scanned for denylist terms: $path" ;; esac
  fi
}
while IFS= read -r -d '' path; do
  count=$((count + 1))
  lower_path="$(printf '%s' "$path" | tr '[:upper:]' '[:lower:]')"
  if [[ "$lower_path" == private/* || "$lower_path" == */private/* ]]; then fail "private path staged: $path"; continue; fi
  if git ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
    git cat-file blob ":$path" > "$tmp/content" 2>/dev/null || { fail "cannot read indexed content: $path"; continue; }
  elif [[ -f "$path" ]]; then cp -- "$path" "$tmp/content"
  else fail "cannot read indexed content: $path"; continue
  fi
  base="${lower_path##*/}"
  case "$base" in .env|.env.*|.envrc|env.txt|prod.env|keys.txt|*.key|age-key.txt|*age-key*.txt|id_rsa*|id_ed25519*|id_ecdsa*|id_dsa*|*.pem|*.p12|*.pfx|*.jks|*.keystore|*.p8|*.ppk|*.kdbx|.npmrc|.netrc|.pgpass|credentials.json|.git-credentials|secrets.json|*.csv|*.joblib|config.local.js) fail "blocked filename: $path" ;; esac
  [[ "$lower_path" == .aws/credentials ]] && fail "blocked filename: $path"
  size="$(wc -c < "$tmp/content")"
  (( size > 5242880 )) && fail "file exceeds 5 MB: $path"
  scan_secrets "$tmp/content"
  if [[ "$path" != scripts/denylist.txt && "$path" != scripts/check.sh ]]; then
    for term in "${deny_terms[@]}"; do if grep_rc -Fiq -- "$term" "$tmp/content"; then fail "denylisted term '$term' found in $path"; fi; done
    scan_utf16_denylist "$tmp/content"
    fi
done < "$list"
[[ ! -e "$GREP_ERR_FLAG" ]] || { printf 'check: grep error during scan (fail closed)
' >&2; exit 1; }
if (( errors )); then printf 'check: failed (%d issue(s), mode=%s)\n' "$errors" "$mode" >&2; exit 1; fi
printf 'check: passed (%d files, mode=%s)\n' "$count" "$mode"
