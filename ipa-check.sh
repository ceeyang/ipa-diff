#!/bin/bash
set -euo pipefail
# IPA Similarity Checker v3 — Convenience Wrapper

usage() {
    cat <<'HELP'
Usage: ./ipa-check.sh <ipa-a> <ipa-b> [options]

Options:
  --mode quick|full     quick: ~42 checks, <10s (pre-submission)
                        full: ~74 checks, 30-60s (forensic, default)
  --skip-signature      Skip signature comparison (auto-detected for adhoc)
  -o <path>             Save reports to <path>.html + <path>.json (default: ./report)
  --help                Show this message

Examples:
  ./ipa-check.sh a.ipa b.ipa --mode quick
  ./ipa-check.sh a.ipa b.ipa --mode full -o my-report.html
HELP
    exit 0
}

OUTPUT=""
ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) OUTPUT="$2"; shift 2 ;;
        --help|-h) usage ;;
        *) ARGS+=("$1"); shift ;;
    esac
done

DIR="$(cd "$(dirname "$0")" && pwd)"

echo "🔍 Extracting & comparing..."
EXTRACT_JSON=$("$DIR/ipa-extract.sh" "${ARGS[@]}")

# Check for extract errors
if echo "$EXTRACT_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if "error" in d else 1)' 2>/dev/null; then
    echo "$EXTRACT_JSON" | python3 -c 'import sys,json; print("Error:", json.load(sys.stdin)["error"])' >&2
    exit 1
fi

HTML_FILE="${OUTPUT:-report.html}"
JSON_FILE="${HTML_FILE%.html}.json"
[[ "$JSON_FILE" == "$HTML_FILE" ]] && JSON_FILE="${HTML_FILE}.json"

echo "📊 Generating report..."
echo "$EXTRACT_JSON" | "$DIR/ipa-report.py" --format html > "$HTML_FILE"
echo "$EXTRACT_JSON" | "$DIR/ipa-report.py" --format json > "$JSON_FILE"

echo "✅ Saved: $HTML_FILE  $JSON_FILE"

# Open HTML report in default browser
open "$HTML_FILE" 2>/dev/null || xdg-open "$HTML_FILE" 2>/dev/null || true
