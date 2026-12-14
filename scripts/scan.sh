#!/usr/bin/env bash
# Run every scanner and save JSON results to docs/scans/<label>/.
# Usage: scripts/scan.sh before|after
set -u
out="docs/scans/${1:?label}"
mkdir -p "$out"
bandit -r app -f json -o "$out/bandit.json" -q || true
pip-audit -r requirements.txt --no-deps --disable-pip -f json -o "$out/pip-audit.json" || true
BC_SKIP_MAPPING=TRUE checkov -d terraform --framework terraform -o json --quiet > "$out/checkov.json" 2>/dev/null || true
echo "scans written to $out"
