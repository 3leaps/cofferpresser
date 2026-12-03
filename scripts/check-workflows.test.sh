#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Negative and positive controls for scripts/check-workflows.py (including YAML quoting,
# flow-mapping, Unicode line breaks, local/mixed-case/dot-path action aliases, block-scalar
# spoofing, string-embedded '}}' secrets expressions, case-insensitive secrets, and |2 blocks).
# shellcheck disable=SC2016
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
py="${PYTHON:-python3}"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# 1. Repository workflows pass.
"$py" -I -B "$root/scripts/check-workflows.py" check "$root" > /dev/null

fresh() {
    rm -rf "$scratch/r"
    mkdir -p "$scratch/r/.github/workflows" "$scratch/r/config/release"
    cat > "$scratch/r/.github/workflows/ci.yml" << 'YML'
name: CI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Check
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "$PR_TITLE"
YML
    "$py" -I -B "$root/scripts/check-workflows.py" record "$scratch/r" > /dev/null
}

refuse_check() {
    local label="$1"
    if "$py" -I -B "$root/scripts/check-workflows.py" check "$scratch/r" > /dev/null 2>&1; then
        echo "check-workflows control failed: $label passed check" >&2
        exit 1
    fi
}

refuse_record() {
    local label="$1"
    if "$py" -I -B "$root/scripts/check-workflows.py" record "$scratch/r" > /dev/null 2>&1; then
        echo "check-workflows control failed: $label passed record" >&2
        exit 1
    fi
}

fresh
"$py" -I -B "$root/scripts/check-workflows.py" check "$scratch/r" > /dev/null

# 2. Tampered workflow without updating workflows.sha256 fails.
fresh
printf '# comment\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_check "digest drift"

# 3. Extra unpinned workflow fails.
fresh
cp "$scratch/r/.github/workflows/ci.yml" "$scratch/r/.github/workflows/extra.yml"
refuse_check "unpinned workflow"

# 4. Write permission, quoted permissions, and Unicode line-break smuggling (U+0085, U+2028, U+2029) fail.
fresh
sed 's/contents: read/contents: write/' "$scratch/r/.github/workflows/ci.yml" > "$scratch/r/.github/workflows/ci.yml.tmp"
mv "$scratch/r/.github/workflows/ci.yml.tmp" "$scratch/r/.github/workflows/ci.yml"
refuse_record "write permission"

fresh
cat >> "$scratch/r/.github/workflows/ci.yml" << 'YML'
  sneaky:
    runs-on: ubuntu-latest
    "permissions":
      "contents": "write"
      "id-token": "write"
    steps:
      - run: echo ok
YML
refuse_record "quoted job permissions"

for u_hex in 0085 2028 2029; do
    fresh
    "$py" -I -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); br=chr(int(sys.argv[2],16)); p.write_text(p.read_text().replace("runs-on: ubuntu-latest", "runs-on: ubuntu-latest # ok" + br + "    permissions:" + br + "      contents: write"), encoding="utf-8")' \
        "$scratch/r/.github/workflows/ci.yml" "$u_hex"
    refuse_record "Unicode line break U+$u_hex comment smuggling"
done

# 5. Unpinned uses, quoted uses, flow-style step, local ./action@40hex, mixed-case Actions/Checkout, and dot-subpath actions/checkout/./ all fail.
fresh
sed 's/@3d3c42e5aac5ba805825da76410c181273ba90b1/@v4/' "$scratch/r/.github/workflows/ci.yml" > "$scratch/r/.github/workflows/ci.yml.tmp"
mv "$scratch/r/.github/workflows/ci.yml.tmp" "$scratch/r/.github/workflows/ci.yml"
refuse_record "unpinned uses"

fresh
printf '      - "uses": actions/checkout@v4\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_record "quoted uses key"

fresh
printf '      - { uses: actions/checkout@v4 }\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_record "flow-style step"

for bad_uses in \
    "./local-action@3d3c42e5aac5ba805825da76410c181273ba90b1" \
    "Actions/Checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" \
    "actions/checkout/./@3d3c42e5aac5ba805825da76410c181273ba90b1" \
    "actions/checkout/.@3d3c42e5aac5ba805825da76410c181273ba90b1"
do
    fresh
    printf '      - name: BadUses\n        uses: %s\n' "$bad_uses" >> "$scratch/r/.github/workflows/ci.yml"
    refuse_record "bad uses '$bad_uses'"
done

# 6. Missing persist-credentials: false OR spoofed inside a block scalar (with.path: |) fails.
fresh
grep -v 'persist-credentials: false' "$scratch/r/.github/workflows/ci.yml" > "$scratch/r/.github/workflows/ci.yml.tmp"
mv "$scratch/r/.github/workflows/ci.yml.tmp" "$scratch/r/.github/workflows/ci.yml"
refuse_record "checkout without persist-credentials: false"

fresh
cat > "$scratch/r/.github/workflows/ci.yml" << 'YML'
name: CI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: |
            persist-credentials: false
YML
refuse_record "persist-credentials spoofed inside block scalar"

# 7. ${{ ... }} inside inline run, quoted "run", double-quoted escaped run, or |2 block scalar fails.
fresh
printf '      - name: Unsafe\n        run: echo "${{ github.ref_name }}"\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_record "expression in inline run"

fresh
printf '      - name: UnsafeQuotedKey\n        "run": "echo ${{ github.ref_name }}"\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_record "expression in quoted run key"

fresh
printf '      - name: UnsafeEscaped\n        run: "echo \\u0024{{ github.ref_name }}"\n' >> "$scratch/r/.github/workflows/ci.yml"
refuse_record "unicode-escaped expression in double-quoted run"

fresh
cat >> "$scratch/r/.github/workflows/ci.yml" << 'YML'
      - name: UnsafeIndentBlock
        run: |2
          echo "${{ github.ref_name }}"
YML
refuse_record "expression in |2 block scalar"

# 8. Secrets variants: lowercase, uppercase, mixed-case, whitespace-bracket, and '}}' string-embedded expressions all fail.
while IFS= read -r sec_expr; do
    [[ -n "$sec_expr" ]] || continue
    fresh
    cat >> "$scratch/r/.github/workflows/ci.yml" << YML
      - name: SecretProbe
        env:
          TOK: ${sec_expr}
        run: true
YML
    refuse_record "secrets expression $sec_expr"
done << 'SECRETS_EOF'
${{ secrets.MY_TOK }}
${{ SECRETS.PROBE }}
${{ SECRETS['PROBE'] }}
${{ toJSON(SeCrEtS) }}
${{ format('}}{0}', toJSON(secrets)) }}
${{ format('}}{0}', secrets ['PROBE']) }}
SECRETS_EOF

# 9. CRLF and CR-only line endings fail both record and check (even when workflows.sha256 matches raw bytes).
for eol_mode in crlf cr; do
    fresh
    "$py" -I -c '
import hashlib, pathlib, sys
wf = pathlib.Path(sys.argv[1]) / ".github/workflows/ci.yml"
pin = pathlib.Path(sys.argv[1]) / "config/release/workflows.sha256"
sep = b"\r\n" if sys.argv[2] == "crlf" else b"\r"
raw = wf.read_bytes().replace(b"\n", sep)
wf.write_bytes(raw)
pin.write_text(f"{hashlib.sha256(raw).hexdigest()}  .github/workflows/ci.yml\n", encoding="utf-8")
' "$scratch/r" "$eol_mode"
    refuse_check "$eol_mode workflow with matching sha256"
    refuse_record "$eol_mode workflow in record"
done

echo "[ok] check-workflows controls: printable-ASCII LF (incl. CRLF/CR), canonical owner/repo@sha, persist-credentials, run expressions, and string-aware case-insensitive secrets verified"
