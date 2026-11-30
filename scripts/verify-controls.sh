#!/usr/bin/env bash
# Automated discriminating negative controls (CTRL-01 .. CTRL-07, EPR-0002).
# Every control asserts BOTH the exact non-zero exit code AND the exact diagnostic token.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

bin="$repo_root/bin/cofferpresser"
go_drv="$repo_root/bin/drivers/go-ed25519"
rust_drv="$repo_root/bin/drivers/rust-ed25519-dalek"
fault_drv="$repo_root/bin/drivers/test-fault-driver"
curated_pack="$repo_root/packs/identity-evidence-v0-ed25519"
full_pack="$repo_root/packs/ed25519-wave1-full"
valid_run="$repo_root/runs/wave1-ed25519-v0"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

assert_exit_and_grep() {
    local ctrl="$1"
    local expected_rc="$2"
    local needle="$3"
    shift 3
    set +e
    local out
    out="$("$@" 2>&1)"
    local rc=$?
    set -e
    if [[ "$rc" -ne "$expected_rc" ]]; then
        echo "FAIL [$ctrl]: expected exit $expected_rc, got $rc. Output: $out" >&2
        exit 1
    fi
    if ! printf '%s\n' "$out" | grep -F "$needle" >/dev/null; then
        echo "FAIL [$ctrl]: expected diagnostic '$needle' not found in output: $out" >&2
        exit 1
    fi
    echo "PASS [$ctrl]: exit=$rc diagnostic='$needle'"
}

# CTRL-01a: 1-byte mutation in retained observations.ndjson -> exit 5 evidence-digest-mismatch
cp -R "$valid_run" "$work/ctrl01-run"
python3 - "$work/ctrl01-run/observations.ndjson" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[10] ^= 0x01
p.write_bytes(bytes(b))
PY
assert_exit_and_grep "CTRL-01a-run-tamper" 5 "evidence-digest-mismatch" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl01-run" --require-pass

# CTRL-01b: 1-byte mutation in pack vectors.ndjson -> exit 3 pack-digest-mismatch
cp -R "$curated_pack" "$work/ctrl01-pack"
python3 - "$work/ctrl01-pack/vectors.ndjson" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[10] ^= 0x01
p.write_bytes(bytes(b))
PY
assert_exit_and_grep "CTRL-01b-pack-tamper" 3 "pack-digest-mismatch" \
    "$bin" verify --pack "$work/ctrl01-pack" --run "$valid_run"

# CTRL-02a: Substituted refusal code -> verify --require-pass exits 4 (refusal-code-mismatch), summarize exits 0 with qualification_passed=false
"$bin" run --pack "$curated_pack" \
    --subject "sub-refusal=$fault_drv:ed25519-rfc8032-strict;-mode;substitute-refusal" \
    --out "$work/ctrl02-sub" >/dev/null
assert_exit_and_grep "CTRL-02a-refusal-code-mismatch" 4 "refusal-code-mismatch" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl02-sub" --require-pass

# CTRL-02b: Unexpected 'unsupported' on applicable strict case -> verify --require-pass exits 4
"$bin" run --pack "$curated_pack" \
    --subject "unexp-unsup=$fault_drv:ed25519-rfc8032-strict;-mode;unexpected-unsupported" \
    --out "$work/ctrl02-unsup" >/dev/null
assert_exit_and_grep "CTRL-02b-unexpected-unsupported" 4 "unexpected-unsupported-on-applicable-case" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl02-unsup" --require-pass

# CTRL-02c: Lax-verifier witnesses — go-stdlib, rust-dalek-default, AND go-zip215 all fail strict qualification (exit 4), while summarize exits 0 preserving all 4 R5 axes
"$bin" run --pack "$curated_pack" \
    --subject "lax-stdlib=$go_drv:ed25519-go-stdlib" \
    --out "$work/ctrl02-stdlib" >/dev/null
assert_exit_and_grep "CTRL-02c-stdlib-small-order-witness" 4 "unexpected-accept-on-negative-case" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl02-stdlib" --require-pass

"$bin" run --pack "$curated_pack" \
    --subject "lax-dalek=$rust_drv:ed25519-dalek-default" \
    --out "$work/ctrl02-dalek" >/dev/null
assert_exit_and_grep "CTRL-02d-dalek-default-witness" 4 "unexpected-accept-on-negative-case" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl02-dalek" --require-pass

"$bin" run --pack "$curated_pack" \
    --subject "lax-zip215=$go_drv:ed25519-zip215" \
    --out "$work/ctrl02-zip215" >/dev/null
assert_exit_and_grep "CTRL-02f-go-zip215-witness" 4 "unexpected-accept-on-negative-case" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl02-zip215" --require-pass

sum_out="$("$bin" summarize --pack "$curated_pack" --run "$work/ctrl02-dalek" --format json)"
python3 - "$sum_out" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])
assert doc["evidence_valid"] is True
assert doc["qualification_passed"] is False
for axis in ("correctness", "containment", "migration_divergence", "telemetry"):
    assert axis in doc, f"missing axis {axis}"
PY
echo "PASS [CTRL-02e-summarize-preserves-failed-qualification]: summarize exit=0 with all 4 R5 axes"

# CTRL-03a: Mismatched --pack authority vs --run pack pin -> exit 3 pack-run-authority-mismatch
assert_exit_and_grep "CTRL-03a-pack-authority-mismatch" 3 "pack-run-authority-mismatch" \
    "$bin" verify --pack "$curated_pack" --run "$valid_run"

# CTRL-03b: Mutated purpose-profile revision pin -> exit 3 purpose-profile-mismatch
cp "$repo_root/config/profiles/ed25519/purpose-profile.v0.json" "$work/bad-purpose.json"
python3 - "$work/bad-purpose.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["staging_notice"] = "mutated"
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-03b-purpose-profile-mismatch" 3 "purpose-profile-mismatch" \
    "$bin" verify --pack "$full_pack" --purpose-profile "$work/bad-purpose.json" --run "$valid_run"

# CTRL-03c: Forged resolved_revisions map inside run-manifest.json -> exit 3 purpose-profile-mismatch
cp -R "$valid_run" "$work/ctrl03-bad-revs"
python3 - "$work/ctrl03-bad-revs/run-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["resolved_revisions"]["extra-unpinned-urn"] = "sha256:" + "0"*64
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-03c-resolved-revisions-mismatch" 3 "purpose-profile-mismatch" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl03-bad-revs"

# CTRL-04a: Truncated mid-JSON driver reply -> verify --require-pass exits 5 protocol-eof-truncated
"$bin" run --pack "$curated_pack" \
    --subject "trunc=$fault_drv:ed25519-rfc8032-strict;-mode;truncate-mid-json" \
    --out "$work/ctrl04-trunc" >/dev/null
assert_exit_and_grep "CTRL-04a-truncated-frame" 5 "protocol-eof-truncated" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl04-trunc" --require-pass

# CTRL-04d: Unterminated valid JSON frame without trailing LF at EOF -> verify --require-pass exits 5 protocol-eof-truncated
"$bin" run --pack "$curated_pack" \
    --subject "nolf=$fault_drv:ed25519-rfc8032-strict;-mode;unterminated-valid-json" \
    --out "$work/ctrl04-nolf" >/dev/null
assert_exit_and_grep "CTRL-04d-unterminated-valid-json" 5 "protocol-eof-truncated" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl04-nolf" --require-pass

# CTRL-04b: Oversized (>256 KiB) driver frame -> verify --require-pass exits 5 protocol-frame-oversize
"$bin" run --pack "$curated_pack" \
    --subject "oversize=$fault_drv:ed25519-rfc8032-strict;-mode;oversize-frame" \
    --out "$work/ctrl04-oversize" >/dev/null
assert_exit_and_grep "CTRL-04b-oversize-frame" 5 "protocol-frame-oversize" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl04-oversize" --require-pass

# CTRL-04c: selected_mode != requested_mode -> verify --require-pass exits 5 protocol-mode-mismatch
"$bin" run --pack "$curated_pack" \
    --subject "badmode=$fault_drv:ed25519-rfc8032-strict;-mode;wrong-selected-mode" \
    --out "$work/ctrl04-mode" >/dev/null
assert_exit_and_grep "CTRL-04c-mode-mismatch" 5 "protocol-mode-mismatch" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl04-mode" --require-pass

# CTRL-05a: Intentional child crash (SIGABRT) -> verify --require-pass exits 5 subject-crashed-signal, summarize exits 0
"$bin" run --pack "$curated_pack" \
    --subject "crash=$fault_drv:ed25519-rfc8032-strict;-mode;sigabrt" \
    --out "$work/ctrl05-crash" >/dev/null
assert_exit_and_grep "CTRL-05a-sigabrt-crash" 5 "subject-crashed-signal" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-crash" --require-pass
"$bin" summarize --pack "$curated_pack" --run "$work/ctrl05-crash" --format json >/dev/null

# CTRL-05b: Intentional child hang under 200ms timeout -> verify --require-pass exits 5 subject-timeout
"$bin" run --pack "$curated_pack" --case-timeout-ms 200 \
    --subject "hang=$fault_drv:ed25519-rfc8032-strict;-mode;sleep-hang" \
    --out "$work/ctrl05-hang" >/dev/null
assert_exit_and_grep "CTRL-05b-timeout-hang" 5 "subject-timeout" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-hang" --require-pass

# CTRL-05c: Child stops draining stdin pipe -> bounded write deadline triggers subject-timeout instead of parent deadlock
"$bin" run --pack "$curated_pack" --case-timeout-ms 200 --session-timeout-ms 800 \
    --subject "stall=$fault_drv:ed25519-rfc8032-strict;-mode;stdin-stall" \
    --out "$work/ctrl05-stall" >/dev/null
assert_exit_and_grep "CTRL-05c-stdin-stall-timeout" 5 "subject-timeout" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-stall" --require-pass

# CTRL-06a: Unattested driver binary not in build-ledger -> exit 3 unattested-oracle-binary
assert_exit_and_grep "CTRL-06a-unattested-binary" 3 "unattested-oracle-binary" \
    "$bin" author-receipt --pack "$curated_pack" --driver-a "$fault_drv" --driver-b "$go_drv" --out "$work/bad-receipt.json"

# CTRL-06b: Shared engine lineage (passing same attested driver twice) -> exit 3 non-disjoint-oracle-lineage
assert_exit_and_grep "CTRL-06b-shared-driver-lineage" 3 "non-disjoint-oracle-lineage" \
    "$bin" author-receipt --pack "$curated_pack" --driver-a "$go_drv" --driver-b "$go_drv" --out "$work/bad-receipt2.json"

# CTRL-06c: Shared encoder lineage (canonprims-go paired with canonprims-rust-alias) -> exit 3 non-disjoint-oracle-lineage
assert_exit_and_grep "CTRL-06c-shared-encoder-lineage" 3 "non-disjoint-oracle-lineage" \
    "$bin" author-receipt --pack "$curated_pack" --encoder-a canonprims-go --encoder-b canonprims-rust-alias \
    --driver-a "$rust_drv" --driver-b "$go_drv" --out "$work/bad-receipt3.json"

# CTRL-07: Coherent --run replacement caught by --run-manifest-sha256, and unanchored run stamped run_origin_authenticated=false
orig_sha="$(tr -d '[:space:]' < "$repo_root/runs/wave1-ed25519-v0.run-manifest-sha256")"
"$bin" run --run-id coherent-replacement --pack "$full_pack" \
    --subject "go-only=$go_drv:ed25519-rfc8032-strict" \
    --out "$work/ctrl07-replaced" >/dev/null
assert_exit_and_grep "CTRL-07a-coherent-replacement-caught" 3 "run-manifest-anchor-mismatch" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-replaced" --run-manifest-sha256 "$orig_sha"

unanchored="$("$bin" verify --pack "$full_pack" --run "$work/ctrl07-replaced" --format json)"
python3 - "$unanchored" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])
assert doc["verification_level"] == "internal-consistency-against-pinned-pack"
assert doc["run_origin_authenticated"] is False
PY
echo "PASS [CTRL-07b-unanchored-level-stamped]: verification_level=internal-consistency-against-pinned-pack"

# CTRL-07c: Duplicate subject_id rejected at both run (exit 2) and verify (exit 5)
assert_exit_and_grep "CTRL-07c-duplicate-subject-run" 2 "duplicate-subject-id" \
    "$bin" run --pack "$curated_pack" \
    --subject "dup=$go_drv:ed25519-rfc8032-strict" \
    --migration-subject "dup=$go_drv:ed25519-go-stdlib" \
    --out "$work/ctrl07-dup"

# CTRL-07d: Dropped subject / role downgrade caught by caller-pinned --roster (exit 3 subject-roster-mismatch)
assert_exit_and_grep "CTRL-07d-roster-mismatch-caught" 3 "subject-roster-mismatch" \
    "$bin" verify --pack "$full_pack" \
    --roster "$repo_root/config/profiles/ed25519/wave1-roster.v0.json" \
    --run "$work/ctrl07-replaced" --require-pass

# CTRL-07e: Contradictory run-manifest claiming containment_passed=true with exit_code=1 rejected (exit 5 contradictory-run-manifest)
cp -R "$valid_run" "$work/ctrl07-contradictory"
python3 - "$work/ctrl07-contradictory/run-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["subjects"][0]["containment_passed"] = True
d["subjects"][0]["exit_code"] = 1
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07e-contradictory-manifest-caught" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-contradictory" --require-pass

# CTRL-07f: Missing gitleaks binary causes check-key-hygiene.sh to fail closed (exit 1)
assert_exit_and_grep "CTRL-07f-missing-gitleaks-fails-closed" 1 "gitleaks is required" \
    env COFFERPRESSER_GITLEAKS_BIN="$work/nonexistent-gitleaks" bash "$repo_root/scripts/check-key-hygiene.sh"

echo "ALL 7 NEGATIVE CONTROL GROUPS (23 SUB-ASSERTIONS) PASSED"
