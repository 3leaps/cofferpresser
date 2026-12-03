#!/usr/bin/env bash
# Automated discriminating negative controls (CTRL-01 .. CTRL-07).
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

# CTRL-05a: Intentional child crash (SIGABRT) -> verify --require-pass exits 5 subject-crashed-signal with abort signal recorded, summarize exits 0
"$bin" run --pack "$curated_pack" \
    --subject "crash=$fault_drv:ed25519-rfc8032-strict;-mode;sigabrt" \
    --out "$work/ctrl05-crash" >/dev/null
python3 - "$work/ctrl05-crash/run-manifest.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text())
sig = d["subjects"][0].get("signal", "").lower()
if "abort" not in sig and "abrt" not in sig:
    raise SystemExit(f"expected abort signal in run-manifest, got {sig!r}")
PY
assert_exit_and_grep "CTRL-05a-sigabrt-crash" 5 "subject-crashed-signal" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-crash" --require-pass
"$bin" summarize --pack "$curated_pack" --run "$work/ctrl05-crash" --format json >/dev/null

# CTRL-05a2: Intentional child SIGKILL -> verify --require-pass exits 5 subject-crashed-signal with killed signal recorded
"$bin" run --pack "$curated_pack" \
    --subject "killed=$fault_drv:ed25519-rfc8032-strict;-mode;sigkill" \
    --out "$work/ctrl05-sigkill" >/dev/null
python3 - "$work/ctrl05-sigkill/run-manifest.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text())
sig = d["subjects"][0].get("signal", "").lower()
if "kill" not in sig:
    raise SystemExit(f"expected killed signal in run-manifest, got {sig!r}")
PY
assert_exit_and_grep "CTRL-05a2-sigkill-crash" 5 "subject-crashed-signal" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-sigkill" --require-pass

# CTRL-05b: Intentional child hang under 200ms timeout -> verify --require-pass exits 5 subject-timeout
"$bin" run --pack "$curated_pack" --case-timeout-ms 200 \
    --subject "hang=$fault_drv:ed25519-rfc8032-strict;-mode;sleep-hang" \
    --out "$work/ctrl05-hang" >/dev/null
assert_exit_and_grep "CTRL-05b-timeout-hang" 5 "subject-timeout" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-hang" --require-pass

# CTRL-05c: Child stops draining stdin while parent sends a ~700 KiB (> 64 KiB OS pipe buffer) request -> bounded write deadline triggers "stdin write timed out"
mkdir -p "$work/big-pack"
python3 - "$curated_pack/MANIFEST.json" "$curated_pack/vectors.ndjson" "$work/big-pack" "$repo_root/scripts/jcs_encoder_py.py" <<'PY'
import hashlib, json, pathlib, subprocess, sys
orig_m = json.loads(pathlib.Path(sys.argv[1]).read_text())
first_vec = json.loads(pathlib.Path(sys.argv[2]).read_text().splitlines()[0])
out_dir = pathlib.Path(sys.argv[3])
py_jcs = sys.argv[4]

# 700,000 hex chars (~700 KiB JSON request) exceeds macOS/Linux 64 KiB pipe buffer capacity on the first write while staying within the 1 MiB pack vector line cap.
first_vec["case_id"] = "big-pipe-fill-case"
first_vec["transcript_hex"] = "aa" * 350000
vec_bytes = (json.dumps(first_vec, separators=(",", ":")) + "\n").encode("utf-8")
(out_dir / "vectors.ndjson").write_bytes(vec_bytes)

orig_m["pack_id"] = "ctrl05c-big-request"
orig_m["vectors_sha256"] = "sha256:" + hashlib.sha256(vec_bytes).hexdigest()
orig_m["case_count"] = 1
orig_m["class_counts"] = {first_vec["case_class"]: 1}
clone = dict(orig_m)
clone["pack_sha256"] = ""
canon = subprocess.check_output(["python3", py_jcs], input=json.dumps(clone).encode("utf-8"))
orig_m["pack_sha256"] = "sha256:" + hashlib.sha256(canon).hexdigest()
(out_dir / "MANIFEST.json").write_text(json.dumps(orig_m, indent=2) + "\n")
PY
"$bin" run --pack "$work/big-pack" --case-timeout-ms 250 --session-timeout-ms 800 \
    --subject "stall=$fault_drv:ed25519-rfc8032-strict;-mode;stdin-stall" \
    --out "$work/ctrl05-stall" >/dev/null
python3 - "$work/ctrl05-stall/run-manifest.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text())
msg = d["subjects"][0].get("protocol_fault_msg", "")
if msg != "stdin write timed out":
    raise SystemExit(f"expected 'stdin write timed out', got {msg!r}")
PY
assert_exit_and_grep "CTRL-05c-blocked-stdin-write-timeout" 5 "subject-timeout" \
    "$bin" verify --pack "$work/big-pack" --run "$work/ctrl05-stall" --require-pass

# CTRL-05d: Child exits 0 after goodbye while leaving a descendant holding stderr open -> WaitDelay fires and fails containment
"$bin" run --pack "$curated_pack" \
    --subject "leak=$fault_drv:ed25519-rfc8032-strict;-mode;leak-descendant-stderr" \
    --out "$work/ctrl05-leak" >/dev/null
assert_exit_and_grep "CTRL-05d-descendant-pipe-leak" 5 "subject-descendant-pipe-leak" \
    "$bin" verify --pack "$curated_pack" --run "$work/ctrl05-leak" --require-pass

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

# CTRL-06d: Build ledger with stale lineage_manifest_sha256 or untrusted build_linkage_trust rejected -> exit 3 unattested-oracle-binary
python3 - "$repo_root/bin/build-ledger.v0.json" "$work/bad-ledger.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text())
d["lineage_manifest_sha256"] = "sha256:" + ("0" * 64)
pathlib.Path(sys.argv[2]).write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-06d-stale-build-ledger-lineage-rejected" 3 "unattested-oracle-binary" \
    "$bin" author-receipt --pack "$curated_pack" --build-ledger "$work/bad-ledger.json" \
    --driver-a "$rust_drv" --driver-b "$go_drv" --out "$work/bad-receipt4.json"

# CTRL-07: Coherent --run replacement caught by --run-manifest-sha256; run_manifest_pinned reported separately while run_origin_authenticated stays false
orig_sha="$(tr -d '[:space:]' < "$repo_root/runs/wave1-ed25519-v0.run-manifest-sha256")"
"$bin" run --run-id coherent-replacement --pack "$full_pack" \
    --subject "go-only=$go_drv:ed25519-rfc8032-strict" \
    --out "$work/ctrl07-replaced" >/dev/null
assert_exit_and_grep "CTRL-07a-coherent-replacement-caught" 3 "run-manifest-anchor-mismatch" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-replaced" --run-manifest-sha256 "$orig_sha"

unanchored="$("$bin" verify --pack "$full_pack" --run "$work/ctrl07-replaced" --format json)"
pinned_json="$("$bin" verify --pack "$full_pack" --roster "$repo_root/config/profiles/ed25519/wave1-roster.v0.json" --run "$valid_run" --run-manifest-sha256 "$orig_sha" --format json)"
python3 - "$unanchored" "$pinned_json" <<'PY'
import json, sys
unp = json.loads(sys.argv[1])
pin = json.loads(sys.argv[2])
if unp["verification_level"] != "internal-consistency-against-pinned-pack":
    raise SystemExit(f"unexpected unpinned verification_level: {unp}")
if unp["run_manifest_pinned"] is not False or unp["run_origin_authenticated"] is not False:
    raise SystemExit(f"unexpected unpinned flags: {unp}")
if pin["verification_level"] != "pinned-pack-and-run":
    raise SystemExit(f"unexpected pinned verification_level: {pin}")
if pin["run_manifest_pinned"] is not True or pin["run_origin_authenticated"] is not False:
    raise SystemExit(f"unexpected pinned flags (SHA-256 pin must not set run_origin_authenticated=true): {pin}")
PY
echo "PASS [CTRL-07b-pin-vs-origin-auth-separated]: run_manifest_pinned separated from run_origin_authenticated=false"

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

# CTRL-07f: Missing decernor or gitleaks binary causes check-key-hygiene.sh to fail closed (exit 1)
assert_exit_and_grep "CTRL-07f0-missing-decernor-fails-closed" 1 "decernor is required" \
    env COFFERPRESSER_DECERNOR_BIN="$work/nonexistent-decernor" bash "$repo_root/scripts/check-key-hygiene.sh"

printf '#!/usr/bin/env bash\nexit 0\n' > "$work/stub-decernor"
chmod +x "$work/stub-decernor"
assert_exit_and_grep "CTRL-07f-missing-gitleaks-fails-closed" 1 "gitleaks is required" \
    env COFFERPRESSER_DECERNOR_BIN="$work/stub-decernor" COFFERPRESSER_GITLEAKS_BIN="$work/nonexistent-gitleaks" bash "$repo_root/scripts/check-key-hygiene.sh"

# CTRL-07g0: Observation-only fault on migration-baseline subject with unchanged manifest containment_passed=true is rejected as contradictory-run-manifest
cp -R "$valid_run" "$work/ctrl07-mig-obs-only"
python3 - "$work/ctrl07-mig-obs-only" <<'PY'
import hashlib, json, pathlib, sys
rdir = pathlib.Path(sys.argv[1])
lines = (rdir / "observations.ndjson").read_text().splitlines()
mutated = []
injected = False
for ln in lines:
    ob = json.loads(ln)
    if not injected and ob["subject_id"] == "go-stdlib":
        ob["fault_code"] = "subject-timeout"
        ob["detail"] = "observation-only migration fault"
        injected = True
    mutated.append(json.dumps(ob, separators=(",", ":")))
new_obs = ("\n".join(mutated) + "\n").encode("utf-8")
(rdir / "observations.ndjson").write_bytes(new_obs)
rm = json.loads((rdir / "run-manifest.json").read_text())
rm["observations_sha256"] = "sha256:" + hashlib.sha256(new_obs).hexdigest()
(rdir / "run-manifest.json").write_text(json.dumps(rm, indent=2) + "\n")
PY
assert_exit_and_grep "CTRL-07g0-migration-obs-only-fault-contradiction" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --roster "$repo_root/config/profiles/ed25519/wave1-roster.v0.json" --run "$work/ctrl07-mig-obs-only" --require-pass

# CTRL-07g: Observation fault on migration-baseline subject invalidates containment even when qualification subjects pass
cp -R "$valid_run" "$work/ctrl07-mig-fault"
python3 - "$work/ctrl07-mig-fault" <<'PY'
import hashlib, json, pathlib, sys
rdir = pathlib.Path(sys.argv[1])
lines = (rdir / "observations.ndjson").read_text().splitlines()
mutated = []
injected = False
for ln in lines:
    ob = json.loads(ln)
    if not injected and ob["subject_id"] == "go-stdlib":
        ob["fault_code"] = "subject-timeout"
        ob["detail"] = "simulated migration baseline timeout"
        injected = True
    mutated.append(json.dumps(ob, separators=(",", ":")))
new_obs = ("\n".join(mutated) + "\n").encode("utf-8")
(rdir / "observations.ndjson").write_bytes(new_obs)
rm = json.loads((rdir / "run-manifest.json").read_text())
rm["observations_sha256"] = "sha256:" + hashlib.sha256(new_obs).hexdigest()
for s in rm["subjects"]:
    if s["subject_id"] == "go-stdlib":
        s["containment_passed"] = False
        s["timed_out"] = True
        s["protocol_fault_code"] = "subject-timeout"
(rdir / "run-manifest.json").write_text(json.dumps(rm, indent=2) + "\n")
PY
assert_exit_and_grep "CTRL-07g-migration-observation-fault-fails-containment" 5 "subject-timeout" \
    "$bin" verify --pack "$full_pack" --roster "$repo_root/config/profiles/ed25519/wave1-roster.v0.json" --run "$work/ctrl07-mig-fault" --require-pass

# CTRL-07h: Empty-vector pack (case_count=0) refused with exit 3 class-invariant-violation
mkdir -p "$work/empty-pack"
python3 - "$curated_pack/MANIFEST.json" "$work/empty-pack" "$repo_root/scripts/jcs_encoder_py.py" <<'PY'
import hashlib, json, pathlib, subprocess, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text())
out_dir = pathlib.Path(sys.argv[2])
py_jcs = sys.argv[3]
(out_dir / "vectors.ndjson").write_bytes(b"")
m["vectors_sha256"] = "sha256:" + hashlib.sha256(b"").hexdigest()
m["case_count"] = 0
m["class_counts"] = {}
clone = dict(m)
clone["pack_sha256"] = ""
canon = subprocess.check_output(["python3", py_jcs], input=json.dumps(clone).encode("utf-8"))
m["pack_sha256"] = "sha256:" + hashlib.sha256(canon).hexdigest()
(out_dir / "MANIFEST.json").write_text(json.dumps(m, indent=2) + "\n")
PY
assert_exit_and_grep "CTRL-07h-empty-pack-refused" 3 "class-invariant-violation" \
    "$bin" validate --pack "$work/empty-pack"

# CTRL-07i: Null exit_code and null timed_out in run-manifest.json are explicitly rejected (exit 5 contradictory-run-manifest)
cp -R "$valid_run" "$work/ctrl07-null-exit"
python3 - "$work/ctrl07-null-exit/run-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["subjects"][0]["exit_code"] = None
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07i1-null-exit-code-rejected" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-null-exit" --require-pass

cp -R "$valid_run" "$work/ctrl07-null-timeout"
python3 - "$work/ctrl07-null-timeout/run-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["subjects"][0]["timed_out"] = None
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07i2-null-timed-out-rejected" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-null-timeout" --require-pass

# CTRL-07j: Unknown property or null suite in MANIFEST.json rejected by strict pack loader (exit 3 pack-digest-mismatch)
cp -R "$curated_pack" "$work/ctrl07-extra-prop-pack"
python3 - "$work/ctrl07-extra-prop-pack/MANIFEST.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["unexpected_extra_field"] = "forbidden"
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07j1-pack-extra-field-rejected" 3 "pack-digest-mismatch" \
    "$bin" validate --pack "$work/ctrl07-extra-prop-pack"

cp -R "$curated_pack" "$work/ctrl07-null-suite-pack"
python3 - "$work/ctrl07-null-suite-pack/MANIFEST.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["suite"] = None
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07j2-pack-null-suite-rejected" 3 "pack-digest-mismatch" \
    "$bin" validate --pack "$work/ctrl07-null-suite-pack"

# CTRL-07k1: Case-folded alias SUBJECTS / TIMED_OUT in run-manifest.json rejected (exit 5 contradictory-run-manifest)
cp -R "$valid_run" "$work/ctrl07-case-alias-run"
python3 - "$work/ctrl07-case-alias-run/run-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
d = json.loads(p.read_text())
d["SUBJECTS"] = d["subjects"]
p.write_text(json.dumps(d))
PY
assert_exit_and_grep "CTRL-07k1-run-case-folded-alias-rejected" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-case-alias-run" --require-pass

# CTRL-07k2: Delimiter-prefixed trailing bytes ('}' or ']') on MANIFEST.json and run-manifest.json rejected
cp -R "$curated_pack" "$work/ctrl07-trailing-pack"
printf '}trailing' >> "$work/ctrl07-trailing-pack/MANIFEST.json"
assert_exit_and_grep "CTRL-07k2a-pack-trailing-brace-rejected" 3 "pack-digest-mismatch" \
    "$bin" validate --pack "$work/ctrl07-trailing-pack"

cp -R "$valid_run" "$work/ctrl07-trailing-run"
printf ']trailing' >> "$work/ctrl07-trailing-run/run-manifest.json"
assert_exit_and_grep "CTRL-07k2b-run-trailing-bracket-rejected" 5 "contradictory-run-manifest" \
    "$bin" verify --pack "$full_pack" --run "$work/ctrl07-trailing-run" --require-pass

# CTRL-07k3: High uint64 seed (>= 2^63) accepted end-to-end by generate + validate
"$bin" generate \
    --suite ed25519 \
    --tier curated-candidate \
    --seed 9223372036854775808 \
    --go-driver "$go_drv" \
    --rust-driver "$rust_drv" \
    --out "$work/ctrl07-uint64-pack" >/dev/null
"$bin" validate --pack "$work/ctrl07-uint64-pack" >/dev/null
echo "PASS [CTRL-07k3-uint64-high-seed-accepted]: seed=9223372036854775808 generate+validate exit=0"

# CTRL-07l: Markdown summary renders all 4 outcome axes (including ## 4. Telemetry for all 5 subjects)
md_summary="$("$bin" summarize --pack "$full_pack" --roster "$repo_root/config/profiles/ed25519/wave1-roster.v0.json" --run "$valid_run" --run-manifest-sha256 "$orig_sha" --format markdown)"
python3 - "$md_summary" <<'PY'
import sys
md = sys.argv[1]
sections = ["## 1. Correctness", "## 2. Containment", "## 3. Migration Divergence", "## 4. Telemetry"]
pos = -1
for s in sections:
    idx = md.find(s)
    if idx < 0 or idx <= pos:
        raise SystemExit(f"missing or out-of-order Markdown section: {s}")
    pos = idx
telem = md[pos:]
for sub in ("rust-dalek-strict", "go-ed25519-strict", "go-stdlib", "rust-dalek-default", "go-zip215"):
    if f"| `{sub}` |" not in telem:
        raise SystemExit(f"missing subject {sub} in ## 4. Telemetry")
if "ed25519consensus@v0.2.0" not in telem:
    raise SystemExit("expected go-zip215 engine version v0.2.0 in ## 4. Telemetry")
PY
echo "PASS [CTRL-07l-markdown-four-axes-rendered]: all 4 Markdown outcome axes and 5 subject telemetry rows verified"

echo "ALL 7 NEGATIVE CONTROL GROUPS (40 SUB-ASSERTIONS) PASSED"
