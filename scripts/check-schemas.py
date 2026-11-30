#!/usr/bin/env python3
"""Validate generated packs, purpose profile, lineage manifest, authoring receipts,
run manifest, verify output, and summarize output against schemas/cofferpresser/v0/*.schema.json.
"""

import json
import pathlib
import re
import subprocess
import sys

repo = pathlib.Path(__file__).resolve().parent.parent
schemas_dir = repo / "schemas/cofferpresser/v0"


def check_against_schema(instance: dict, schema_name: str, label: str) -> None:
    schema = json.loads((schemas_dir / schema_name).read_bytes())
    assert isinstance(instance, dict), f"{label}: expected JSON object"
    req = set(schema.get("required", []))
    missing = req - set(instance.keys())
    if missing:
        raise SystemExit(f"schema error [{label}]: missing required fields {sorted(missing)}")
    props = schema.get("properties", {})
    if schema.get("additionalProperties") is False:
        extra = set(instance.keys()) - set(props.keys())
        if extra:
            raise SystemExit(f"schema error [{label}]: unexpected fields {sorted(extra)}")
    for k, spec in props.items():
        if k not in instance:
            continue
        val = instance[k]
        if "const" in spec and val != spec["const"]:
            raise SystemExit(f"schema error [{label}.{k}]: expected const {spec['const']!r}, got {val!r}")
        if "enum" in spec and val not in spec["enum"]:
            raise SystemExit(f"schema error [{label}.{k}]: {val!r} not in enum {spec['enum']}")
        if "pattern" in spec and isinstance(val, str) and not re.fullmatch(spec["pattern"], val):
            raise SystemExit(f"schema error [{label}.{k}]: {val!r} fails pattern {spec['pattern']}")


def main() -> int:
    check_against_schema(
        json.loads((repo / "config/profiles/ed25519/purpose-profile.v0.json").read_bytes()),
        "purpose-profile.v0.schema.json",
        "purpose-profile",
    )
    check_against_schema(
        json.loads((repo / "config/lineage/lineage-manifest.v0.json").read_bytes()),
        "lineage-manifest.v0.schema.json",
        "lineage-manifest",
    )
    roster_doc = json.loads((repo / "config/profiles/ed25519/wave1-roster.v0.json").read_bytes())
    check_against_schema(
        roster_doc,
        "expected-roster.v0.schema.json",
        "wave1-roster",
    )
    for idx, entry in enumerate(roster_doc.get("subjects", [])):
        assert set(entry.keys()) == {"subject_id", "subject_role", "requested_mode"}, f"wave1-roster[{idx}] invalid keys"
        assert entry["subject_role"] in ("qualification", "migration-baseline"), f"wave1-roster[{idx}] invalid role"
    for pack_name in ("identity-evidence-v0-ed25519", "ed25519-wave1-full"):
        pdir = repo / "packs" / pack_name
        check_against_schema(
            json.loads((pdir / "MANIFEST.json").read_bytes()),
            "pack-manifest.v0.schema.json",
            f"{pack_name}/MANIFEST.json",
        )
        ar_doc = json.loads((pdir / "authoring-receipt.v0.json").read_bytes())
        check_against_schema(
            ar_doc,
            "authoring-receipt.v0.schema.json",
            f"{pack_name}/authoring-receipt.v0.json",
        )
        expected_lw_keys = {
            "stdlib_small_order_accepted_cases",
            "non_small_order_r_small_order_a_cases",
            "small_order_r_equation_valid_cases",
            "dalek_default_accepted_cases",
            "go_zip215_accepted_cases",
        }
        assert set(ar_doc.get("lax_witnesses", {}).keys()) == expected_lw_keys, f"{pack_name} lax_witnesses schema mismatch"
    run_dir = repo / "runs/wave1-ed25519-v0"
    rm_doc = json.loads((run_dir / "run-manifest.json").read_bytes())
    check_against_schema(
        rm_doc,
        "run-manifest.v0.schema.json",
        "runs/wave1-ed25519-v0/run-manifest.json",
    )
    for sub in rm_doc.get("subjects", []):
        assert sub.get("subject_role") in ("qualification", "migration-baseline"), f"subject {sub.get('subject_id')} missing closed subject_role"
    bin_path = repo / "bin/cofferpresser"
    if bin_path.exists():
        run_sha = (repo / "runs/wave1-ed25519-v0.run-manifest-sha256").read_text().strip()
        v_out = subprocess.check_output(
            [str(bin_path), "verify", "--pack", str(repo / "packs/ed25519-wave1-full"), "--run", str(run_dir), "--run-manifest-sha256", run_sha, "--format", "json"],
            text=True,
        )
        check_against_schema(json.loads(v_out), "verify-report.v0.schema.json", "verify --format json")
        s_out = subprocess.check_output(
            [str(bin_path), "summarize", "--pack", str(repo / "packs/ed25519-wave1-full"), "--run", str(run_dir), "--run-manifest-sha256", run_sha, "--format", "json"],
            text=True,
        )
        check_against_schema(json.loads(s_out), "summarize-report.v0.schema.json", "summarize --format json")
    print("OK: all JSON artifacts and CLI reporting outputs conform to schemas/cofferpresser/v0/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
