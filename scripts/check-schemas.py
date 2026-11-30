#!/usr/bin/env python3
"""Recursive Draft 2020-12 subset validator for schemas/cofferpresser/v0/*.schema.json.

Enforces every keyword used in repository schemas (failing closed if an unhandled schema
keyword appears), avoids Python `assert` so `-O` optimization never disables checks, and
runs built-in negative self-tests proving malformed documents are rejected.
"""

import copy
import json
import pathlib
import re
import subprocess
import sys
from typing import Any

repo = pathlib.Path(__file__).resolve().parent.parent
schemas_dir = repo / "schemas/cofferpresser/v0"

SUPPORTED_SCHEMA_KEYWORDS = {
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "const",
    "enum",
    "pattern",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "minProperties",
    "required",
    "properties",
    "additionalProperties",
    "items",
}


class SchemaValidationError(Exception):
    pass


def _matches_type(val: Any, expected_type: str) -> bool:
    if expected_type == "object":
        return isinstance(val, dict)
    if expected_type == "array":
        return isinstance(val, list)
    if expected_type == "string":
        return isinstance(val, str)
    if expected_type == "boolean":
        return isinstance(val, bool)
    if expected_type == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected_type == "number":
        return (isinstance(val, (int, float))) and not isinstance(val, bool)
    if expected_type == "null":
        return val is None
    raise SchemaValidationError(f"unsupported schema type {expected_type!r}")


def validate_node(val: Any, schema: dict[str, Any], path: str) -> None:
    if not isinstance(schema, dict):
        raise SchemaValidationError(f"{path}: schema node must be an object")
    unknown_kw = set(schema.keys()) - SUPPORTED_SCHEMA_KEYWORDS
    if unknown_kw:
        raise SchemaValidationError(f"{path}: unhandled schema keywords {sorted(unknown_kw)}")

    if "type" in schema:
        expected_t = schema["type"]
        if isinstance(expected_t, list):
            if not any(_matches_type(val, t) for t in expected_t):
                raise SchemaValidationError(f"{path}: value {val!r} does not match any type in {expected_t}")
        else:
            if not _matches_type(val, expected_t):
                raise SchemaValidationError(f"{path}: expected type {expected_t}, got {type(val).__name__} ({val!r})")

    if "const" in schema:
        c = schema["const"]
        if type(val) is not type(c) or val != c:
            raise SchemaValidationError(f"{path}: expected const {c!r}, got {val!r}")

    if "enum" in schema:
        allowed = schema["enum"]
        if not any(type(val) is type(item) and val == item for item in allowed):
            raise SchemaValidationError(f"{path}: {val!r} not in enum {allowed}")

    if isinstance(val, str):
        if "minLength" in schema and len(val) < schema["minLength"]:
            raise SchemaValidationError(f"{path}: string length {len(val)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(val) > schema["maxLength"]:
            raise SchemaValidationError(f"{path}: string length {len(val)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], val):
            raise SchemaValidationError(f"{path}: {val!r} fails pattern {schema['pattern']}")

    if (isinstance(val, (int, float))) and not isinstance(val, bool):
        if "minimum" in schema and val < schema["minimum"]:
            raise SchemaValidationError(f"{path}: {val} < minimum {schema['minimum']}")
        if "maximum" in schema and val > schema["maximum"]:
            raise SchemaValidationError(f"{path}: {val} > maximum {schema['maximum']}")

    if isinstance(val, list):
        if "minItems" in schema and len(val) < schema["minItems"]:
            raise SchemaValidationError(f"{path}: array length {len(val)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(val) > schema["maxItems"]:
            raise SchemaValidationError(f"{path}: array length {len(val)} > maxItems {schema['maxItems']}")
        if "items" in schema:
            item_schema = schema["items"]
            for idx, elem in enumerate(val):
                validate_node(elem, item_schema, f"{path}[{idx}]")

    if isinstance(val, dict):
        if "minProperties" in schema and len(val) < schema["minProperties"]:
            raise SchemaValidationError(f"{path}: object property count {len(val)} < minProperties {schema['minProperties']}")
        req = set(schema.get("required", []))
        missing = req - set(val.keys())
        if missing:
            raise SchemaValidationError(f"{path}: missing required fields {sorted(missing)}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for k, v in val.items():
            if k in props:
                validate_node(v, props[k], f"{path}.{k}")
            elif addl is False:
                raise SchemaValidationError(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                validate_node(v, addl, f"{path}.{k}")


def check_against_schema(instance: Any, schema_name: str, label: str) -> None:
    schema = json.loads((schemas_dir / schema_name).read_bytes())
    validate_node(instance, schema, label)


def run_negative_self_tests() -> None:
    pm_valid = json.loads((repo / "packs/identity-evidence-v0-ed25519/MANIFEST.json").read_bytes())
    roster_valid = json.loads((repo / "config/profiles/ed25519/wave1-roster.v0.json").read_bytes())

    bad_cases: list[tuple[str, Any, str]] = []

    c1 = copy.deepcopy(pm_valid)
    c1["case_count"] = 0
    bad_cases.append(("case_count=0", c1, "pack-manifest.v0.schema.json"))

    c2 = copy.deepcopy(pm_valid)
    c2["seed"] = -1
    bad_cases.append(("seed=-1", c2, "pack-manifest.v0.schema.json"))

    c3 = copy.deepcopy(pm_valid)
    c3["seed"] = True
    bad_cases.append(("seed=bool", c3, "pack-manifest.v0.schema.json"))

    c4 = copy.deepcopy(pm_valid)
    c4["pack_sha256"] = 12345
    bad_cases.append(("numeric pack_sha256", c4, "pack-manifest.v0.schema.json"))

    c5 = copy.deepcopy(pm_valid)
    c5["suite"] = None
    bad_cases.append(("null suite", c5, "pack-manifest.v0.schema.json"))

    c6 = copy.deepcopy(pm_valid)
    c6["class_counts"] = []
    bad_cases.append(("array class_counts", c6, "pack-manifest.v0.schema.json"))

    r1 = copy.deepcopy(roster_valid)
    r1["subjects"] = []
    bad_cases.append(("empty roster subjects", r1, "expected-roster.v0.schema.json"))

    r2 = copy.deepcopy(roster_valid)
    r2["subjects"][0]["subject_id"] = ""
    bad_cases.append(("empty roster subject_id", r2, "expected-roster.v0.schema.json"))

    for name, doc, schema_file in bad_cases:
        try:
            check_against_schema(doc, schema_file, f"selftest:{name}")
        except SchemaValidationError:
            continue
        raise SystemExit(f"schema validator self-test FAILED: invalid case {name!r} was accepted")


def main(argv: list[str]) -> int:
    require_cli = "--require-cli" in argv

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
    check_against_schema(
        json.loads((repo / "config/profiles/ed25519/wave1-roster.v0.json").read_bytes()),
        "expected-roster.v0.schema.json",
        "wave1-roster",
    )
    for pack_name in ("identity-evidence-v0-ed25519", "ed25519-wave1-full"):
        pdir = repo / "packs" / pack_name
        check_against_schema(
            json.loads((pdir / "MANIFEST.json").read_bytes()),
            "pack-manifest.v0.schema.json",
            f"{pack_name}/MANIFEST.json",
        )
        check_against_schema(
            json.loads((pdir / "authoring-receipt.v0.json").read_bytes()),
            "authoring-receipt.v0.schema.json",
            f"{pack_name}/authoring-receipt.v0.json",
        )
    run_dir = repo / "runs/wave1-ed25519-v0"
    check_against_schema(
        json.loads((run_dir / "run-manifest.json").read_bytes()),
        "run-manifest.v0.schema.json",
        "runs/wave1-ed25519-v0/run-manifest.json",
    )

    run_negative_self_tests()

    bin_path = repo / "bin/cofferpresser"
    if require_cli and not bin_path.exists():
        raise SystemExit(f"schema error: --require-cli set but {bin_path} does not exist")
    if bin_path.exists():
        run_sha = (repo / "runs/wave1-ed25519-v0.run-manifest-sha256").read_text().strip()
        v_out = subprocess.check_output(
            [
                str(bin_path),
                "verify",
                "--pack",
                str(repo / "packs/ed25519-wave1-full"),
                "--roster",
                str(repo / "config/profiles/ed25519/wave1-roster.v0.json"),
                "--run",
                str(run_dir),
                "--run-manifest-sha256",
                run_sha,
                "--format",
                "json",
            ],
            text=True,
        )
        check_against_schema(json.loads(v_out), "verify-report.v0.schema.json", "verify --format json")
        s_out = subprocess.check_output(
            [
                str(bin_path),
                "summarize",
                "--pack",
                str(repo / "packs/ed25519-wave1-full"),
                "--roster",
                str(repo / "config/profiles/ed25519/wave1-roster.v0.json"),
                "--run",
                str(run_dir),
                "--run-manifest-sha256",
                run_sha,
                "--format",
                "json",
            ],
            text=True,
        )
        check_against_schema(json.loads(s_out), "summarize-report.v0.schema.json", "summarize --format json")
    print("OK: all JSON artifacts, negative schema self-tests, and CLI reporting outputs conform to schemas/cofferpresser/v0/")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except SchemaValidationError as exc:
        print(f"schema error: {exc}", file=sys.stderr)
        raise SystemExit(1)
