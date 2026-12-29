#!/usr/bin/env python3
"""Independent Python interoperability verifier for AI GuardKit Verified Manifests (v1).

Validates canonical JSON serialization, SHA-256 digests (`manifest_digest`,
`observation_digest`, `pay_to_sha256`, `challenge_sha256`, `catalog_sha256`),
and (when installed) JSON Schema Draft 2020-12 and Ed25519 signatures.
Zero network access; uses only Python stdlib by default.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "examples" / "verified-manifest"
SPECS_DIR = ROOT / "specs"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def sha256_prefixed(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj)).hexdigest()


def verify_catalog_sha256(profile: dict[str, Any]) -> bool:
    pairs = sorted(profile["tools_v2"].items())
    payload = {
        "schemaVersion": 2,
        "tools": [[name, val.removeprefix("sha256:")] for name, val in pairs],
    }
    return sha256_prefixed(payload) == profile["catalog_sha256"]


def verify_x402_digests(profile: dict[str, Any]) -> tuple[bool, bool]:
    offers = profile["offers"]
    challenge_ok = sha256_prefixed(offers) == profile["challenge_sha256"]
    pay_map = {
        k: {field: v[field] for field in ("asset", "network", "pay_to")}
        for k, v in offers.items()
    }
    pay_ok = sha256_prefixed(pay_map) == profile["pay_to_sha256"]
    return pay_ok, challenge_ok


def load_optional_verifiers() -> tuple[Any | None, Any | None]:
    validator_cls = None
    ed25519_cls = None
    try:
        from jsonschema import Draft202012Validator  # type: ignore

        validator_cls = Draft202012Validator
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore
            Ed25519PublicKey,
        )

        ed25519_cls = Ed25519PublicKey
    except ImportError:
        pass
    return validator_cls, ed25519_cls


def main() -> int:
    validator_cls, ed25519_cls = load_optional_verifiers()
    jwks = json.loads((SAMPLES_DIR / "jwks.json").read_text(encoding="utf-8"))
    pub_entry = jwks["keys"][0]
    pub_bytes = base64.urlsafe_b64decode(pub_entry["x"] + "==")
    if pub_bytes.hex() != pub_entry["public_hex"]:
        print("FAIL jwks public_hex mismatch")
        return 1

    # Public fixture observer key used in examples/verified-manifest/
    obs_pub_hex = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"

    checks: list[bool] = []

    def check(label: str, ok: bool) -> None:
        print(f"{'PASS' if ok else 'FAIL'} {label}")
        checks.append(bool(ok))

    for path in sorted(SAMPLES_DIR.glob("*.json")):
        if path.name == "jwks.json":
            continue
        env = json.loads(path.read_text(encoding="utf-8"))
        kind = "manifest" if "manifest" in env else "observation"
        schema_name = (
            "publisher-manifest-v1.schema.json"
            if kind == "manifest"
            else "verifier-observation-v1.schema.json"
        )
        prefix = (
            "guardkit/publisher-manifest/v1\n"
            if kind == "manifest"
            else "guardkit/verifier-observation/v1\n"
        )
        body = env[kind]

        if validator_cls is not None:
            schema = json.loads((SPECS_DIR / schema_name).read_text(encoding="utf-8"))
            validator_cls.check_schema(schema)
            errors = list(
                validator_cls(
                    schema, format_checker=validator_cls.FORMAT_CHECKER
                ).iter_errors(env)
            )
            check(f"{path.name}:schema", not errors)
            for err in errors:
                print(f"  {err.json_path}: {err.message}")

        check(
            f"{path.name}:{kind}_digest",
            sha256_prefixed(body) == env[f"{kind}_digest"],
        )

        if ed25519_cls is not None:
            raw_pk = pub_bytes if kind == "manifest" else bytes.fromhex(obs_pub_hex)
            pk = ed25519_cls.from_public_bytes(raw_pk)
            try:
                pk.verify(
                    bytes.fromhex(env["signature"]),
                    prefix.encode("utf-8") + canonical_json(body),
                )
                check(f"{path.name}:signature", True)
            except Exception as exc:
                print(f"  signature error: {exc}")
                check(f"{path.name}:signature", False)

        entries = body.get(
            "endpoints",
            [{"mcp": body.get("observed_mcp"), "x402": body.get("observed_x402")}],
        )
        for idx, ep in enumerate(entries):
            if ep.get("x402"):
                pay_ok, chal_ok = verify_x402_digests(ep["x402"])
                check(f"{path.name}:ep{idx}:pay_to_sha256", pay_ok)
                check(f"{path.name}:ep{idx}:challenge_sha256", chal_ok)
            if ep.get("mcp"):
                check(
                    f"{path.name}:ep{idx}:catalog_sha256",
                    verify_catalog_sha256(ep["mcp"]),
                )

    print(f"RESULT {sum(checks)}/{len(checks)}")
    return 0 if checks and all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
