"""
Generates docs/signing/vectors_v3.json (approval authorizations, auth_version 3) from the REAL VM 2 signing
module (docs/signing/signing_v3.py, copied from VM 2), so the expected values come from VM 2's code and not from
the PHP port. Only app.core.config is stubbed; pydantic is the real one. Uses the DUMMY and WRONG secrets of
docs/signing/vectors.json, never the real secret.

    python3 docs/signing/generate_vectors_v3.py
"""
import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path

here = Path(__file__).resolve().parent

config = types.ModuleType("app.core.config")
config.get_settings = lambda: (_ for _ in ()).throw(RuntimeError("settings are not available here"))
for name, mod in (("app", types.ModuleType("app")), ("app.core", types.ModuleType("app.core")), ("app.core.config", config)):
    sys.modules[name] = mod

spec = importlib.util.spec_from_file_location("signing_v3", here / "signing_v3.py")
signing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signing)

v1 = json.loads((here / "vectors.json").read_text())
DUMMY, WRONG, NOW = v1["secret_dummy"], v1["secret_wrong"], v1["now"]
PROFILES = ["standard-2", "standard-1", "custom-demo", "standard-2", "standard-1"]
APPROVER = "laravel-app"


def sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


vectors = []
for i, vec in enumerate(v1["vectors"]):
    inp = dict(vec["input"])
    profile = PROFILES[i % len(PROFILES)]
    digest = sha(f"approval-policy-file-{vec['name']}")
    token = signing.create_approval_authorization(
        inp["request_id"], APPROVER, inp["tool"], inp["action"], inp["target"], inp["parameters"], inp["policy_version"],
        profile, digest, now=vec["issued_at"], ttl_seconds=vec["expires_at"] - vec["issued_at"], secret=DUMMY)
    canonical = signing.canonical_string_v3(
        "approval", inp["request_id"], APPROVER, inp["tool"], inp["action"], inp["target"], inp["parameters"],
        inp["policy_version"], profile, digest, vec["issued_at"], vec["expires_at"])
    assert token.auth_version == 3 and token.kind == "approval" and token.expires_at == vec["expires_at"]
    vectors.append({"name": vec["name"], "input": inp | {"profile_id": profile, "policy_sha256": digest}, "approved_by": APPROVER,
                    "issued_at": vec["issued_at"], "expires_at": vec["expires_at"], "algorithm": "HMAC-SHA256",
                    "auth_version": 3, "kind": "approval", "approval_of": inp["request_id"], "canonical": canonical, "signature": token.signature})

base = vectors[0]
b_in = base["input"]


def tok(vec, **over):
    t = {"issued_at": vec["issued_at"], "expires_at": vec["expires_at"], "algorithm": "HMAC-SHA256", "signature": vec["signature"],
         "auth_version": 3, "kind": "approval", "approval_of": vec["approval_of"], "approved_by": vec["approved_by"]}
    t.update(over)
    return t


def verify(token, inp, now, secret, approval_of=None, approved_by=APPROVER):
    return signing.verify_approval_authorization(
        token, approval_of if approval_of is not None else inp["request_id"], approved_by, inp["tool"], inp["action"], inp["target"],
        inp["parameters"], inp["policy_version"], inp.get("profile_id", ""), inp.get("policy_sha256", ""), now=now, secret=secret)


cases = []


def case(name, token, inp=None, now=NOW, secret="dummy", approval_of=None, approved_by=APPROVER, note=""):
    inp = b_in if inp is None else inp
    cases.append({"name": name, "vector": base["name"], "token": token, "input": inp, "approval_of": approval_of if approval_of is not None else inp["request_id"],
                  "approved_by": approved_by, "now": now, "secret_used": secret, "note": note,
                  "expected": verify(token, inp, now, DUMMY if secret == "dummy" else WRONG, approval_of, approved_by)})


case("v3_valid", tok(base))
case("v3_valid_one_second_before_expiry", tok(base), now=base["expires_at"] - 1)
case("v3_expired_exactly", tok(base), now=base["expires_at"])
case("v3_issued_in_future_beyond_skew", tok(base), now=base["issued_at"] - 10)
case("v3_tampered_tool", tok(base), b_in | {"tool": "whois"})
case("v3_tampered_action", tok(base), b_in | {"action": "port_scan"})
case("v3_tampered_target", tok(base), b_in | {"target": "10.99.99.1"})
case("v3_tampered_parameters", tok(base), b_in | {"parameters": ["-sV"]})
case("v3_tampered_policy_version", tok(base), b_in | {"policy_version": "9.9"})
case("v3_tampered_profile_id", tok(base), b_in | {"profile_id": "standard-1"})
case("v3_tampered_policy_sha256", tok(base), b_in | {"policy_sha256": sha("another file")})
case("v3_wrong_approval_of", tok(base), approval_of="REQ-999")
case("v3_wrong_approved_by", tok(base), approved_by="someone-else")
case("v3_token_approval_of_differs_from_signed", tok(base, approval_of="REQ-999"), note="the token field was changed after signing")
case("v3_wrong_kind", tok(base, kind="allow"))
case("v3_missing_kind", {k: v for k, v in tok(base).items() if k != "kind"})
case("v3_wrong_secret", tok(base), secret="wrong")
case("v3_signature_uppercase", tok(base, signature=base["signature"].upper()))
case("v3_signature_truncated", tok(base, signature=base["signature"][:63]))
case("v3_auth_version_2_with_approval_fields", tok(base, auth_version=2))
case("v3_auth_version_4", tok(base, auth_version=4))
case("v3_expires_extended_without_resign", tok(base, expires_at=base["expires_at"] + 600))

# an ALLOW (v2) signature must never verify as an approval, and an approval must never verify as ALLOW
v2 = json.loads((here / "vectors_v2.json").read_text())
v2vec = v2["vectors"][0]
case("allow_v2_token_is_not_an_approval", {"issued_at": v2vec["issued_at"], "expires_at": v2vec["expires_at"], "algorithm": "HMAC-SHA256",
     "signature": v2vec["signature"], "auth_version": 2}, v2vec["input"])
case("allow_v1_token_is_not_an_approval", {"issued_at": v1["vectors"][0]["issued_at"], "expires_at": v1["vectors"][0]["expires_at"], "algorithm": "HMAC-SHA256",
     "signature": v1["vectors"][0]["signature"]}, v1["vectors"][0]["input"])
as_allow = signing.verify_authorization(tok(base), b_in["request_id"], b_in["tool"], b_in["action"], b_in["target"], b_in["parameters"],
                                        b_in["policy_version"], now=NOW, secret=DUMMY, profile_id=b_in["profile_id"], policy_sha256=b_in["policy_sha256"])
assert as_allow is False

out = {"note": "Generated from VM 2's real signing module (docs/signing/signing_v3.py) with the DUMMY secret of vectors.json. Canonical v3: "
               "v3|kind|approval_of|approved_by|tool|action|target|parameters|policy_version|profile_id|policy_sha256|issued_at|expires_at, each field len:value joined with |.",
       "secret_dummy": DUMMY, "secret_wrong": WRONG, "algorithm": "HMAC-SHA256", "version": "v3", "approved_by": APPROVER,
       "clock_skew_seconds": v1["clock_skew_seconds"], "ttl_seconds": v1["ttl_seconds"], "now": NOW,
       "approval_token_verifies_as_allow": as_allow, "vectors": vectors, "verify_cases": cases}
(here / "vectors_v3.json").write_text(json.dumps(out, indent=1) + "\n")
print(f"{len(vectors)} vectors, {len(cases)} verify cases, expected true: {sum(c['expected'] for c in cases)}, approval token verifies as ALLOW: {as_allow}")
