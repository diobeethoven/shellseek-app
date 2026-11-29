"""
Generates docs/signing/vectors_v2.json from the REAL VM 2 signing module (docs/signing/signing_v2.py,
copied from VM 2) so the expected values come from VM 2's code, not from the PHP port.

Only app.core.config is stubbed (it needs the service settings); pydantic is the real one. Uses the DUMMY and
WRONG secrets of docs/signing/vectors.json, never the real secret.

    python3 docs/signing/generate_vectors_v2.py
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

spec = importlib.util.spec_from_file_location("signing_v2", here / "signing_v2.py")
signing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signing)

v1 = json.loads((here / "vectors.json").read_text())
DUMMY, WRONG, NOW = v1["secret_dummy"], v1["secret_wrong"], v1["now"]
PROFILES = ["standard-2", "standard-1", "custom-demo", "standard-2", "standard-1"]


def sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


vectors = []
for i, vec in enumerate(v1["vectors"]):
    inp = dict(vec["input"])
    profile = PROFILES[i % len(PROFILES)]
    digest = sha(f"policy-file-{vec['name']}")
    canonical = signing.canonical_string_v2(
        inp["request_id"], inp["tool"], inp["action"], inp["target"], inp["parameters"], inp["policy_version"],
        profile, digest, vec["issued_at"], vec["expires_at"])
    token = signing.create_authorization(
        inp["request_id"], inp["tool"], inp["action"], inp["target"], inp["parameters"], inp["policy_version"],
        now=vec["issued_at"], ttl_seconds=vec["expires_at"] - vec["issued_at"], secret=DUMMY,
        profile_id=profile, policy_sha256=digest)
    assert token.auth_version == 2 and token.expires_at == vec["expires_at"]
    vectors.append({"name": vec["name"], "input": inp | {"profile_id": profile, "policy_sha256": digest},
                    "issued_at": vec["issued_at"], "expires_at": vec["expires_at"], "algorithm": "HMAC-SHA256",
                    "auth_version": 2, "canonical": canonical, "signature": token.signature})

base = vectors[0]
b_in = base["input"]


def verify(token: dict, inp: dict, now: int, secret: str) -> bool:
    return signing.verify_authorization(
        token, inp["request_id"], inp["tool"], inp["action"], inp["target"], inp["parameters"], inp["policy_version"],
        now=now, secret=secret, profile_id=inp.get("profile_id"), policy_sha256=inp.get("policy_sha256"))


def tok(vec, **over):
    t = {"issued_at": vec["issued_at"], "expires_at": vec["expires_at"], "algorithm": "HMAC-SHA256",
         "signature": vec["signature"], "auth_version": 2}
    t.update(over)
    return t


v1_vec = v1["vectors"][0]
v1_sig = v1_vec["signature"]
cases = []


def case(name, token, inp, now=NOW, secret="dummy", note=""):
    cases.append({"name": name, "vector": base["name"], "token": token, "input": inp, "now": now, "secret_used": secret,
                  "expected": verify(token, inp, now, DUMMY if secret == "dummy" else WRONG), "note": note})


case("v2_valid", tok(base), b_in)
case("v2_valid_one_second_before_expiry", tok(base), b_in, now=base["expires_at"] - 1)
case("v2_expired_exactly", tok(base), b_in, now=base["expires_at"])
case("v2_tampered_profile_id", tok(base), b_in | {"profile_id": "standard-1"})
case("v2_tampered_policy_sha256", tok(base), b_in | {"policy_sha256": sha("another file")})
case("v2_tampered_target", tok(base), b_in | {"target": "10.99.99.1"})
case("v2_tampered_parameters", tok(base), b_in | {"parameters": ["-sV", "-p", "80"]})
case("v2_tampered_policy_version", tok(base), b_in | {"policy_version": "9.9"})
case("v2_missing_profile_id", tok(base), {k: v for k, v in b_in.items() if k != "profile_id"})
case("v2_missing_policy_sha256", tok(base), {k: v for k, v in b_in.items() if k != "policy_sha256"})
case("v2_wrong_secret", tok(base), b_in, secret="wrong")
case("v2_signature_uppercase", tok(base, signature=base["signature"].upper()), b_in)
case("v2_signature_truncated", tok(base, signature=base["signature"][:63]), b_in)
case("v2_token_carries_a_v1_signature", tok(base, signature=v1_sig), b_in,
     note="auth_version 2 but the signature is the v1 one for the same command")
case("v1_signature_without_auth_version_is_still_valid",
     {"issued_at": v1_vec["issued_at"], "expires_at": v1_vec["expires_at"], "algorithm": "HMAC-SHA256", "signature": v1_sig},
     v1_vec["input"], note="v1 token: no auth_version key")
case("v1_explicit_auth_version_1_is_valid",
     {"issued_at": v1_vec["issued_at"], "expires_at": v1_vec["expires_at"], "algorithm": "HMAC-SHA256", "signature": v1_sig,
      "auth_version": 1}, v1_vec["input"])
case("v1_token_with_the_v2_signature_is_invalid",
     {"issued_at": base["issued_at"], "expires_at": base["expires_at"], "algorithm": "HMAC-SHA256", "signature": base["signature"]},
     b_in, note="no auth_version => verified as v1, so the v2 signature must fail")
case("auth_version_3_is_refused", tok(base, auth_version=3), b_in)
case("auth_version_0_is_refused", tok(base, auth_version=0), b_in)

out = {"note": "Generated from VM 2's real signing module (docs/signing/signing_v2.py) with the DUMMY secret of vectors.json. "
               "Canonical v2: v2|request_id|tool|action|target|parameters|policy_version|profile_id|policy_sha256|issued_at|expires_at, "
               "each field as len:value joined with |.",
       "secret_dummy": DUMMY, "secret_wrong": WRONG, "algorithm": "HMAC-SHA256", "version": "v2",
       "clock_skew_seconds": v1["clock_skew_seconds"], "ttl_seconds": v1["ttl_seconds"], "now": NOW,
       "vectors": vectors, "verify_cases": cases}
(here / "vectors_v2.json").write_text(json.dumps(out, indent=1) + "\n")
print(f"{len(vectors)} vectors, {len(cases)} verify cases, expected true: {sum(c['expected'] for c in cases)}")
