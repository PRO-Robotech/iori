# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
import binascii
import http.client
import hashlib
import json
from pathlib import Path
import re
import ssl


DISCOVERY_HOST = "kaname.prt-kaname.svc.cluster.local"
DISCOVERY_PATH = "/.well-known/oauth-authorization-server"
JWKS_HOST = "kaname-internal.prt-kaname.svc.cluster.local"
JWKS_PATH = "/.well-known/kaname/jwks.json"
JWKS_URL = f"https://{JWKS_HOST}:9097{JWKS_PATH}"
AUDIENCE = "https://openbao.prt-openbao.svc.cluster.local:8200"
HUMAN_ROLE_PATH = "auth/iori-kind/role/kaname"
VAULT_CLIENT_ID_FILE = Path("/etc/iori-vault-oauth/client-id")
PROFILE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}")
VAULT_CLIENT_ID = re.compile(rb"oic-[0-9a-hjkmnp-tv-z]{17}")
MAX_RESPONSE = 256 << 10


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def decode_object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "JWT profile contains duplicate fields")
            result[key] = value
        return result

    value = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(value, dict), "JWT profile requires a JSON object")
    return value


def valid_issuer(value):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not isinstance(value, str):
        return False
    origin = re.fullmatch(rf"https://({label}(?:\.{label})+)(?::([1-9][0-9]{{0,4}}))?", value)
    if not origin:
        return False
    host, port = origin.groups()
    return (len(host) <= 253 and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", host)
            and (port is None or int(port) <= 65535))


def load_expected(trust_dir, *, client_id_file=None):
    """Load the immutable JWT profile and, for deferred activation, the enrolled client ID."""
    directory = Path(trust_dir)
    config = decode_object((directory / "jwt-config.json").read_bytes())
    role = decode_object((directory / "jwt-role.json").read_bytes())
    workload = decode_object((directory / "jwt-workload-role.json").read_bytes())
    issuer = config.get("bound_issuer")
    require(valid_issuer(issuer) and config == {
        "bound_issuer": issuer, "jwks_url": JWKS_URL, "jwks_ca_pem": (directory / "kaname-ca.crt").read_text(),
        "jwt_supported_algs": "ES256", "default_role": "",
    }, "bootstrap input does not match the pinned Kaname trust")
    base_role = {
        "role_type": "jwt", "user_claim": "sub", "user_claim_json_pointer": False, "groups_claim": "",
        "bound_audiences": AUDIENCE, "token_policies_template_claims": False, "token_no_default_policy": True,
        "token_type": "service", "token_ttl": "5s", "token_explicit_max_ttl": "5s", "token_max_ttl": "5s",
        "token_period": "0s", "clock_skew_leeway": "-1", "expiration_leeway": "-1", "not_before_leeway": "-1",
        "verbose_oidc_logging": False,
    }
    human_path = directory / "jwt-human-token-policies.json"
    human = None
    deferred = False
    want_role = base_role
    if human_path.is_file():
        human = decode_object(human_path.read_bytes())
        installation = human.get("installationId")
        require(isinstance(installation, str) and PROFILE_ID.fullmatch(installation),
                "invalid native OpenBao human policy installation")
        if set(human) == {"installationId", "deferred"} and human["deferred"] is True:
            deferred = True
            path = VAULT_CLIENT_ID_FILE if client_id_file is None else Path(client_id_file)
            try:
                with path.open("rb") as receipt:
                    encoded = receipt.read(22)
            except OSError:
                raise Failure("cannot read the enrolled Kaname Vault client ID") from None
            require(VAULT_CLIENT_ID.fullmatch(encoded), "invalid enrolled Kaname Vault client ID")
            human = {"installationId": installation, "clientId": encoded.decode("ascii")}
        else:
            client = human.get("clientId")
            require(set(human) == {"installationId", "clientId"} and isinstance(client, str) and PROFILE_ID.fullmatch(client),
                    "invalid native OpenBao human policy authority")
        slot = hashlib.sha256(installation.encode()).hexdigest()
        want_role = dict(base_role, bound_claims_type="string",
                         bound_claims={"client_id": human["clientId"], "kaname_principal_type": "user"},
                         token_policies_template_claims=True, token_policies=["iori-human-v1-" + slot + "-{{.sub}}"])
    require(role == (base_role if deferred else want_role) and role.get("token_no_default_policy") is True,
            "bootstrap input has an unexpected OpenBao human JWT role")
    require(workload == dict(base_role, user_claim="kaname_sa_key_id", bound_audiences=AUDIENCE + "/workload",
                            bound_claims_type="string", bound_claims={"kaname_principal_type": "service_account"},
                            token_policies_template_claims=True, token_policies=["iori-workload-v1-{{.kaname_sa_key_id}}"]),
            "bootstrap input has an unexpected OpenBao workload JWT role")
    return {"config": config, "role": want_role, "workload": workload, "humanTokenPolicies": human,
            "humanRoleActivation": deferred}


def verify_human_bootstrap(jwt, projection):
    human = jwt.get("humanTokenPolicies")
    if human is not None:
        require(human["installationId"] == projection.get("installationId")
                and projection.get("closedBootstrap") is True and projection.get("subjects") == {},
                "native OpenBao human policies require the exact closed projection bootstrap")


def verify_local(read, expected, *, defer_human_role=False):
    """Read the native OpenBao configuration while Kaname may still be unavailable."""
    user_accessor = verify_mount(read, "iori-kind", expected["config"])
    if not defer_human_role:
        verify_role(read(HUMAN_ROLE_PATH), "iori-kind", expected["role"])
    workload_accessor = verify_mount(read, "iori-workload", expected["config"])
    verify_role(read("auth/iori-workload/role/kaname"), "iori-workload", expected["workload"])
    require(user_accessor != workload_accessor, "user and workload JWT roles must use separate mounts")
    return user_accessor, workload_accessor


def verify_mount(read, name, expected_config):
    mount = read(f"sys/mounts/auth/{name}")
    settings = mount.get("config", {})
    accessor = mount.get("accessor")
    require(isinstance(accessor, str) and re.fullmatch(r"auth_jwt_[A-Za-z0-9_-]+", accessor) and isinstance(settings, dict)
            and mount.get("type") == "jwt" and mount.get("local") is False
            and settings.get("case_sensitive_alias") is True
            and settings.get("token_type") in ("default-service", "service")
            and not settings.get("audit_non_hmac_request_keys") and not settings.get("audit_non_hmac_response_keys"),
            f"OpenBao JWT mount {name} differs from the prepared profile")
    config = read(f"auth/{name}/config")
    want_config = dict(expected_config, jwt_supported_algs=["ES256"])
    alternate = ("jwt_validation_pubkeys", "jwks_pairs", "oidc_discovery_url", "oidc_discovery_ca_pem",
                 "oidc_client_id", "provider_config", "override_allowed_server_names")
    require(all(config.get(key) == value for key, value in want_config.items())
            and not any(config.get(key) for key in alternate), f"OpenBao JWT configuration {name} differs from the prepared trust")
    return accessor


def verify_role(role, name, expected_role):
    want_role = dict(expected_role, bound_audiences=[expected_role["bound_audiences"]],
                     token_policies=expected_role.get("token_policies", []), token_ttl=5,
                     token_explicit_max_ttl=5, token_max_ttl=5, token_period=0,
                     clock_skew_leeway=-1, expiration_leeway=-1, not_before_leeway=-1)
    alternate = ("bound_subject", "claim_mappings", "oauth2_metadata", "token_bound_cidrs")
    require(all(role.get(key) == value for key, value in want_role.items())
            and not any(role.get(key) for key in alternate)
            and role.get("token_policies_template_claims") is expected_role["token_policies_template_claims"]
            and role.get("token_no_default_policy") is True
            and ("bound_claims" in want_role or not role.get("bound_claims")),
            f"OpenBao JWT role {name}/kaname differs from the prepared role")


def request_json(host, port, path, trust):
    connection = http.client.HTTPSConnection(host, port, context=trust, timeout=5)
    try:
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        require(response.status == 200, f"Kaname {host}:{port} returned HTTP {response.status}")
        raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE and not response.getheader("Content-Encoding"), "invalid Kaname JSON response")
        return decode_object(raw)
    except ssl.SSLCertVerificationError as error:
        raise Failure(f"Kaname certificate verification failed for {host}:{port} (verify code {error.verify_code})") from None
    except (OSError, http.client.HTTPException):
        raise Failure(f"Kaname HTTPS unavailable at {host}:{port}") from None
    finally:
        connection.close()


def check_coordinate(value):
    if not isinstance(value, str) or len(value) != 43 or "=" in value:
        return False
    try:
        raw = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == value


def verify_live(expected):
    """Check the pinned Kaname issuer and ES256 key set after Kaname has started."""
    config = expected["config"]
    trust = ssl.create_default_context(cadata=config["jwks_ca_pem"])
    trust.minimum_version = ssl.TLSVersion.TLSv1_2
    trust.verify_flags |= ssl.VERIFY_X509_STRICT
    issuer = config["bound_issuer"]
    discovery = request_json(DISCOVERY_HOST, 9096, DISCOVERY_PATH, trust)
    require(discovery.get("issuer") == issuer and discovery.get("authorization_endpoint") == f"{issuer}/iam/v1/authorize"
            and discovery.get("token_endpoint") == f"{issuer}/iam/v1/token"
            and "S256" in discovery.get("code_challenge_methods_supported", []), "Kaname discovery differs from the pinned issuer")
    keys = request_json(JWKS_HOST, 9097, JWKS_PATH, trust).get("keys")
    require(isinstance(keys, list) and 0 < len(keys) <= 32, "Kaname did not publish an ES256 key set")
    kids = set()
    for key in keys:
        require(isinstance(key, dict) and key.get("kty") == "EC" and key.get("crv") == "P-256"
                and key.get("alg") == "ES256" and key.get("use") == "sig" and "d" not in key
                and check_coordinate(key.get("x")) and check_coordinate(key.get("y")),
                "Kaname JWKS contains an incompatible signing key")
        kid = key.get("kid")
        require(isinstance(kid, str) and 0 < len(kid) <= 128 and kid not in kids, "Kaname JWKS has an invalid key ID")
        kids.add(kid)
