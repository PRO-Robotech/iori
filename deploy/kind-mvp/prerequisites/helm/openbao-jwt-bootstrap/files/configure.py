"""Configure only the pinned Iori JWT profile with a short OpenBao cert login."""

import base64
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import urlsplit


TRUST = Path("/etc/iori-trust")
CLIENT = Path("/etc/iori-client")
DISCOVERY = "https://kaname.prt-kaname.svc.cluster.local:9096/.well-known/oauth-authorization-server"
JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
OPENBAO = "https://openbao.prt-openbao.svc.cluster.local:8200"
CONFIG = "/v1/auth/iori-kind/config"
ROLE = "/v1/auth/iori-kind/role/kaname"
POLICY = "iori-jwt-bootstrap"
MAX_RESPONSE = 256 << 10


class Failure(Exception):
    pass


class Unavailable(Failure):
    pass


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def read_json(path):
    return json.loads(path.read_bytes())


def tls(ca_file):
    trust = ssl.create_default_context(cafile=str(ca_file))
    trust.minimum_version = ssl.TLSVersion.TLSv1_2
    trust.verify_flags |= ssl.VERIFY_X509_STRICT
    return trust


def request(url, trust, *, payload=None, token=None):
    endpoint = urlsplit(url)
    require(endpoint.scheme == "https" and not endpoint.query and not endpoint.fragment, "Invalid HTTPS endpoint")
    client = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, timeout=5, context=trust)
    headers = {"Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["X-Vault-Token"] = token
    try:
        client.request("GET" if payload is None else "POST", endpoint.path,
                       None if payload is None else json.dumps(payload).encode(), headers)
        response = client.getresponse()
        if response.status in (429, 502, 503, 504):
            raise Unavailable("HTTPS endpoint not ready")
        if response.status != 200:
            return response.status, None
        raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE, "HTTPS response exceeds the accepted limit")
        body = json.loads(raw)
        require(isinstance(body, dict), "Expected a JSON object")
        return response.status, body
    except ssl.SSLCertVerificationError as error:
        raise Failure(
            f"HTTPS peer certificate verification failed for {endpoint.hostname}:{endpoint.port}: "
            f"{error.verify_message} (verify code {error.verify_code})"
        ) from None
    except ssl.SSLError:
        raise Failure("HTTPS handshake failed") from None
    except (OSError, http.client.HTTPException):
        raise Unavailable("HTTPS endpoint is temporarily unreachable") from None
    finally:
        client.close()


def successful(status, accepted, operation):
    require(status in accepted, f"{operation} returned HTTP {status}")


def check_coordinate(value):
    if not isinstance(value, str) or len(value) != 43 or "=" in value:
        return False
    raw = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    return len(raw) == 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == value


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


def check_kaname(trust, issuer):
    status, discovery = request(DISCOVERY, trust)
    successful(status, (200,), "Kaname discovery")
    require(discovery.get("issuer") == issuer and
            discovery.get("authorization_endpoint") == f"{issuer}/iam/v1/authorize" and
            discovery.get("token_endpoint") == f"{issuer}/iam/v1/token" and
            "S256" in discovery.get("code_challenge_methods_supported", []), "Kaname discovery does not match the pinned issuer")
    status, body = request(JWKS, trust)
    successful(status, (200,), "Kaname JWKS")
    keys = body.get("keys")
    require(isinstance(keys, list) and 0 < len(keys) <= 32, "Kaname did not publish an ES256 key set")
    kids = set()
    for key in keys:
        require(isinstance(key, dict) and key.get("kty") == "EC" and key.get("crv") == "P-256" and
                key.get("alg") == "ES256" and key.get("use") == "sig" and "d" not in key and
                check_coordinate(key.get("x")) and check_coordinate(key.get("y")),
                "Kaname JWKS contains an incompatible signing key")
        kid = key.get("kid")
        require(isinstance(kid, str) and 0 < len(kid) <= 128 and kid not in kids, "Kaname JWKS has an invalid key ID")
        kids.add(kid)


def wait_for_dependencies(kaname, openbao, issuer):
    end = time.monotonic() + 145
    while time.monotonic() < end:
        try:
            check_kaname(kaname, issuer)
            status, health = request(OPENBAO + "/v1/sys/health", openbao)
            successful(status, (200,), "OpenBao health")
            require(health.get("version") == "2.7.3" and health.get("initialized") is True and
                    health.get("sealed") is False and health.get("standby") is False,
                    "OpenBao health does not match the pinned standalone release")
            return
        except Unavailable:
            time.sleep(2)
    raise Failure("Timed out waiting for the pinned Kaname and OpenBao TLS services")


def read_bao(trust, token, path, *, absent_allowed=False):
    status, body = request(OPENBAO + path, trust, token=token)
    if absent_allowed and status == 404:
        return None
    successful(status, (200,), path)
    data = body.get("data")
    require(isinstance(data, dict), "OpenBao configuration readback is missing data")
    return data


def matches_config(value, sent):
    expected = dict(sent, jwt_supported_algs=["ES256"])
    alternate = ("jwt_validation_pubkeys", "jwks_pairs", "oidc_discovery_url", "oidc_discovery_ca_pem",
                 "oidc_client_id", "provider_config", "override_allowed_server_names")
    return all(value.get(key) == wanted for key, wanted in expected.items()) and not any(value.get(key) for key in alternate)


def matches_role(value, sent):
    expected = dict(sent, bound_audiences=[OPENBAO], token_policies=[], token_ttl=5, token_explicit_max_ttl=5,
                    token_max_ttl=5, token_period=0, clock_skew_leeway=-1, expiration_leeway=-1, not_before_leeway=-1)
    alternate = ("bound_subject", "bound_claims", "claim_mappings", "oauth2_metadata", "token_bound_cidrs")
    return all(value.get(key) == wanted for key, wanted in expected.items()) and not any(value.get(key) for key in alternate)


@contextmanager
def configuration_lease(trust, cert_trust, purpose):
    status, login = request(OPENBAO + "/v1/auth/iori-jwt-bootstrap/login", cert_trust,
                            payload={"name": purpose})
    successful(status, (200,), "OpenBao scoped certificate login")
    auth = login.get("auth", {})
    token = auth.get("client_token", "")
    require(isinstance(token, str) and token, "OpenBao returned no scoped lease")
    try:
        require(auth.get("policies") == [f"{POLICY}-{purpose}"] and 0 < auth.get("lease_duration", 0) <= 60,
                "OpenBao issued an unexpected configuration lease")
        yield token
    finally:
        status, _ = request(OPENBAO + "/v1/auth/token/revoke-self", trust, payload={}, token=token)
        successful(status, (204,), "Revoke the configuration lease")


def configure(trust, cert_trust, config, role):
    with configuration_lease(trust, cert_trust, "read") as reader:
        mount = read_bao(trust, reader, "/v1/sys/mounts/auth/iori-kind")
        mount_config = mount.get("config", {})
        require(mount.get("type") == "jwt" and mount.get("local") is False and bool(mount.get("accessor")) and
                mount_config.get("case_sensitive_alias") is True and
                mount_config.get("token_type") in ("default-service", "service") and
                not mount_config.get("audit_non_hmac_request_keys") and not mount_config.get("audit_non_hmac_response_keys"),
                "Unexpected OpenBao JWT mount")
        existing_config = read_bao(trust, reader, CONFIG, absent_allowed=True)
        existing_role = read_bao(trust, reader, ROLE, absent_allowed=True)
        require(existing_config is None or matches_config(existing_config, config), "OpenBao JWT configuration has drifted")
        require(existing_role is None or matches_role(existing_role, role), "OpenBao JWT role has drifted")
        if existing_config is None or existing_role is None:
            with configuration_lease(trust, cert_trust, "write") as writer:
                if existing_config is None:
                    status, _ = request(OPENBAO + CONFIG, trust, payload=config, token=writer)
                    successful(status, (200, 204), "Write exact OpenBao JWT configuration")
                if existing_role is None:
                    status, _ = request(OPENBAO + ROLE, trust, payload=role, token=writer)
                    successful(status, (200, 204), "Write exact OpenBao JWT role")
        require(matches_config(read_bao(trust, reader, CONFIG), config), "JWT config readback differs")
        require(matches_role(read_bao(trust, reader, ROLE), role), "JWT role readback differs")
    return mount["accessor"]


def main():
    kaname = tls(TRUST / "kaname-ca.crt")
    openbao = tls(TRUST / "openbao-ca.crt")
    cert_trust = tls(TRUST / "openbao-ca.crt")
    cert_trust.load_cert_chain(str(CLIENT / "tls.crt"), str(CLIENT / "tls.key"))
    config = read_json(TRUST / "jwt-config.json")
    role = read_json(TRUST / "jwt-role.json")
    issuer = config.get("bound_issuer")
    require(valid_issuer(issuer) and config == {
        "bound_issuer": issuer, "jwks_url": JWKS, "jwks_ca_pem": (TRUST / "kaname-ca.crt").read_text(),
        "jwt_supported_algs": "ES256", "default_role": ""},
            "Bootstrap input does not match Kaname trust")
    require(role.get("bound_audiences") == OPENBAO and role.get("role_type") == "jwt" and
            role.get("token_ttl") == "5s" and role.get("token_no_default_policy") is True and
            "token_policies" not in role and "policies" not in role, "Bootstrap input has an unexpected JWT role")
    wait_for_dependencies(kaname, openbao, issuer)
    accessor = configure(openbao, cert_trust, config, role)
    print(json.dumps({"authMount": "iori-kind", "role": "kaname", "issuer": issuer, "jwksUrl": JWKS,
                      "algorithm": "ES256", "jwtRoleTTLSeconds": 5, "mountAccessor": accessor,
                      "configurationLeaseRevoked": True}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(str(error))
    except (OSError, TypeError, ValueError, KeyError):
        sys.exit("OpenBao JWT bootstrap could not read or validate its expected inputs")
