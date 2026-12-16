# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl

import verify_jwt_profile
from verify_jwt_profile import Failure

TRUST = Path("/etc/iori-trust")
VERIFIER = Path("/etc/iori-verifier")
OPENBAO = "openbao.prt-openbao.svc.cluster.local"
MOUNT = "iori-projection-cert"
JWT_MOUNT = "iori-kind"
WORKLOAD_POLICY_PATH = "sys/policies/acl/iori-workload-v1-soc*"
HUMAN_IDENTITY_LOOKUP = "identity/lookup/entity"
MAX_RESPONSE = 1 << 20
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ID = r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}"
TOKEN = re.compile(r"[A-Za-z0-9._-]{1,16384}")


def require(condition, message):
    if not condition:
        raise Failure(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "a JSON object has duplicate fields")
        result[key] = value
    return result


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(value, dict), "an API response is not a JSON object")
    return value


def is_uuid(value):
    return isinstance(value, str) and UUID.fullmatch(value) and value != "00000000-0000-0000-0000-000000000000"


def request(host, port, trust, method, path, label, *, headers=None, body=None, server_leaf=None,
            status=200, allow_missing=False):
    connection = http.client.HTTPSConnection(host, port, timeout=4, context=trust)
    try:
        connection.connect()
        if server_leaf is not None:
            require(connection.sock.getpeercert(binary_form=True) == server_leaf, "OpenBao serving certificate changed")
        sent = {"Accept": "application/json", "Cache-Control": "no-store", **(headers or {})}
        if body is not None:
            sent["Content-Type"] = "application/json"
            body = json.dumps(body, separators=(",", ":")).encode()
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        missing = allow_missing and method == "GET" and response.status == 404
        require(response.status == status or missing, f"{label} returned HTTP {response.status}")
        raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE and not response.getheader("Content-Encoding"), f"invalid {label} response")
        if status == 204:
            require(not raw, f"unexpected body on {label}")
            return {}
        require(response.getheader("Content-Type", "").split(";", 1)[0] == "application/json", f"invalid {label} content type")
        decoded = decode(raw)
        if missing:
            require(decoded == {"errors": []}, f"unexpected missing {label} response")
            return None
        return decoded
    finally:
        connection.close()


def der_fields(data):
    position = 0
    while position < len(data):
        start = position
        require(position + 2 <= len(data), "truncated certificate field")
        tag, length = data[position:position + 2]
        position += 2
        if length > 127:
            size = length & 127
            require(0 < size <= 4 and position + size <= len(data), "invalid certificate field length")
            length = int.from_bytes(data[position:position + size], "big")
            position += size
        end = position + length
        require(end <= len(data), "truncated certificate field")
        yield tag, data[position:end], data[start:end]
        position = end


def der_sequence(data):
    container, = der_fields(data)
    require(container[0] == 0x30, "expected a certificate sequence")
    return list(der_fields(container[1]))


def certificate_parts(certificate_der):
    tbs = der_sequence(certificate_der)[0]
    entries = der_sequence(tbs[2])
    if entries[0][0] == 0xa0:
        entries = entries[1:]
    require([item[0] for item in entries[:6]] == [0x02, 0x30, 0x30, 0x30, 0x30, 0x30],
            "invalid certificate subject or public key")
    return entries[4][1], entries[5][2], entries[6:]


def check_leaf(certificate, expected_name):
    subject, spki, trailing = certificate_parts(ssl.PEM_cert_to_DER_cert(certificate))
    common_names = []
    for tag, rdn, _ in der_fields(subject):
        require(tag == 0x31, "invalid certificate subject name")
        for _, _, attribute in der_fields(rdn):
            oid, value = der_sequence(attribute)
            if oid[1] == b"\x55\x04\x03":
                common_names.append(value[1].decode("ascii"))
    require(common_names == [expected_name], "a projection leaf has the wrong common name")

    extensions, = (value for tag, value, _ in trailing if tag == 0xa3)
    by_oid = {}
    for _, _, extension in der_sequence(extensions):
        fields = der_sequence(extension)
        oid, value = fields[0], fields[-1]
        require(oid[0] == 0x06 and value[0] == 0x04 and oid[1] not in by_oid, "invalid certificate extension")
        by_oid[oid[1]] = value[1]
    basic = der_sequence(by_oid[b"\x55\x1d\x13"]) if b"\x55\x1d\x13" in by_oid else []
    if basic:
        require(basic[0][0] == 0x01 and basic[0][1] == b"\x00", "projection credentials must be leaf certificates")
    usage = by_oid.get(b"\x55\x1d\x0f")
    if usage is not None:
        bits, = der_fields(usage)
        require(bits[0] == 0x03 and len(bits[1]) >= 2 and not (bits[1][1] & 0x06),
                "projection credentials cannot sign certificates")
    eku = der_sequence(by_oid[b"\x55\x1d\x25"])
    require(any(tag == 0x06 and value == b"\x2b\x06\x01\x05\x05\x07\x03\x02" for tag, value, _ in eku),
            "projection credentials require client authentication usage")
    return hashlib.sha256(spki).hexdigest()


def verifier_login(server_leaf, expected):
    signed = ssl.create_default_context(cafile=TRUST / "openbao-ca.crt")
    signed.minimum_version = ssl.TLSVersion.TLSv1_3
    signed.load_cert_chain(VERIFIER / "tls.crt", VERIFIER / "tls.key")
    response = request(OPENBAO, 8200, signed, "POST", f"/v1/auth/{MOUNT}/login", "projection verifier login",
                       body={"name": expected["role"]}, server_leaf=server_leaf,
                       headers={"X-Vault-No-Request-Forwarding": "true"})
    auth = response.get("auth")
    require(isinstance(auth, dict) and not response.get("warnings") and not response.get("wrap_info"),
            "invalid projection verifier login")
    info = auth.get("metadata") or {}
    token, ttl = auth.get("client_token"), auth.get("lease_duration")
    require(isinstance(token, str) and TOKEN.fullmatch(token) and type(ttl) is int and 1 <= ttl <= 30
            and auth.get("policies") == [expected["policy"]] and auth.get("token_policies") == [expected["policy"]]
            and auth.get("identity_policies") in (None, []) and is_uuid(auth.get("entity_id"))
            and auth.get("token_type") == "service" and auth.get("num_uses") == 0 and auth.get("orphan") is True
            and not auth.get("mfa_requirement") and info.get("cert_name") == expected["role"]
            and info.get("common_name") == expected["commonName"], "OpenBao issued an unexpected verifier lease")
    return token


def no_memberships(entity):
    return all(entity.get(key) in (None, []) for key in
               ("group_ids", "direct_group_ids", "inherited_group_ids", "merged_entity_ids"))


def check_subject_inventory(expected):
    closed = expected.get("closedBootstrap", False)
    require(type(closed) is bool, "invalid closed projection bootstrap mode")
    if "subjects" in expected:
        subjects = expected["subjects"]
        require(isinstance(subjects, dict) and closed == (not subjects), "invalid projection bootstrap subject inventory")
    else:
        require(not closed, "closed projection bootstrap requires an explicit subject map")

    human_lookup = expected.get("humanIdentityLookup", False)
    require(type(human_lookup) is bool and (not human_lookup or closed), "invalid human projection bootstrap mode")
    closed_policy_paths = {WORKLOAD_POLICY_PATH}
    if human_lookup:
        installation = expected.get("installationId")
        require(isinstance(installation, str) and re.fullmatch(ID, installation), "invalid human projection installation")
        slot = hashlib.sha256(installation.encode("ascii")).hexdigest()
        closed_policy_paths.add(f"sys/policies/acl/iori-human-v1-{slot}-usr*")

    read = {"capabilities": ["read"]}
    profile_paths = {path: read for mount in (JWT_MOUNT, "iori-workload") for path in (
        f"sys/mounts/auth/{mount}", f"auth/{mount}/config", f"auth/{mount}/role/kaname",
    )}
    for workload, pair in expected["workloads"].items():
        require(pair["profileRead"]["paths"] == profile_paths, "expected only exact JWT profile reads")
        metadata = pair["metadata"]["paths"]
        require(isinstance(metadata, dict) and WORKLOAD_POLICY_PATH in metadata, "invalid workload policy metadata scope")
        policy_acl = {"capabilities": ["read", "create", "update"]} if workload == "reconcile" else read
        if closed:
            require(metadata == dict.fromkeys(closed_policy_paths, policy_acl), "invalid closed projection policy ACL")
            continue
        for path, acl in metadata.items():
            if path == WORKLOAD_POLICY_PATH or re.fullmatch(r"sys/policies/acl/iori-prj-v1-[0-9a-f]{64}", path):
                require(acl == policy_acl, "unexpected managed policy ACL capabilities")
            else:
                require(acl == read and re.fullmatch(rf"identity/(entity|entity-alias|group)/id/{UUID.pattern}", path),
                        "expected only exact projection identity reads")


def check_role(read, expected, workload, purpose, accessor):
    name, policy = expected["role"], expected["policy"]
    native = read(f"auth/{MOUNT}/certs/{name}")
    require(ssl.PEM_cert_to_DER_cert(native["certificate"].strip()) == ssl.PEM_cert_to_DER_cert(expected["certificate"])
            and native.get("allowed_common_names") in ([expected["commonName"]], expected["commonName"])
            and native.get("token_policies") == [policy] and native.get("token_no_default_policy") is True
            and native.get("token_type") == "service" and native.get("token_num_uses", 0) == 0
            and native.get("token_ttl") == 30 and native.get("token_max_ttl") == 30
            and native.get("token_explicit_max_ttl") == 30 and native.get("token_period", 0) == 0,
            f"native certificate role differs for {name}")

    rules = read(f"sys/policies/acl/{policy}")
    require(rules.get("name") == policy and decode(rules["policy"]) == {"path": expected["paths"]},
            f"native ACL differs for {name}")

    entity = read(f"identity/entity/name/{name}")
    entity_id = entity.get("id")
    aliases = entity.get("aliases")
    require(is_uuid(entity_id) and entity.get("name") == name and entity.get("disabled") is False
            and entity.get("namespace_id", "root") == "root" and entity.get("policies") in (None, [])
            and no_memberships(entity)
            and entity.get("metadata") == {"iori_workload": workload, "iori_purpose": purpose}
            and isinstance(aliases, list) and len(aliases) == 1, f"native entity differs for {name}")
    alias = aliases[0]
    require(is_uuid(alias.get("id")) and alias.get("name") == expected["commonName"]
            and alias.get("canonical_id") == entity_id and alias.get("mount_accessor") == accessor
            and alias.get("mount_type") == "cert" and alias.get("mount_path") == f"auth/{MOUNT}/"
            and alias.get("local") is False, f"native cert alias differs for {name}")
    return {"role": name, "policy": policy, "entityId": entity_id,
            "certificatePemSha256": hashlib.sha256(expected["certificate"].strip().encode()).hexdigest()}


def human_identity_lookup_rule(jwt_accessor):
    require(isinstance(jwt_accessor, str) and re.fullmatch(r"auth_jwt_[A-Za-z0-9_-]+", jwt_accessor),
            "human Identity lookup requires the authenticated JWT mount accessor")
    return {
        "capabilities": ["update"],
        "required_parameters": ["alias_mount_accessor", "alias_name"],
        "allowed_parameters": {"alias_mount_accessor": [jwt_accessor], "alias_name": ["usr*"]},
    }


def check_subjects(read, expected, accessor):
    installation, digest = expected["installationId"], expected["profileDigest"]
    require(re.fullmatch(ID, installation) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest),
            "invalid native projection subject scope")
    subjects = {}
    seen_ids = set()
    seen_subs = set()
    for subject_id, pin in expected["subjects"].items():
        match = re.fullmatch(rf"(?:user|service_account):({ID})", subject_id)
        require(match and pin["jwtSub"] == match[1] and pin["jwtSub"] not in seen_subs,
                "invalid or duplicate projection JWT subject")
        sub = pin["jwtSub"]
        name = "iori-projection-subject-" + hashlib.sha256(subject_id.encode()).hexdigest()
        policy = "iori-prj-v1-" + hashlib.sha256("\0".join((installation, digest, subject_id)).encode()).hexdigest()
        require(pin["entityName"] == name and pin["policy"] == policy, "unexpected projection subject registration")

        entity = read(f"identity/entity/name/{name}")
        entity_id, aliases = entity.get("id"), entity.get("aliases")
        require(is_uuid(entity_id) and entity_id not in seen_ids and entity.get("name") == name
                and entity.get("disabled") is False and entity.get("namespace_id") == "root"
                and entity.get("metadata") == {"iori_subject_id": subject_id} and entity.get("policies") == [policy]
                and no_memberships(entity) and isinstance(aliases, list) and len(aliases) == 1,
                "unexpected registered projection entity")
        listed, = aliases
        alias_id = listed.get("id")
        require(is_uuid(alias_id) and alias_id not in seen_ids and alias_id != entity_id,
                "unexpected registered projection alias UUID")
        alias = read(f"identity/entity-alias/id/{alias_id}")
        require(all(found.get("id") == alias_id and found.get("name") == sub
                    and found.get("canonical_id") == entity_id and found.get("mount_accessor") == accessor
                    and found.get("mount_type") == "jwt" and found.get("mount_path") == f"auth/{JWT_MOUNT}/"
                    and found.get("local") is False for found in (listed, alias))
                and listed.get("namespace_id") in (None, "", "root") and alias.get("namespace_id") == "root",
                "unexpected registered projection JWT alias")
        rules = read(f"sys/policies/acl/{policy}")
        require(rules.get("name") == policy and decode(rules["policy"]) == {"path": {}}
                and type(rules.get("version")) is int and rules["version"] == 1 and rules.get("cas_required") is True,
                "registered projection subject policy differs from the initial empty CAS policy")
        seen_ids.update((entity_id, alias_id))
        seen_subs.add(sub)
        subjects[subject_id] = {"jwtSub": sub, "policy": policy, "entityId": entity_id, "aliasId": alias_id}
    return subjects, seen_ids


def readback_data(path, result):
    require(not result.get("errors") and not result.get("warnings") and not result.get("auth")
            and not result.get("wrap_info"), "unexpected OpenBao readback envelope")
    data = result.get("data")
    if path.startswith("sys/policies/acl/"):
        if "name" in result or "policy" in result:
            require(data is None and isinstance(result.get("name"), str) and isinstance(result.get("policy"), str),
                    "ambiguous OpenBao policy readback")
            return result
        require("version" not in result and "cas_required" not in result, "ambiguous OpenBao policy readback")
    require(isinstance(data, dict), "missing OpenBao readback data")
    return data


def verify_openbao(expected, trust, server_leaf, spki, jwt_expected=None):
    if jwt_expected is None:
        jwt_expected = verify_jwt_profile.load_expected(TRUST)
    verify_jwt_profile.verify_human_bootstrap(jwt_expected, expected)
    human_lookup = jwt_expected.get("humanTokenPolicies") is not None
    require(expected.get("humanIdentityLookup", False) is human_lookup,
            "OpenBao Human Identity lookup and JWT profile must be enabled together")
    activate_human_role = jwt_expected.get("humanRoleActivation", False)
    require(type(activate_human_role) is bool and expected.get("humanRoleActivation", False) is activate_human_role
            and (not activate_human_role or human_lookup), "OpenBao Human JWT activation and bootstrap must match")
    keys = {spki, check_leaf(expected["verifier"]["certificate"].strip(), expected["verifier"]["commonName"])}
    require(len(keys) == 2, "OpenBao serving and verifier certificate keys must be distinct")
    require(set(expected["workloads"]) == {"proof", "reconcile"}, "missing projection certificate workloads")
    for workload, pair in expected["workloads"].items():
        require(set(pair) == {"metadata", "profileRead"}, "missing projection certificate purposes")
        for purpose, profile in pair.items():
            suffix = "metadata" if purpose == "metadata" else "profile"
            name = f"iori-projection-{workload}-{suffix}"
            require(profile["role"] == profile["commonName"] == profile["policy"] == name, "unexpected projection identity")
            key = check_leaf(profile["certificate"], name)
            require(key not in keys, "projection certificate keys must be distinct")
            keys.add(key)
    check_subject_inventory(expected)

    token = verifier_login(server_leaf, expected["verifier"])
    headers = {"X-Vault-Token": token, "X-Vault-No-Request-Forwarding": "true"}

    def read(path, *, allow_missing=False):
        result = request(OPENBAO, 8200, trust, "GET", f"/v1/{path}", "OpenBao readback",
                         headers=headers, server_leaf=server_leaf, allow_missing=allow_missing)
        return None if result is None else readback_data(path, result)

    try:
        jwt_accessor, workload_accessor = verify_jwt_profile.verify_local(read, jwt_expected, defer_human_role=activate_human_role)
        mount = read(f"sys/mounts/auth/{MOUNT}")
        accessor = mount.get("accessor")
        require(isinstance(accessor, str) and re.fullmatch(r"auth_cert_[a-zA-Z0-9_-]+", accessor)
                and mount.get("type") == "cert" and mount.get("local") is False
                and mount["config"].get("case_sensitive_alias") is True
                and mount["config"].get("token_type") in ("service", "default-service"), "unexpected projection auth mount")
        workloads = {}
        native = {}
        subject_paths = {}
        entities = set()
        if "subjects" in expected:
            subjects, entities = check_subjects(read, expected, jwt_accessor)
            native = {"installationId": expected["installationId"], "profileDigest": expected["profileDigest"],
                      "jwtMountAccessor": jwt_accessor, "jwtWorkloadMountAccessor": workload_accessor,
                      "subjects": subjects}
            for subject in subjects.values():
                subject_paths[f'identity/entity/id/{subject["entityId"]}'] = {"capabilities": ["read"]}
                subject_paths[f'identity/entity-alias/id/{subject["aliasId"]}'] = {"capabilities": ["read"]}
        for workload, pair in expected["workloads"].items():
            roles = {}
            for purpose, profile in pair.items():
                if purpose == "metadata":
                    profile = {**profile, "paths": {**profile["paths"], **subject_paths}}
                elif human_lookup:
                    profile = {**profile, "paths": {
                        **profile["paths"], HUMAN_IDENTITY_LOOKUP: human_identity_lookup_rule(jwt_accessor),
                    }}
                current = check_role(read, profile, workload, purpose, accessor)
                require(current["entityId"] not in entities, "projection roles share an entity")
                entities.add(current["entityId"])
                roles[purpose] = current
            workloads[workload] = roles
        if activate_human_role:
            path = verify_jwt_profile.HUMAN_ROLE_PATH
            role = read(path, allow_missing=True)
            if role is None:
                request(OPENBAO, 8200, trust, "POST", f"/v1/{path}", "OpenBao Human JWT role create",
                        headers=headers, body=jwt_expected["role"], server_leaf=server_leaf, status=204)
                role = read(path)
            verify_jwt_profile.verify_role(role, JWT_MOUNT, jwt_expected["role"])
            native["humanTokenPolicies"] = jwt_expected["humanTokenPolicies"]
        return {"version": 1, "authMount": MOUNT, "serverSpkiSha256": spki, "workloads": workloads, **native}
    finally:
        request(OPENBAO, 8200, trust, "POST", "/v1/auth/token/revoke-self", "revoke projection verifier lease",
                headers=headers, body={}, server_leaf=server_leaf, status=204)
