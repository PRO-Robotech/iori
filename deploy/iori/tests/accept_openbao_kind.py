#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Accept the installed OpenBao Kind profile as a fresh synthetic user.

Run on Linux with Python 3.10+, kubectl, Helm, the installed test mailbox,
and the Iori client from the same unpacked package as the installation.
The browser simulation uses verified HTTPS over local port-forwards.
"""

import argparse
import base64
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import hmac
import html
import http.client
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from urllib import parse, request
from uuid import uuid4


RELEASES = {
    "prt-cert-manager": ("cert-manager",),
    "prt-trust-manager": ("trust-manager",),
    "prt-openbao": ("openbao",),
    "prt-cnpg": ("cnpg",),
    "prt-zot": ("zot",),
    "prt-envoy": ("envoy",),
    "prt-observability": ("iori-observability",),
    "prt-kyverno": ("iori-kyverno",),
    "prt-kaname": ("kaname",),
    "prt-oci-publish": ("application-publisher",),
    "prt-iori": ("iori",),
}


RETIRED_INSTALL_JOBS = (
    "bao-agent-keys", "bao-certificates-verify", "bao-cnpg-profile", "iori-d5-lease-key-initializer",
    "iori-kind-key-projection", "iori-kind-identity", "iori-kind-admission-client", "iori-api-oauth-",
    "openbao-authorization-controller", "iori-launch-publisher",
)
KANAME_NATIVE_DIGEST = "sha256:dc246440f776b47af1e48e4185c613d7963247f09217a9a6a42a6ed434fd2635"
OPENBAO_AGENT_DIGEST = "sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
ALPINE_DIGEST = "sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395"
# The Kind publication and admin commands pin these Kaname subjects and roles.
REGISTRATION_READER = "svadb6b252c4ed0dc58f"
KIND_CONTROLLER = "svaf64f2e840c05dbaf8"
PROJECT_VIEWER = "rol7ad445624b1d0e9a1"
PROJECT_GRANT_ROLES = {
    PROJECT_VIEWER: "iam.project.view",
    "role02c272c55c094e54": "iori.operator",
    "rol862867c9af78ae1ff": "iori.controller",
    "rol125f4a663a1b4206d": "iori.image_user",
    "role154357b4cfd85be9": "iori.image_publisher",
}
APPLICATION_ROLES = set(PROJECT_GRANT_ROLES) - {PROJECT_VIEWER}
WORKLOAD_USE_ROLE = "rol194df6dc521732ed8"
WORKLOAD_GRANT_IDENTITY_FIELDS = ("bindingId", "serviceAccountId", "roleId", "environmentId", "projectId", "target")
KANAME = "https://kaname.prt-kaname.svc.cluster.local:9096"
PORTALS = (
    ("primary", "https://iori-api.prt-iori.svc.cluster.local"),
    ("registration", "https://iori-registration-login.prt-iori.svc.cluster.local"),
    ("vault", "https://iori-vault-portal.prt-iori.svc.cluster.local"),
)
LOGIN_RENEWAL_WINDOW = 35
CALLBACK_PORT = 48123  # The attached console's OAuth callback port is fixed.
CALLBACK_ORIGIN = f"http://127.0.0.1:{CALLBACK_PORT}"

FORWARD_READY = re.compile(rb"(?m)^Forwarding from 127\.0\.0\.1:([0-9]{1,5}) -> [0-9]{1,5}\r?\n")
CONSOLE_PROMPT = re.compile(rb"(?m)^iori> ")
PASSWORD_PROMPT = re.compile(rb"(?m)^Kaname password required on stdin\.\n")
VERIFIED_EMAIL = re.compile(
    rb"(?m)^Kaname registration complete\. Email verified: (iori-[a-f0-9]{32}@kaname-helm\.test)\n"
)
LOGIN_PROMPT = re.compile(
    rb"(?m)^Open (https://\S+)\nConfirm the browser sign-in with code (\S+)\.\n"
)
PUT_PROMPT = re.compile(rb"(?m)^Enter file contents\. Finish with a single dot on its own line\.\n")
ADMIN_CONTEXT_MISSING = (b"no readable Iori context for profile default. Use iori context use --project project/ID "
                         b"--profile default or pass --project to iori get apps\n")
CLI_REPLY_LIMIT = 256 * 1024
HTTP_REPLY_LIMIT = 1024 * 1024
REQUEST_ID_NOTICE = re.compile(rb"Iori request ID [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
COMMAND_NOTICE = re.compile(
    rb"(?:Iori intent file \S+\.intent\.json|Kaname project grant operation iop[a-z0-9]{17}|"
    rb"Kaname workload binding acb[a-z0-9]{17})"
)
WORKER_PROJECT_NAME = "iori-worker-smoke"
WORKER_PROJECT_INTENT = "worker-project.intent.json"
PROJECT_STATUS_NOTICE = re.compile(rb"Check the accepted Kaname operation with iori project status --operation "
                                   rb"(iop[0-9a-hjkmnp-tv-z]{17})")
TEAM_PROJECT_NAME = "shared"
TEAM_PROJECT_INTENT = "team-project.intent.json"
TEAM_VIEWER_ROLE = "rol7ad445624b1d0e9a1"
TEAM_OBSERVER_ROLE = "rol3fefd7d72cd8f3a8b"
TEAM_OPERATOR_ROLE = "role02c272c55c094e54"
TEAM_APP_INTENT = "team-observer-app.intent.json"
APP_REGISTRATION_INTENTS = ("first.intent.json", TEAM_APP_INTENT)
DRAFT_INTENT = "draft.intent.json"
ENV_RESERVATION_INTENTS = ("second.intent.json", DRAFT_INTENT)
TEAM_READ_BUDGET = 45
TEAM_OPERATION_ID = r"iop[0-9a-hjkmnp-tv-z]{17}"
TEAM_ACCOUNT_HIDDEN = b"Account not found in your catalog. Use iori get accounts."
TEAM_PROJECT_HIDDEN = b"Project not found in your catalog. Use iori get projects."
TEAM_GRANT_HIDDEN = b"Kaname denied the request"
TEAM_MEMBER_MISSING = b"Kaname account membership was not found"
TEAM_ACTION_FORBIDDEN = b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)"
TEAM_TOP_HIDDEN_HINT = (b"Check the environment with iori get env ENV_ID and confirm that HTTP metrics "
                        b"are enabled on the installation.")
TEAM_RECOVERABLE_READ = {b"context deadline exceeded", b"Iori request transport is unavailable"}
TEAM_OPERATION_NOTICE = re.compile(
    rb"Check the original operation with iori (account|member) status --operation ("
    + TEAM_OPERATION_ID.encode() + rb") --profile default"
)
TEAM_GRANT_NOTICE = re.compile(
    rb"Kaname operation (" + TEAM_OPERATION_ID.encode() + rb")\. Check iori get grant/(acb[0-9a-hjkmnp-tv-z]{17})"
    rb" --project (prj[0-9a-hjkmnp-tv-z]{17}) --profile default"
)
WORKLOAD_GRANT_FAILURE = re.compile(
    rb"(materialization_pending|workload_grant_activation_timeout|workload_grant_operation_timeout|"
    rb"workload_grant_read_failed) [^\r\n]+"
)
GRANT_FAILURES = {
    b"materialization_pending": "the ACTIVE Kaname binding still has no materializedAt",
    b"workload_grant_activation_timeout": "Kaname did not activate the workload binding in time",
    b"workload_grant_operation_timeout": "the Kaname workload grant operation did not finish in time",
    b"workload_grant_read_failed": "the exact Kaname workload binding could not be read",
}
# The CLI has a 115-second recovery budget. Leave time for preparing a command,
# opening the private journal, and delivering its final console frame.
VAULT_MUTATION_TIMEOUT = 135
VAULT_RECOVERY_UNAVAILABLE = re.compile(
    rb"Iori Vault recovery stopped after ([1-9][0-9]?) request\(s\), "
    rb"(?:another full request does not fit in the remaining time|attempt limit reached|time budget reached)"
    rb": Iori request failed \(HTTP 503, DEPENDENCY_UNAVAILABLE\)"
)
VAULT_RETRY_NOTICE = b"Iori Vault retrying the saved intent"
VAULT_MUTATION_NOTICE = re.compile(COMMAND_NOTICE.pattern + rb"|" + VAULT_RETRY_NOTICE)
READ_RETRY_DELAYS = (2, 5, 10)
CATALOG_OPERATION_ID = re.compile(r"ior[0-9a-hjkmnp-tv-z]{17}")
CATALOG_OPERATION_FIELDS = {"id", "description", "done", "createdAt", "modifiedAt", "createdBy",
                            "principalId", "principalType", "response"}
CATALOG_RECEIPT_FIELDS = {
    "VaultItemMutationReceipt": {"@type", "item", "result", "committedAt"},
    "VaultItemRegistrationReceipt": {"@type", "address", "kind", "itemId", "createOperationId", "kanameSourceVersion",
                                    "committedAt"},
}
CATALOG_ITEM_FIELDS = {"id", "kind", "address", "name", "version", "registration", "createdAt", "updatedAt",
                       "deletedAt", "keys"}
CATALOG_AUDIT_FIELDS = {"eventId", "operationId", "requestId", "eventAt", "subjectId", "clientId", "action",
                        "outcome", "revision", "assignmentGeneration", "address"}
REGISTRATION_BUDGET = 250
REGISTRATION_DELAYS = (2, 5, 10)
WORKLOAD_RECOVERY_NOTICE = re.compile(
    rb"Iori registration stage=workload phase=(recover|verify) http=(0|[1-5][0-9]{2}) retry=false"
)
REGISTRATION_NOTICE = re.compile(
    rb"Iori registration stage=(application|environment|workload) phase=(register|confirm|federate|enroll)-(transport|body|response|journal) "
    rb"http=(0|[1-5][0-9]{2}) retry=(true|false)"
)
WORKLOAD_FEDERATION_FAILURES = {
    b"Iori mutation outcome is unknown": "mutation outcome unknown",
    b"Iori request transport is unavailable": "request transport unavailable",
    b"Iori request canceled": "request canceled",
    b"Iori TLS certificate verification failed": "TLS certificate verification failed",
    b"context canceled": "request canceled",
    b"context deadline exceeded": "request deadline exceeded",
    b"Kaname registration credential verification failed": "Kaname registration credential could not be verified",
    b"Kaname registration client changed": "Kaname registration client changed",
    b"Kaname rejected the request": "Kaname rejected the request",
    b"Kaname rejected the credential": "Kaname authentication rejected",
    b"Kaname denied the request": "Kaname permission denied",
    b"Kaname resource was not found": "Kaname resource not found",
    b"Kaname reported a conflict": "Kaname resource conflict",
    b"Kaname limited the request": "Kaname rate limit reached",
    b"Kaname request failed": "Kaname request failed",
    b"invalid Kaname response": "invalid Kaname response",
    b"Kaname workload service account did not verify": "Kaname workload service account could not be verified",
    b"Kaname service account operation does not match the workload registration":
        "Kaname service account operation could not be verified",
    b"Kaname workload federation operation did not verify": "Kaname federation operation could not be verified",
    b"Kaname workload federation receipt did not verify": "Kaname federation receipt could not be verified",
}
WORKLOAD_FEDERATION_OPERATION_FAILURE = re.compile(
    rb"(?:Kaname rejected the workload (service account) operation|Kaname workload federation operation failed) "
    rb"\(gRPC code ([0-9]|1[0-6])\)"
)
ASSIGNMENT_INTENT = "assignment.intent.json"
SECOND_ASSIGNMENT_INTENT = "assignment-second.intent.json"
DEPLOY_INTENT = "deploy.intent.json"
REPLACE_RECEIPT = "type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt"
ADDRESS_KEYS = ("accountId", "projectId", "applicationId", "environmentId")
TARGET_NOT_FOUND = b"Iori request failed (HTTP 404, TARGET_NOT_FOUND)"
ASSIGNMENT_RESPONSE_NOTICE = re.compile(
    rb"Iori assignment response http=(0|[1-5][0-9]{2}) phase=(transport|body|response|receipt|journal) retry=(true|false)"
)
ASSIGNMENT_RETRY_ERRORS = {
    b"Iori mutation outcome is unknown",
    b"Iori request transport is unavailable",
    b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)",
}
REVISION_MUTATION_BUDGET = 180
REVISION_RETRY_DELAYS = (2, 5, 10, 20)
REVISION_INTENT_PREFIX = b"Iori intent file "
REVISION_INTENT_PATH = re.compile(rb"/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+[A-Za-z0-9_.-]+\.intent\.json")
REVISION_DEPENDENCY_UNAVAILABLE = b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)"
IORI_RATE_LIMITED = b"Iori request failed (HTTP 429, RATE_LIMITED)"
STATUS_TRANSPORT_ERRORS = {
    b"Iori request transport is unavailable",
    b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)",
}
CONSOLE_FAILURES = {
    b"Iori credential verification failed": "console could not verify the active Iori credential",
    b"Iori request failed (HTTP 401, AUTHN_REQUIRED)": "Iori rejected the console authentication",
    b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)": "Iori denied the console action",
    b"Iori request failed (HTTP 404, REVISION_NOT_FOUND)": "Iori could not find the requested revision",
    IORI_RATE_LIMITED: "Iori rate limited the console action",
    b"Iori TLS certificate verification failed": "console could not verify the Iori TLS certificate",
    b"invalid Iori revision status": "Iori returned an invalid revision status to the console",
    b"Iori image publication returned HTTP 503": "image publication dependency unavailable (HTTP 503)",
    b"Iori denied image publication for this Application": "Iori denied image publication",
    b"Iori rejected image publication permanently": "Iori rejected image publication",
    b"Iori returned an invalid image publication response": "invalid image publication receipt",
    b"cannot reach the configured Iori image publication endpoint over HTTPS": "image publication transport unavailable",
}
CATALOG_ACR_REQUIRED = b"Iori request failed (HTTP 401, Unauthenticated)"
CATALOG_ACR_NOTICE = re.compile(
    rb"Use iori auth login --acr ACR with one of these ACR values: [0-9]{1,9}(?:, [0-9]{1,9}){0,7}"
)
CATALOG_FAILURES = {
    b"Iori request failed (HTTP 401, AUTHN_REQUIRED)": "Iori rejected catalog authentication (HTTP 401, AUTHN_REQUIRED)",
    CATALOG_ACR_REQUIRED: "catalog access requires stronger Iori authentication (HTTP 401, Unauthenticated)",
    b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)": "Iori denied catalog access (HTTP 403, FORBIDDEN_ACTION)",
    TARGET_NOT_FOUND: "catalog target was not found (HTTP 404, TARGET_NOT_FOUND)",
    b"Iori request failed (HTTP 409, VAULT_VERSION_CONFLICT)": "catalog item version changed (HTTP 409, VAULT_VERSION_CONFLICT)",
    b"Iori request failed (HTTP 409, NAME_CONFLICT)": "catalog item name is already reserved (HTTP 409, NAME_CONFLICT)",
    b"Iori request failed (HTTP 409, IDEMPOTENCY_CONFLICT)": "catalog intent conflicts with the original request (HTTP 409, IDEMPOTENCY_CONFLICT)",
    IORI_RATE_LIMITED: "catalog request was rate limited (HTTP 429, RATE_LIMITED)",
    b"Iori request failed (HTTP 429, RESOURCE_LIMIT)": "catalog resource limit reached (HTTP 429, RESOURCE_LIMIT)",
    b"Iori credential verification failed": "catalog command could not verify the active Iori credential",
    b"Iori Vault credential verification failed": "catalog command could not verify the active Iori Vault credential",
    b"Iori request transport is unavailable": "catalog request transport is unavailable without a confirmed API response",
    b"Iori request canceled": "catalog request was canceled",
    b"invalid Iori Vault list response": "Iori returned an invalid catalog list response",
    b"invalid Iori Vault item response": "Iori returned an invalid catalog item response",
}
WORKLOAD_BINDING_REVOKED = b"Kaname revoked the exact workload grant"
WORKLOAD_BINDING_WAIT_FAILURES = {
    b"workload commands require the current Iori browser login at ACR 2":
        "workload verification requires Iori sign-in at ACR 2",
    b"Kaname registration credential verification failed": "workload verification failed the Kaname registration credential check",
    b"Kaname rejected the credential": "Kaname rejected the workload verification credential (HTTP 401)",
    b"Kaname no longer reports the exact workload binding as ACTIVE": "the exact Kaname workload binding lost ACTIVE status",
    b"Kaname did not confirm the exact workload binding status": "Kaname returned an invalid workload binding status",
    b"context canceled": "workload grant verification was canceled",
    b"context deadline exceeded": "the workload grant verification deadline expired",
}
WORKLOAD_BINDING_KANAME_FAILURES = {
    b"Kaname denied the request": "Kaname denied the workload verification read (HTTP 403)",
    b"Kaname resource was not found": "Kaname could not find the workload verification resource (HTTP 404)",
    b"Kaname limited the request": "Kaname rate limited the workload verification read (HTTP 429)",
    b"Kaname request failed": "the Kaname workload verification request failed",
    b"invalid Kaname response": "Kaname returned an invalid workload verification response",
    b"Iori request transport is unavailable": "the workload verification read transport was unavailable",
    b"Kaname binding does not match this user's exact workload grant": "Kaname returned a binding that differs from the workload grant",
}
WORKLOAD_BINDING_FAILURES = {
    **CONSOLE_FAILURES,
    **WORKLOAD_BINDING_WAIT_FAILURES,
    **WORKLOAD_BINDING_KANAME_FAILURES,
    REVISION_DEPENDENCY_UNAVAILABLE: "Iori dependency unavailable during workload grant verification (HTTP 503)",
    TARGET_NOT_FOUND: "Iori could not find the workload verification target (HTTP 404)",
    b"Iori request canceled": "the workload verification read was canceled",
    b"workload commands require the current Kaname registration login at ACR 2":
        "workload verification requires Kaname sign-in at ACR 2",
    b"the Application intent does not match the current Iori workload enrollment":
        "the Application intent differs from the current workload enrollment",
    b"Iori workload enrollment receipt does not match this Application and user":
        "Iori workload enrollment receipt refers to a different Application or user",
    b"invalid current Iori workload enrollment response": "Iori returned an invalid current workload enrollment",
    b"Kaname workload enrollment evidence did not verify": "Kaname workload enrollment verification failed",
    b"the Environment is outside this confirmed Application": "the workload Environment is outside the confirmed Application",
    b"the registered Vault item must belong to the selected Environment":
        "the registered Vault item differs from the expected target or Environment",
}
SPEC_VALIDATION_FAILURES = {
    **CONSOLE_FAILURES,
    b"Iori Vault credential verification failed": "console could not verify the active Iori Vault credential",
    b"Iori request failed (HTTP 400, SPEC_INVALID)": "Iori rejected the specification (HTTP 400)",
    b"Iori request failed (HTTP 400, REFERENCE_UNAVAILABLE_TO_TARGET)": "Iori rejected a binding (HTTP 400)",
    TARGET_NOT_FOUND: "Iori could not find the target (HTTP 404)",
    b"Iori request transport is unavailable": "spec validation transport was unavailable",
    b"Iori request canceled": "spec validation request was canceled",
}
REVISION_FAILURES = {
    **CONSOLE_FAILURES,
    b"Iori Vault credential verification failed": "console could not verify the active Iori Vault credential",
    b"Iori request failed (HTTP 400, INVALID_PRECONDITION)": "Iori rejected an invalid revision write precondition (HTTP 400)",
    b"Iori request failed (HTTP 400, SPEC_INVALID)": "Iori rejected the revision specification (HTTP 400)",
    b"Iori request failed (HTTP 400, REFERENCE_UNAVAILABLE_TO_TARGET)": "Iori rejected an unavailable revision binding (HTTP 400)",
    TARGET_NOT_FOUND: "Iori could not find the revision write target (HTTP 404)",
    b"Iori request failed (HTTP 409, IDEMPOTENCY_CONFLICT)": "Iori rejected the original revision idempotency key (HTTP 409)",
    b"Iori request failed (HTTP 409, SPEC_CONFLICT)": "Iori rejected the original revision write precondition (HTTP 409)",
    b"Iori intent has a recorded terminal conflict (IDEMPOTENCY_CONFLICT)": "the saved revision intent has an idempotency conflict",
    b"Iori intent has a recorded terminal conflict (SPEC_CONFLICT)": "the saved revision intent has a write precondition conflict",
    b"Iori intent origin or Kaname identity does not match": "the saved revision intent has a different origin or identity",
    b"Iori intent target or stable request body does not match": "the saved revision intent has a different target or request body",
    b"cannot reconstruct the original Iori declaration": "the original revision declaration could not be reconstructed",
    b"Iori intent file does not exist": "the saved revision intent is missing",
    b"Iori intent file already exists. Use resume or a new path": "the revision intent filename was already in use",
    b"invalid or unsupported Iori intent record": "the revision intent was invalid or unsupported",
    b"Iori intent needs a private regular file in a protected directory": "the revision intent file was unsafe",
    b"cannot access or durably update the Iori intent file": "Iori could not durably access or update the revision intent",
    b"attached console intent refers outside the current session": "the revision intent source was outside the console session",
    b"The attached console uses files in the current session only.": "the revision intent file was outside the console session",
    b"Iori mutation outcome is unknown": "Iori did not confirm the outcome of the revision write",
    b"Iori request transport is unavailable": "the Iori revision write transport was unavailable",
    b"Iori request canceled": "the Iori revision write request was canceled",
}
WAITING_STATES = {
    "unassigned", "handoff", "fence_plan_changed", "waiting_first_report", "first_report_overdue",
    "reconciling", "partial", "stale",
}

REPLAY_RESULTS = {"wait", "ready", "attempt_failed", "superseded"}
REPLAY_STATES = WAITING_STATES | {"spec_absent", "ready", "needs_intervention", "superseded"}
JOB_APPLY_STAGE = re.compile(
    rb"First deployment stopped while (preparing the deployment|reserving the environment|checking the environment grants|"
    rb"confirming the registration|checking the environment declaration|checking for an existing controller assignment before saving the Job|"
    rb"validating the declaration in the new environment|saving revision 1|reporting the saved Job|requesting the first controller assignment for the saved Job|"
    rb"checking the first revision status|waiting for revision readiness)\."
)
JOB_APPLY_INTENT = re.compile(
    rb"Iori intent file /(?:[a-zA-Z0-9_.-]+/)+apply-[a-f0-9]{64}"
    rb"(?P<declaration>-[a-f0-9]{64})?-(?P<kind>environment|revision|assignment)\.json"
)
JOB_APPLY_NOTICE = re.compile(
    rb"(?:Iori reservation operation ior[0-9a-hjkmnp-tv-z]{17}|"
    rb"Submitting grant step iori\.(?:operator/usr|controller/sva)[0-9a-hjkmnp-tv-z]{17} for Project prj[0-9a-hjkmnp-tv-z]{17}|"
    rb"Kaname project grant operation iop[0-9a-hjkmnp-tv-z]{17}|"
    rb"Check iori\.(?:operator|controller) with get grant/acb[0-9a-hjkmnp-tv-z]{17} --project prj[0-9a-hjkmnp-tv-z]{17}|"
    rb"Iori is about to send the write\. Save this operation ID to check the outcome after reconnecting as the same user\.|"
    rb"A missing operation leaves the outcome unknown while the request may still be running\.|"
    rb"If the console disconnects, sign in again as the same user and run these commands\.|"
    rb"  operation get --id ior[0-9a-hjkmnp-tv-z]{17}|  status --env ien-[0-9a-hjkmnp-tv-z]{17} --revision 1)"
)


class AcceptanceFailure(Exception):
    """A diagnostic safe to show without exposing input or responses."""


class StatusUnavailable(AcceptanceFailure):
    """The console completed a read with an established transient error."""


class StatusRateLimited(AcceptanceFailure):
    """The console completed a status read with HTTP 429."""


class SpecValidationUnavailable(AcceptanceFailure):
    """A complete dependency failure for the read-only ValidateSpec command."""


class WorkloadGrantRevoked(AcceptanceFailure):
    """The exact Kaname binding GET refused confirmation because the grant was revoked."""


class AssignmentUnavailable(AcceptanceFailure):
    """A saved assignment can be replayed after a classified temporary failure."""


class ConfirmationUnavailable(AcceptanceFailure):
    """An interrupted registration has one exact, locally saved reservation."""


class ChildRegistrationServerError(ConfirmationUnavailable):
    """A Kaname 500 permits a single diagnostic replay of the original child."""


class RevisionUnavailable(AcceptanceFailure):
    """A complete Iori dependency failure with a confirmed revision intent."""

    def __init__(self, intent_path):
        super().__init__("Iori revision write dependency unavailable (HTTP 503)")
        self.intent_path = intent_path


def revision_reply_lines(body, expected_intent):
    frame_error = "unrecognized or incomplete Iori revision write console reply"
    require(body.endswith(b"\n"), frame_error)
    lines = body[:-1].split(b"\n")
    path = None
    resuming = expected_intent.startswith("/")
    if lines[0].startswith(REVISION_INTENT_PREFIX):
        path = lines.pop(0)[len(REVISION_INTENT_PREFIX):]
        # The CLI reports the resolved journal path only once it applies the stored request.
        match = path if resuming else path.rsplit(b"/", 1)[-1]
        require(REVISION_INTENT_PATH.fullmatch(path) and match == expected_intent.encode(),
                "Iori revision write reported a different or invalid intent path")
    if len(lines) == 1 or (len(lines) == 2 and REQUEST_ID_NOTICE.fullmatch(lines[1])):
        failure = lines[0]
        if failure == REVISION_DEPENDENCY_UNAVAILABLE:
            require(path is not None, "Iori revision write dependency unavailable without a saved intent notice (HTTP 503)")
            raise RevisionUnavailable(path.decode("ascii"))
        if failure == IORI_RATE_LIMITED:
            if path is not None:
                stage = "after the saved intent notice"
            elif resuming:
                stage = "during resume without a new intent notice"
            else:
                stage = "before the saved intent notice"
            raise AcceptanceFailure(f"Iori rate limited the revision request {stage} (HTTP 429)")
        if failure in REVISION_FAILURES:
            raise AcceptanceFailure(REVISION_FAILURES[failure])
    require(len(lines) == 1 and lines[0].startswith(b"{") and lines[0].endswith(b"}"), frame_error)
    # A resume may read the saved operation instead of issuing ReplaceSpec.
    require(path is not None or resuming, "Iori revision write did not report the saved intent")
    return lines


class CatalogUnavailable(AcceptanceFailure):
    """A complete HTTP 503 DEPENDENCY_UNAVAILABLE response to a catalog command."""

    def __init__(self, intent_path=None):
        super().__init__("catalog dependency unavailable (HTTP 503)")
        self.intent_path = intent_path


def catalog_reply_lines(body, delete_intent):
    require(body.endswith(b"\n"), "incomplete catalog console reply")
    lines = body[:-1].split(b"\n")
    path = None
    resuming = delete_intent is not None and delete_intent.startswith("/")
    if delete_intent is not None and lines[0].startswith(REVISION_INTENT_PREFIX):
        path = lines.pop(0)[len(REVISION_INTENT_PREFIX):]
        match = path if resuming else path.rsplit(b"/", 1)[-1]
        require(REVISION_INTENT_PATH.fullmatch(path) and match == delete_intent.encode(),
                "catalog deletion reported a different or invalid intent")
        if lines[:1] == [VAULT_RETRY_NOTICE]:
            lines.pop(0)
    reply = lines[:-1] if lines and REQUEST_ID_NOTICE.fullmatch(lines[-1]) else lines
    if len(reply) == 1 and (reply[0] == REVISION_DEPENDENCY_UNAVAILABLE or
                           (delete_intent is not None and VAULT_RECOVERY_UNAVAILABLE.fullmatch(reply[0]))):
        require(delete_intent is None or path is not None, "catalog deletion dependency unavailable without its saved intent")
        raise CatalogUnavailable(path.decode("ascii") if path is not None else None)
    acr_challenge = (len(lines) in (2, 3) and lines[0] == CATALOG_ACR_REQUIRED
                     and CATALOG_ACR_NOTICE.fullmatch(lines[-1])
                     and (len(lines) == 2 or REQUEST_ID_NOTICE.fullmatch(lines[1])))
    if len(reply) == 1 or acr_challenge:
        diagnosis = CATALOG_FAILURES.get(lines[0])
        if diagnosis:
            raise AcceptanceFailure(diagnosis)
    if delete_intent is not None and len(lines) == 1 and lines[0].startswith(b"{"):
        # Resume can read an already saved result without another intent notice.
        require(path is not None or resuming, "catalog deletion did not report its saved intent")
    return lines


def workload_binding_reply_lines(body, binding_id):
    require(body.endswith(b"\n") and b"\r" not in body, "incomplete workload binding read reply")
    lines = body[:-1].split(b"\n")
    diagnosis = None
    if len(lines) == 1:
        if lines[0].startswith(b"{") and lines[0].endswith(b"}"):
            return lines
        diagnosis = WORKLOAD_BINDING_FAILURES.get(lines[0])
    elif len(lines) == 2 and lines[0].startswith(b"PostgreSQL registration version is unavailable. "):
        # The diagnostic from Kaname can include private details. Never echo it.
        result = console_json_object(lines[1])
        target = result.get("target")
        if (result.get("bindingId") == binding_id and result.get("status") == "ACTIVE"
                and result.get("databaseVersionStatus") == "unavailable" and "databaseVersion" not in result
                and isinstance(target, dict) and target.get("type") == "iori.database"
                and catalog_id(target.get("id"), r"db-[0-9a-f]{64}")):
            diagnosis = "Kaname confirmed the database grant but could not verify the registration version"
    # The exact read reports the binding ID only on failure during the Kaname check.
    elif len(lines) == 2 and lines[0] == b"Kaname workload binding " + binding_id.encode():
        failure = lines[1]
        if failure == WORKLOAD_BINDING_REVOKED:
            raise WorkloadGrantRevoked("the exact Kaname workload grant was revoked")
        prefix = b"workload_grant_read_failed during the exact binding GET. "
        grant_error = WORKLOAD_GRANT_FAILURE.fullmatch(failure)
        if failure.startswith(prefix):
            diagnosis = WORKLOAD_BINDING_KANAME_FAILURES.get(
                failure[len(prefix):], GRANT_FAILURES[b"workload_grant_read_failed"],
            )
        elif grant_error and grant_error[1] != b"workload_grant_operation_timeout":
            diagnosis = GRANT_FAILURES[grant_error[1]]
        else:
            diagnosis = WORKLOAD_BINDING_WAIT_FAILURES.get(failure)
    raise AcceptanceFailure(diagnosis or "unrecognized workload binding read reply")


def catalog_id(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def catalog_operation(result, response_type):
    op = result.get("operation")
    require(set(result) == {"operation"} and isinstance(op, dict) and op.get("done") is True
            and set(op) <= CATALOG_OPERATION_FIELDS and catalog_id(op.get("id"), CATALOG_OPERATION_ID)
            and op.get("principalType") == "user" and catalog_id(op.get("principalId"), r"usr[0-9a-hjkmnp-tv-z]{17}")
            and op.get("principalId") == op.get("createdBy"), "invalid catalog operation")
    response = op.get("response")
    require(isinstance(response, dict) and set(response) <= CATALOG_RECEIPT_FIELDS[response_type]
            and response.get("@type") == "type.googleapis.com/kacho.cloud.iori.v1." + response_type,
            "invalid catalog operation receipt")
    return op


def check_catalog_item(item, address, kind, key, item_id, version, registration, *, deleted=False, name=None):
    deleted_at = item.get("deletedAt") if isinstance(item, dict) else None
    require(isinstance(item, dict) and set(item) <= CATALOG_ITEM_FIELDS
            and item.get("address") == address and item.get("kind") == kind
            and item.get("name") == (name if name is not None else "smoke-" + kind)
            and item.get("id") == item_id and item.get("version") == version and item.get("keys") == [key]
            and item.get("registration") == registration
            and ((isinstance(deleted_at, str) and deleted_at) if deleted else "deletedAt" not in item),
            "invalid catalog item metadata")


def check_catalog_grant(grant, address, kind, item_id, status):
    require(set(grant) <= {"bindingId", "operationId", "status", "projectId", "environmentId",
                           "serviceAccountId", "roleId", "target"}
            and grant.get("projectId") == address["projectId"] and grant.get("environmentId") == address["environmentId"]
            and grant.get("roleId") == WORKLOAD_USE_ROLE and grant.get("status") == status
            and grant.get("target") == {"type": "iori." + kind, "id": item_id}
            and catalog_id(grant.get("serviceAccountId"), r"sva[0-9a-hjkmnp-tv-z]{17}")
            and catalog_id(grant.get("bindingId"), r"acb[0-9a-hjkmnp-tv-z]{17}"), "invalid catalog workload grant")


def check_registration_failure(lines, intent):
    # Only a saved child registration, confirmation or idempotent enrollment
    # may resume. A lost Kaname workload issuance is never a retry signal.
    if len(lines) not in (2, 3) or (len(lines) == 3 and not REQUEST_ID_NOTICE.fullmatch(lines[2])):
        return
    recovery = WORKLOAD_RECOVERY_NOTICE.fullmatch(lines[0])
    if recovery:
        action, status = recovery.groups()
        outcome = "no HTTP response" if status == b"0" else f"HTTP {status.decode()}"
        raise AcceptanceFailure(f"workload registration {action.decode()} failed ({outcome})")
    notice = REGISTRATION_NOTICE.fullmatch(lines[0])
    if notice is None:
        return
    stage, action, phase, status, retry = notice.groups()
    message = f"registration {stage.decode()} {action.decode()} failed (HTTP {status.decode()}, {phase.decode()})"
    if stage == b"workload":
        permitted = intent in APP_REGISTRATION_INTENTS and action == b"enroll"
    else:
        permitted = action in {b"register", b"confirm"} and (
            intent in APP_REGISTRATION_INTENTS or (intent == "second.intent.json" and stage == b"environment"))
    temporary = ((status, phase) in {(b"0", b"transport"), (b"200", b"body")}
                 or status in {b"502", b"503", b"504"} and phase in {b"body", b"response"})
    expected = (lines[1] == b"Iori mutation outcome is unknown" or
                ((status, phase) == (b"0", b"transport") and lines[1] == b"Iori request transport is unavailable") or
                (status == b"503" and phase == b"response" and lines[1] == REVISION_DEPENDENCY_UNAVAILABLE))
    if action == b"register":
        temporary = temporary or (status, phase) == (b"500", b"response")
        expected = lines[1] == b"Iori mutation outcome is unknown" or (
            (status, phase) == (b"0", b"transport") and lines[1] == b"Iori request transport is unavailable")
    if permitted and retry == b"true" and temporary and expected:
        if action == b"register" and status == b"500":
            raise ChildRegistrationServerError(message)
        raise ConfirmationUnavailable(message)
    if stage == b"workload" and action == b"federate":
        diagnosis = WORKLOAD_FEDERATION_FAILURES.get(lines[1])
        operation_failure = WORKLOAD_FEDERATION_OPERATION_FAILURE.fullmatch(lines[1])
        if operation_failure:
            operation = "service account" if operation_failure[1] else "federation"
            diagnosis = f"Kaname {operation} operation failed (gRPC code {int(operation_failure[2])})"
        if diagnosis:
            message += f". {diagnosis}"
    raise AcceptanceFailure(message)


def check_assignment_failure(lines, expected_intent, *, include_request_id=True):
    # Require the exact progress record, diagnostic, and failure in that order.
    # Unknown or mixed frames go through the strict JSON parser and fail.
    if not lines or not lines[0].startswith(REVISION_INTENT_PREFIX):
        return
    path = lines[0][len(REVISION_INTENT_PREFIX):]
    require(REVISION_INTENT_PATH.fullmatch(path) and path.rsplit(b"/", 1)[-1] == expected_intent.encode(),
            "assignment reported a different or invalid journal")
    if len(lines) not in (3, 4):
        return
    notice = ASSIGNMENT_RESPONSE_NOTICE.fullmatch(lines[1])
    if notice is None or (len(lines) == 4 and not REQUEST_ID_NOTICE.fullmatch(lines[3])):
        return
    if lines[2].startswith(b"{"):
        return
    status, phase, retry = notice.groups()
    message = f"Iori assignment exchange failed (HTTP {status.decode()}, {phase.decode()})"
    if len(lines) == 4 and include_request_id:
        message += "; request ID " + lines[3].split()[-1].decode()
    eligible = ((status, phase) in {(b"0", b"transport"), (b"200", b"body")}
                or status in {b"502", b"503", b"504"} and phase in {b"body", b"response"})
    if retry == b"true" and eligible and lines[2] in ASSIGNMENT_RETRY_ERRORS:
        raise AssignmentUnavailable(message)
    raise AcceptanceFailure(message)


def require(condition, message):
    if not condition:
        raise AcceptanceFailure(message)


def replay_status_diagnostic(status, expected_address, revision):
    # Never include the reply, diagnostic messages, operation IDs, component
    # details, unknown enum values or addresses in the acceptance failure.
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    if not isinstance(status, dict):
        return f"checked_at={at}, response=invalid"

    address = status.get("address")
    if not isinstance(address, dict):
        address_check = "invalid" if "address" in status else "missing"
    else:
        fields = [key for key in ADDRESS_KEYS if address.get(key) != expected_address.get(key)]
        if address.keys() != expected_address.keys():
            fields.append("shape")
        address_check = "different(" + ",".join(fields) + ")" if fields else "match"

    def order(key, expected):
        actual = status.get(key)
        if key not in status:
            return "missing"
        if not isinstance(actual, str) or not re.fullmatch(r"0|[1-9][0-9]{0,18}", actual):
            return "invalid"
        if int(actual) > 2**63 - 1 or not isinstance(expected, str) or not re.fullmatch(r"0|[1-9][0-9]{0,18}", expected):
            return "invalid"
        return "older" if int(actual) < int(expected) else "newer" if int(actual) > int(expected) else "match"

    def enum(key, allowed):
        value = status.get(key)
        if key not in status:
            return "missing"
        return value if isinstance(value, str) and value in allowed else "unknown"

    def timestamp(value):
        if not isinstance(value, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", value):
            return None
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            return None

    def observation(key):
        value = status.get(key)
        return value if isinstance(value, dict) else {}

    last, verified = observation("lastObservation"), observation("lastVerified")
    evaluated = timestamp(status.get("evaluatedAt"))

    def relative(value, *, remaining=False):
        other = timestamp(value)
        if evaluated is None or other is None:
            return "unavailable"
        delta = other - evaluated if remaining else evaluated - other
        return str(int(delta.total_seconds() * 1000))

    def report_id(record):
        value = record.get("reportOperationId")
        return value if isinstance(value, str) and re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", value) else None

    last_report, verified_report = report_id(last), report_id(verified)
    relation = "unavailable"
    if last_report is not None and verified_report is not None:
        relation = "same" if last_report == verified_report else "different"
    retirements = status.get("pendingRouteRetirements")
    routes = "unavailable" if type(retirements) is not int or retirements < 0 else "pending" if retirements else "none"
    diagnostics = status.get("diagnostics")
    workload_retirement = isinstance(diagnostics, list) and any(
        isinstance(item, dict) and item.get("code") == "WORKLOAD_RETIREMENT_PENDING" for item in diagnostics
    )
    fields = (
        ("checked_at", at), ("address", address_check), ("assignment_generation", order("currentAssignmentGeneration", "1")),
        ("revision", order("revision", revision)), ("desired_revision", order("desiredRevision", revision)),
        ("result", enum("result", REPLAY_RESULTS)), ("state", enum("state", REPLAY_STATES)),
        ("last_observation_age_ms", relative(last.get("observedAt"))),
        ("last_verified_age_ms", relative(verified.get("observedAt"))),
        ("freshness_remaining_ms", relative(status.get("freshUntil"), remaining=True)),
        ("last_vs_verified_report", relation),
        ("contradicting_observation", "reported" if observation("contradictingObservation") else "not_reported"),
        ("route_retirements", routes), ("workload_retirement", "reported" if workload_retirement else "not_reported"),
    )
    return ", ".join(f"{key}={value}" for key, value in fields)


def seconds_left(deadline, message):
    remaining = deadline - time.monotonic()
    require(remaining > 0, message)
    return remaining


def unique_json_object(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "console JSON response contains duplicate fields")
    return fields


def console_json_object(raw):
    try:
        receipt = json.loads(raw, object_pairs_hook=unique_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AcceptanceFailure("malformed console JSON response") from None
    require(isinstance(receipt, dict), "invalid console receipt")
    return receipt


def reservation_reply(body, intent):
    # The private console merges stderr and stdout. Only the requested
    # reservation may announce its recovery ID, exactly once before its JSON.
    require(intent in (*APP_REGISTRATION_INTENTS, *ENV_RESERVATION_INTENTS) and
            body.endswith(b"\n") and b"\r" not in body, "invalid reservation response")
    lines = body[:-1].split(b"\n")
    require(len(lines) == 3 and lines[0].startswith(REVISION_INTENT_PREFIX),
            "expected the reservation intent, operation notice and receipt")
    path = lines[0][len(REVISION_INTENT_PREFIX):]
    require(REVISION_INTENT_PATH.fullmatch(path) and path.rsplit(b"/", 1)[-1] == intent.encode("ascii"),
            "reservation intent does not match the requested journal")
    notice = re.fullmatch(rb"Iori reservation operation (ior[0-9a-hjkmnp-tv-z]{17})", lines[1])
    require(notice and lines[2].startswith(b"{") and lines[2].endswith(b"}"),
            "expected a canonical reservation operation and JSON receipt")
    result = console_json_object(lines[2])
    operation = result.get("operation")
    require(isinstance(operation, dict) and operation.get("id") == notice[1].decode("ascii")
            and operation.get("done") is True and "error" not in operation and "error" not in result,
            "reservation notice does not match a successful receipt")
    return result


def first_job_apply_reply(body, confirmation, *, replay):
    require(body.endswith(b"\n") and b"\r" not in body, "incomplete first Job apply reply")
    lines = body[:-1].split(b"\n")
    for line in lines:
        if stage := JOB_APPLY_STAGE.fullmatch(line):
            raise AcceptanceFailure("first Job apply stopped while " + stage[1].decode("ascii"))
    require(lines[-1].startswith(b"{") and lines[-1].endswith(b"}"), "first Job apply has no result")
    result = console_json_object(lines[-1])
    env, operation = result.get("environmentId"), result.get("operationId")
    require(set(result) == {"environmentId", "operationId", "revision", "state", "result"}
            and catalog_id(env, r"ien-[0-9a-hjkmnp-tv-z]{17}") and catalog_id(operation, CATALOG_OPERATION_ID)
            and type(result["revision"]) is int and result["revision"] == 1
            and result["state"] == result["result"] == "ready", "first Job apply did not return Ready for revision 1")
    receipt = f"Iori accepted operation {operation} for environment {env} at revision 1.".encode()
    steps = []
    for line in lines[:-1]:
        if line == receipt:
            steps.append(b"saved")
        elif intent := JOB_APPLY_INTENT.fullmatch(line):
            kind = intent["kind"]
            require(intent["declaration"] == (None if kind == b"environment" else b"-" + confirmation.encode()),
                    "first Job apply used a journal from a different confirmation")
            steps.append(kind)
        else:
            state = re.fullmatch(rb"Revision 1 is ([a-z_]+)\.", line)
            require(JOB_APPLY_NOTICE.fullmatch(line) or (state is not None and state[1].decode() in WAITING_STATES),
                    "unexpected first Job apply output")
    # cliwait reports intermediate states on stderr. The terminal Ready
    # result is the exact JSON object validated above.
    expected = [b"saved"] if replay else [b"environment", b"revision", b"saved", b"assignment"]
    require(steps == expected, "first Job apply did not verify the saved revision before its assignment or replayed a write")
    return result


def team_reply_lines(body):
    require(body.endswith(b"\n") and b"\r" not in body, "incomplete team console response")
    return body[:-1].split(b"\n")


def team_json(lines):
    require(len(lines) == 1 and lines[0].startswith(b"{") and lines[0].endswith(b"}"),
            "expected one exact team console receipt")
    return console_json_object(lines[0])


def ordered_team_grant(grant):
    targets = grant.get("targets")
    if (grant.get("roleId") == TEAM_OBSERVER_ROLE and isinstance(targets, list) and len(targets) == 2
            and isinstance(targets[0], dict) and targets[0].get("type") == "iori.environment"):
        return {**grant, "targets": targets[::-1]}
    return grant


def team_revoke_args(binding, project, operator_address=None):
    args = ("revoke", binding)
    if operator_address is not None:
        args += ("--account", operator_address["accountId"])
    args += ("--project", project)
    if operator_address is not None:
        args += ("--app", operator_address["applicationId"], "--env", operator_address["environmentId"])
    return (*args, "--confirm", binding)


def confirmed_worker_project(receipt, account, default_id):
    operation, project = receipt.get("operationId"), receipt.get("projectId")
    require(catalog_id(operation, r"iop[0-9a-hjkmnp-tv-z]{17}")
            and catalog_id(project, r"prj[0-9a-hjkmnp-tv-z]{17}") and project != default_id,
            "project creation returned invalid operation or project IDs")
    identity = {"accountId": account, "projectId": project, "name": WORKER_PROJECT_NAME}
    require(receipt == {**identity, "operationId": operation, "status": "succeeded",
                        "result": {**identity, "accountName": ""}},
            "project creation did not confirm the requested account, project and name")
    return identity


def output(*args, timeout=20):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=timeout, check=True,
    ).stdout


@contextmanager
def running(args, *, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT):
    process = subprocess.Popen(args, stdin=stdin, stdout=stdout, stderr=stderr, bufsize=0)
    try:
        yield process
    finally:
        try:
            if process.poll() is None:
                with suppress(ProcessLookupError):
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    with suppress(ProcessLookupError):
                        process.kill()
                    process.wait(timeout=5)
        finally:
            for pipe in (process.stdin, process.stdout):
                if pipe is not None:
                    pipe.close()


@contextmanager
def port_forward(kubectl, namespace, resource, remote_port, local_port=None):
    ports = f"{local_port or ''}:{remote_port}"
    # Use a temporary file so ongoing port-forward output cannot fill a pipe.
    with tempfile.TemporaryFile() as messages, running(
        (*kubectl, "port-forward", "-n", namespace, "--address=127.0.0.1", resource, ports),
        stdin=subprocess.DEVNULL, stdout=messages, stderr=subprocess.DEVNULL,
    ) as process:
        deadline = time.monotonic() + 25
        while True:
            require(process.poll() is None, "local port-forward exited during startup")
            match = FORWARD_READY.search(os.pread(messages.fileno(), 4096, 0))
            if match:
                bound_port = int(match[1])
                require(local_port is None or bound_port == local_port, "wrong local port-forward port")
                yield bound_port
                return
            time.sleep(min(0.1, seconds_left(deadline, "local port-forward did not become ready")))


class AdminStream:
    def __init__(self, process):
        self.process = process
        self.buffer = bytearray()
        self.at_prompt = False
        os.set_blocking(process.stdin.fileno(), False)

    def send(self, text, timeout=15):
        self.at_prompt = False
        descriptor = self.process.stdin.fileno()
        pending = memoryview((text + "\n").encode())
        deadline = time.monotonic() + timeout
        while pending:
            message = "timed out sending CLI input"
            _, writable, _ = select.select([], [descriptor], [], seconds_left(deadline, message))
            require(writable, message)
            try:
                pending = pending[os.write(descriptor, pending):]
            except BlockingIOError:
                continue

    def command(self, *words, timeout=15):
        require(all(re.fullmatch(r"[a-zA-Z0-9_./:@=-]+", word) for word in words),
                "invalid CLI argument in receipt")
        self.send(" ".join(words), timeout=timeout)

    def expect(self, pattern, timeout=25):
        deadline = time.monotonic() + timeout
        descriptor = self.process.stdout.fileno()
        while True:
            match = pattern.search(self.buffer)
            prompt = CONSOLE_PROMPT.search(self.buffer)
            require(prompt is None or (match is not None and match.start() <= prompt.start()),
                    "console returned to its prompt before the expected reply")
            if match:
                require(match.end() <= CLI_REPLY_LIMIT, "CLI reply exceeded its size limit")
                frame = bytes(self.buffer[:match.end()])
                del self.buffer[:match.end()]
                self.at_prompt = pattern is CONSOLE_PROMPT and not self.buffer
                return frame
            require(len(self.buffer) < CLI_REPLY_LIMIT, "CLI reply exceeded its size limit")
            message = "timed out waiting for the CLI reply"
            readable, _, _ = select.select([descriptor], [], [], seconds_left(deadline, message))
            require(readable, message)
            chunk = os.read(descriptor, 32768)
            require(chunk, "CLI closed before the expected reply")
            self.buffer.extend(chunk)

    def reply_body(self, timeout):
        frame = self.expect(CONSOLE_PROMPT, timeout=timeout)
        return frame[:-len(b"iori> ")]

    def expect_target_not_found(self, timeout=55):
        lines = self.reply_body(timeout).split(b"\n")
        require(lines[0] == TARGET_NOT_FOUND and lines[-1] == b"" and
                (len(lines) == 2 or (len(lines) == 3 and REQUEST_ID_NOTICE.fullmatch(lines[1]))),
                "unexpected cross-account read response")

    def project_grant_reply(self, project, timeout=75):
        # All three grant commands in this acceptance create fresh grants.
        # Bind each recovery instruction to its own confirmed step and receipt.
        lines = self.reply_body(timeout).split(b"\n")
        if lines == [b"the Iori reservation does not match this user, Project, parent or registration profile. "
                     b"Check the reservation ID and auth status, then use the original profile", b""]:
            raise AcceptanceFailure("project grant rejected the reservation scope or registration profile")
        require(len(lines) in (8, 14) and lines[-1] == b"" and lines[-2].startswith(b"{"),
                "expected fresh project grant steps and a final receipt")
        receipt = console_json_object(lines[-2])
        grants = receipt.get("grants")
        require(set(receipt) == {"grants"} and isinstance(grants, list) and len(lines) == 3 * len(grants) + 2
                and catalog_id(project, r"prj[0-9a-hjkmnp-tv-z]{17}"), "invalid project grant receipt")
        bindings, operations = set(), set()
        for index, grant in enumerate(grants):
            require(isinstance(grant, dict) and grant.get("projectId") == project
                    and isinstance(grant.get("roleId"), str) and grant["roleId"] in PROJECT_GRANT_ROLES,
                    "project grant changed project or role")
            role = PROJECT_GRANT_ROLES[grant["roleId"]]
            subject, binding, operation = grant.get("subjectId"), grant.get("bindingId"), grant.get("operationId")
            require(catalog_id(binding, r"acb[0-9a-hjkmnp-tv-z]{17}") and binding not in bindings
                    and catalog_id(operation, r"iop[0-9a-hjkmnp-tv-z]{17}") and operation not in operations,
                    "invalid or repeated project grant reference")
            if role == "iam.project.view":
                expected_subject = subject in (REGISTRATION_READER, KIND_CONTROLLER)
            elif role == "iori.controller":
                expected_subject = subject == KIND_CONTROLLER
            else:
                expected_subject = catalog_id(subject, r"usr[0-9a-hjkmnp-tv-z]{17}")
            require(expected_subject and lines[3 * index:3 * index + 3] == [
                f"Submitting grant step {role}/{subject} for Project {project}".encode(),
                f"Kaname project grant operation {operation}".encode(),
                f"Check {role} with get grant/{binding} --project {project}".encode(),
            ], "project grant guidance differs from its receipt")
            bindings.add(binding)
            operations.add(operation)
        return receipt

    def project_create_reply(self, timeout=75, *, intent=WORKER_PROJECT_INTENT):
        lines = self.reply_body(timeout).split(b"\n")
        require(len(lines) == 4 and lines[3] == b"" and
                lines[0] == b"Iori project creation intent " + intent.encode(),
                "project creation did not return the expected intent and receipt")
        notice = PROJECT_STATUS_NOTICE.fullmatch(lines[1])
        require(notice is not None and lines[2].startswith(b"{") and lines[2].endswith(b"}"),
                "project creation did not return the expected status command and receipt")
        receipt = console_json_object(lines[2])
        require(receipt.get("operationId") == notice[1].decode("ascii"),
                "project creation status command refers to a different operation")
        return receipt

    def reply(self, timeout=55, *, notices=None, status_read=False, assignment_intent=None,
              revision_intent=None, registration_intent=None, catalog_retry=False, catalog_delete_intent=None,
              include_assignment_request_id=True, spec_validation=False, workload_binding_id=None, reservation_intent=None,
              recovery_operation=False):
        body = self.reply_body(timeout)
        if reservation_intent is not None:
            return reservation_reply(body, reservation_intent)
        if spec_validation:
            # ValidateSpec has no intent or progress messages. Never strip
            # arbitrary notices or retry an ambiguous/partial response.
            require(body.endswith(b"\n") and b"\r" not in body, "incomplete spec validation reply")
            lines = body[:-1].split(b"\n")
            require(len(lines) == 1 or (len(lines) == 2 and REQUEST_ID_NOTICE.fullmatch(lines[1])),
                    "unexpected spec validation reply")
            if lines[0] == REVISION_DEPENDENCY_UNAVAILABLE:
                raise SpecValidationUnavailable("spec validation dependency unavailable (HTTP 503)")
            if lines[0] in SPEC_VALIDATION_FAILURES:
                raise AcceptanceFailure(SPEC_VALIDATION_FAILURES[lines[0]])
            require(len(lines) == 1 and lines[0].startswith(b"{"), "unrecognized spec validation reply")
        elif catalog_retry:
            lines = catalog_reply_lines(body, catalog_delete_intent)
        elif revision_intent is not None:
            lines = revision_reply_lines(body, revision_intent)
        elif workload_binding_id is not None:
            lines = workload_binding_reply_lines(body, workload_binding_id)
        else:
            lines = body.splitlines()
        if registration_intent:
            check_registration_failure(lines, registration_intent)
        elif recovery_operation:
            # A journal may be created before the failure. Do not infer
            # permission to repeat an enrollment from a recovered operation.
            checked = lines
            if lines and lines[0].startswith(REVISION_INTENT_PREFIX):
                path = lines[0][len(REVISION_INTENT_PREFIX):]
                require(REVISION_INTENT_PATH.fullmatch(path), "unexpected recovery journal path")
                checked = lines[1:]
            check_registration_failure(checked, None)
        if assignment_intent is not None:
            require(body.endswith(b"\n") and b"\r" not in body, "incomplete assignment reply")
            lines = body[:-1].split(b"\n")
            check_assignment_failure(lines, assignment_intent, include_request_id=include_assignment_request_id)
            if lines[0].startswith(REVISION_INTENT_PREFIX):
                lines = lines[1:]
        elif notices is not None:
            lines = [line for line in lines if not notices.fullmatch(line)]
        if len(lines) == 1 or (len(lines) == 2 and REQUEST_ID_NOTICE.fullmatch(lines[1])):
            failure = lines[0]
            if notices is COMMAND_NOTICE:
                grant_error = WORKLOAD_GRANT_FAILURE.fullmatch(failure)
                if grant_error:
                    raise AcceptanceFailure(GRANT_FAILURES[grant_error.group(1)])
            if status_read and failure == IORI_RATE_LIMITED:
                raise StatusRateLimited("Iori status read rate limited (HTTP 429, RATE_LIMITED)")
            if status_read and failure in STATUS_TRANSPORT_ERRORS:
                raise StatusUnavailable("worker status read is temporarily unavailable")
            if notices is VAULT_MUTATION_NOTICE:
                exhausted = VAULT_RECOVERY_UNAVAILABLE.fullmatch(failure)
                if exhausted:
                    raise AcceptanceFailure(
                        f"Vault dependency still unavailable after {int(exhausted.group(1))} requests (HTTP 503)"
                    )
            if failure in CONSOLE_FAILURES:
                raise AcceptanceFailure(CONSOLE_FAILURES[failure])
        entries = [line for line in lines if line.startswith(b"{") and line.endswith(b"}")]
        require(len(entries) == 1, "expected one JSON response from the console")
        require(len(lines) == 1, "unexpected output alongside the console JSON response")
        return console_json_object(entries[0])

    def put(self, name, document):
        self.command("put", name)
        self.expect(PUT_PROMPT)
        self.send(json.dumps(document, separators=(",", ":")) + "\n.")
        self.expect(CONSOLE_PROMPT)

    def put_notes_token(self, token):
        require(catalog_id(token, r"[0-9a-f]{64}"), "invalid synthetic Notes token")
        self.command("put", "notes-token")
        self.expect(PUT_PROMPT)
        self.send(token + "\n.")
        require(self.reply_body(timeout=15) == b"", "private Notes token file was not written")

    def put_invitee(self, email):
        require(isinstance(email, str) and re.fullmatch(r"iori-[0-9a-f]{32}@kaname-helm\.test", email),
                "invalid verified mailbox address")
        self.command("put", "team-invite-address")
        self.expect(PUT_PROMPT)
        self.send(email + "\n.")
        require(self.reply_body(timeout=15) == b"", "private invitee file was not written")

    def wait(self):
        require(self.process.wait(timeout=10) == 0, "CLI returned a failing exit status")


class Browser:
    def __init__(self, ca, iori_port, kaname_port):
        roots = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        roots.minimum_version = ssl.TLSVersion.TLSv1_2
        roots.load_verify_locations(cadata=ca)
        roots.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        self.routes = {origin: (iori_port, roots) for _, origin in PORTALS}
        self.routes[KANAME] = (kaname_port, roots)
        self.routes[CALLBACK_ORIGIN] = (CALLBACK_PORT, None)
        self.verified_email = None
        self.cookies = http.cookiejar.CookieJar()

    def request(self, target, data=None, *, origin=None, form=False, timeout=20):
        address = parse.urlsplit(target)
        destination = f"{address.scheme}://{address.netloc}"
        require(destination in self.routes and not address.fragment, "unexpected browser address")
        port, roots = self.routes[destination]
        headers = {"Host": address.netloc, "Connection": "close"}
        body = None
        if data is not None:
            require(origin == destination and roots is not None, "unexpected form origin")
            headers["Origin"] = origin
            if form:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                body = parse.urlencode(data).encode()
            else:
                headers["Content-Type"] = "application/json"
                body = json.dumps(data).encode()
        req = request.Request(target, data=body, headers=headers)
        self.cookies.add_cookie_header(req)
        path = parse.urlunsplit(("", "", address.path, address.query, ""))
        with ExitStack() as stack:
            sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=timeout))
            if roots is not None:
                sock = stack.enter_context(roots.wrap_socket(sock, server_hostname=address.hostname))
            client = http.client.HTTPConnection(address.hostname, address.port, timeout=timeout)
            client.sock = sock
            stack.callback(client.close)
            client.request(req.get_method(), path, body, dict(req.header_items()))
            reply = client.getresponse()
            self.cookies.extract_cookies(reply, req)
            raw = reply.read(HTTP_REPLY_LIMIT)
            require(len(raw) < HTTP_REPLY_LIMIT, "browser response exceeded its size limit")
            return reply.status, reply.getheader("Location"), raw

    def kaname(self, path, data=None):
        status, _, raw = self.request(KANAME + "/iam/v1/auth/" + path, data,
                                      origin=KANAME if data is not None else None)
        require(status == 200, f"Kaname authentication returned HTTP {status}")
        return json.loads(raw)

    def submit(self, path, form, **fields):
        csrf = self.kaname("csrf?form=" + form)["csrfToken"]
        return self.kaname(path, {**fields, "csrfToken": csrf})

    def login(self, email, password):
        status, _, page = self.request(KANAME + "/login")
        require(status == 200 and b"second-factor-setup" in page, "Kaname login page unavailable")
        result = self.submit("login", "login", email=email, password=password)
        require(result["session"]["emailVerified"] is True, "new user is unverified")
        return result["session"]["assuranceLevel"]

    def sign_in_with_backup_code(self, email, password, code):
        # Use a fresh sign-in. No recovery material is persisted in the harness or printed.
        self.submit("logout", "logout")
        self.cookies.clear()
        require(self.login(email, password) == "1", "expected password-only sign-in before the second factor")
        result = self.submit("step-up", "step-up", method="lookup_secret", code=code)
        session = result.get("session", {})
        require(session.get("emailVerified") is True and session.get("assuranceLevel") == "2",
                "backup code did not confirm the verified user at ACR 2")

    def enroll_second_factor(self):
        report = self.kaname("second-factor")
        require(report["totp"]["enrolled"] is False, "fresh account already has an authenticator")
        setup = self.submit("second-factor/enroll", "second-factor")
        seed = base64.b32decode(setup["secret"])
        csrf = self.kaname("csrf?form=second-factor")["csrfToken"]
        # Generate a fresh code after the CSRF request, outside the last seconds of its window.
        remaining = 30 - time.time() % 30
        if remaining < 3:
            time.sleep(remaining + 0.1)
        digest = hmac.digest(seed, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1)
        offset = digest[-1] & 15
        code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000
        result = self.kaname("second-factor/confirm", {"code": f"{code:06d}", "csrfToken": csrf})
        require(result["session"]["assuranceLevel"] == "2", "second factor enrollment did not reach ACR 2")
        codes = result.get("backupCodes")
        require(isinstance(codes, list) and len(codes) == 10 and
                all(isinstance(value, str) and re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{10}", value) for value in codes) and
                len(set(codes)) == 10, "expected ten distinct Kaname backup codes")
        return codes[0]

    def approve(self, login_url, terminal_code, portal, *, deadline=None):
        def follow(target, *args, **kwargs):
            timeout = 20 if deadline is None else min(20, seconds_left(deadline, "timed out renewing console sign-in"))
            return self.request(target, *args, timeout=timeout, **kwargs)

        require(login_url.startswith(portal + "/cli/v1/sessions/"), "unexpected Iori login address")
        current = login_url
        for _ in range(8):
            address = parse.urlsplit(current)
            require(f"{address.scheme}://{address.netloc}" in (portal, KANAME), "unexpected OAuth origin")
            status, location, raw = follow(current)
            if status == 200:
                break
            require(status in (302, 303) and location, f"OAuth redirect returned HTTP {status}")
            current = parse.urljoin(current, location)
        else:
            raise AcceptanceFailure("OAuth redirect limit exceeded")
        require(current == login_url, "approval page was not reached")
        page = raw.decode()
        require("<strong>" + html.escape(terminal_code) + "</strong>" in page, "approval codes differ")
        action = re.search(r'<form method="post" action="([^"]+)">', page)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page)
        approve_url = login_url + ":approve"
        require(action and csrf and parse.urljoin(current, html.unescape(action[1])) == approve_url,
                "unexpected approval form")
        form = {"decision": "approve", "csrf": html.unescape(csrf[1])}
        status, callback, _ = follow(approve_url, form, origin=portal, form=True)
        require(status == 303 and callback and callback.startswith(CALLBACK_ORIGIN + "/"),
                "approval did not return the loopback callback")
        require(follow(callback)[0] == 200, "loopback OAuth callback failed")


WEB_OBSERVATION_PATH = "/observe"
WEB_OBSERVATION_BODY = b"iori-observation-probe-response"
WEB_OBSERVATION_STEP = 15
# The two independent registry projections can arrive after the first minute.
# Retain the initial lower bound for every read, including after projection.
WEB_OBSERVATION_PROJECTION_GRACE = 120
WEB_OBSERVATION_ATTEMPTS = WEB_OBSERVATION_PROJECTION_GRACE // WEB_OBSERVATION_STEP + 2
WEB_OBSERVATION_TIMEOUT = WEB_OBSERVATION_ATTEMPTS * WEB_OBSERVATION_STEP + 30
WEB_OBSERVATION_LOG_LIMIT = 20
NANOSECONDS_PER_SECOND = 1_000_000_000


def readiness_listener(marker, port=8080, *, observation=False):
    # Keep one socket open for concurrent kubelet and acceptance requests.
    # The pinned Alpine BusyBox lacks httpd. Hand each connection to a fixed
    # parser with a deadline. No part of a request becomes a command or log.
    if marker not in ("", "iori-ready", "iori-next2"):
        raise ValueError("invalid readiness marker")
    if port not in (8080, 8081):
        raise ValueError("invalid fixture port")
    path = r"\/ready"
    reply = r"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}"
    printf_args = f'"{reply.format(len(marker), marker)}"'
    choose_body = ""
    if observation:
        path = r"\/(ready|" + WEB_OBSERVATION_PATH[1:] + ")"
        body = WEB_OBSERVATION_BODY.decode("ascii")
        choose_body = f'NR == 1 {{ body = $2 == "{WEB_OBSERVATION_PATH}" ? "{body}" : "{marker}" }} '
        printf_args = f'"{reply.format("%d", "%s")}", length(body), body'
    parser = (
        rf'NR == 1 && $0 !~ /^GET {path} HTTP\/1\.[01]\r$/ {{ exit 1 }} '
        + choose_body
        + r'NR > 32 || length($0) > 4096 { exit 1 } '
        + rf'$0 == "\r" {{ printf {printf_args}; exit }}'
    )
    return ["/usr/bin/nc", "-lk", "-p", str(port), "-e", "/bin/busybox", "timeout", "3",
            "/bin/busybox", "awk", parser]


def worker_spec(image, *, bindings=None, replicas=1):
    worker = {"componentId": "app", "kind": "worker", "replicas": replicas, "image": image}
    if bindings is None:
        worker["command"] = {"values": ["/bin/sleep"]}
        worker["args"] = {"values": ["3600"]}
    else:
        worker["bindings"] = bindings
        worker["readinessProbe"] = {"port": 8080, "path": "/ready"}
        worker["command"] = {"values": ["/bin/sh"]}
        # Never pass the delivered values to the listener.
        worker["args"] = {"values": ["-ec", (
            'test "${#SMOKE_SECRET}" -eq 32; test "${#SMOKE_CONFIG}" -eq 8; '
            'unset SMOKE_SECRET SMOKE_CONFIG; echo iori-bindings-ok; exec "$@"'
        ), "readiness", *readiness_listener("")]}
    return {"schemaVersion": "1", "components": [worker]}


POSTGRES_ORDER = {"id": "notes-db", "class": "postgres-small"}


def database_probe_spec(image, source=None, version=None):
    require((source is None) == (version is None), "incomplete database reference")
    spec = worker_spec(image)
    spec.update(schemaVersion="2", databaseRequests=[dict(POSTGRES_ORDER)])
    if source is not None:
        require(isinstance(source, str) and isinstance(version, str)
                and re.fullmatch(r"db-[a-f0-9]{64}", source) and re.fullmatch(r"initial-[1-9][0-9]{0,18}", version),
                "invalid registered database source or version")
        app, = spec["components"]
        app["bindings"] = [{"kind": "database", "ref": {"id": source, "version": version},
                            "key": key, "envName": name} for key, name in (("dsn", "DATABASE_URL"), ("ca", "DATABASE_CA"))]
        app["command"] = {"values": ["/bin/sh"]}
        app["readinessProbe"] = {"port": 8080, "path": "/ready"}
        # Keep credentials out of arguments, diagnostics and the readiness listener.
        app["args"] = {"values": ["-ec", (
            'case "$DATABASE_URL" in postgresql://*sslmode=verify-full) ;; *) exit 1 ;; esac; '
            'case "$DATABASE_CA" in *"-----BEGIN CERTIFICATE-----"*) ;; *) exit 1 ;; esac; '
            'unset DATABASE_URL DATABASE_CA; exec "$@"'
        ), "readiness", *readiness_listener("")]}
    return spec


def database_source_id(address):
    parts = ["iori/database-order-source/v1", "iori-mvp", address["accountId"], address["projectId"],
             address["applicationId"], address["environmentId"], POSTGRES_ORDER["id"]]
    return "db-" + hashlib.sha256("\x00".join(parts).encode("ascii")).hexdigest()


def verified_instant(value):
    require(isinstance(value, str) and value.endswith("Z"), "expected a UTC sampling time")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise AcceptanceFailure("invalid sampling timestamp") from None


def verify_usage_snapshot(reply, address, revision, *, kind="worker", replicas=1):
    expected = {key: address[key] for key in ("accountId", "projectId", "applicationId", "environmentId")}
    require(isinstance(reply, dict) and reply.get("address") == expected and reply.get("revision") == str(revision)
            and isinstance(reply.get("components"), list) and len(reply["components"]) == 1, "resource usage belongs to another workload")
    row, = reply["components"]
    require(isinstance(row, dict) and row.get("componentId") == "app" and row.get("kind") == kind, "unexpected component in resource usage")
    state, usage = row.get("usageStatus"), row.get("usage")
    if state != "available":
        require(isinstance(state, str) and state in {"unassigned", "awaiting_ownership", "ownership_changed", "samples_missing", "source_unavailable"}
                and usage is None, "invalid or disabled resource usage")
        return False
    require(isinstance(usage, dict) and row.get("state") == "ready" and type(usage.get("podCount")) is int
            and usage["podCount"] == replicas, "resource sample has an unexpected replica count")
    cpu, memory = usage.get("cpuMillicores"), usage.get("memoryWorkingSetBytes")
    require(type(cpu) in (float, int) and 0 <= cpu < float("inf") and type(memory) is int and memory >= 0,
            "invalid CPU or memory measurement")
    start = verified_instant(usage.get("sampledFrom"))
    end = verified_instant(usage.get("sampledThrough"))
    observed = verified_instant(row.get("observedAt"))
    evaluated = verified_instant(reply.get("evaluatedAt"))
    require(start < end <= observed <= evaluated and (evaluated - end).total_seconds() <= 120,
            "stale or out-of-order workload samples")
    return True


DATABASE_METRICS = (
    "cnpg_pg_database_size_bytes", "cnpg_pg_stat_database_xact_commit", "cnpg_pg_stat_database_xact_rollback",
    "cnpg_pg_stat_database_blks_hit", "cnpg_pg_stat_database_blks_read", "cnpg_pg_stat_database_temp_bytes",
    "cnpg_pg_stat_database_deadlocks",
)


def verify_database_metrics(reply, address, revision, now):
    require(isinstance(reply, dict) and set(reply) == {
        "environmentId", "requestId", "sourceId", "revision", "start", "end", "series"
    } and reply["environmentId"] == address["environmentId"] and reply["requestId"] == POSTGRES_ORDER["id"]
            and reply["sourceId"] == database_source_id(address) and reply["revision"] == str(revision),
            "unexpected database metrics identity or fields")
    start, end, series = reply["start"], reply["end"], reply["series"]
    require(type(start) is int and type(end) is int and start > 0 and end - start == 300 and now - 60 <= end <= now + 1
            and isinstance(series, list) and len(series) == len(DATABASE_METRICS), "invalid database metrics window or series")
    current = True
    for name, row in zip(DATABASE_METRICS, series):
        require(isinstance(row, dict) and set(row) == {"metric", "samples"} and row["metric"] == name
                and isinstance(row["samples"], list) and len(row["samples"]) <= 4096, "invalid database metric")
        previous = start * 1000 - 1
        for sample in row["samples"]:
            require(isinstance(sample, dict) and set(sample) == {"timestampMillis", "value"}
                    and type(sample["timestampMillis"]) is int and previous < sample["timestampMillis"] <= end * 1000
                    and type(sample["value"]) in (float, int) and 0 <= sample["value"] < float("inf"),
                    "invalid database metric sample")
            previous = sample["timestampMillis"]
        if not row["samples"] or previous < (now - 120) * 1000:
            current = False
        elif name == "cnpg_pg_database_size_bytes":
            require(row["samples"][-1]["value"] > 0, "the connected database cannot have zero size")
    return current


def verify_worker_log_page(reply, pods, now):
    require(isinstance(reply, dict) and set(reply) == {"start", "end", "limit", "events"}
            and type(reply["start"]) is int and type(reply["end"]) is int and reply["end"] - reply["start"] == 900
            and now - 60 <= reply["end"] <= now + 1 and reply["limit"] == 20
            and isinstance(reply["events"], list) and len(reply["events"]) <= 20, "invalid application log page")
    seen = set()
    for entry in reply["events"]:
        require(isinstance(entry, dict) and set(entry) == {"podName", "container", "stream", "timestamp", "message"}
                and isinstance(entry["podName"], str) and entry["podName"] in pods and entry["container"] == "app"
                and entry["stream"] == "stdout" and entry["message"] == "iori-bindings-ok",
                "unexpected application log source or message")
        instant = verified_instant(entry["timestamp"])
        require(reply["start"] <= instant.timestamp() < reply["end"], "application log outside requested window")
        seen.add(entry["podName"])
    return bool(pods) and seen == pods


def verified_database_status(status, address, revision):
    require(isinstance(status, dict) and status.get("environmentId") == address["environmentId"] and status.get("requestId") == POSTGRES_ORDER["id"]
            and status.get("class") == POSTGRES_ORDER["class"] and status.get("revision") == str(revision)
            and status.get("sourceId") == database_source_id(address) and set(status) <= {
                "environmentId", "requestId", "sourceId", "class", "revision", "phase", "reason", "nextAction",
                "evaluatedAt", "observedAt", "freshUntil"}, "unexpected database status identity or fields")
    reason = status.get("reason")
    require(isinstance(reason, str), "missing database status reason")
    if reason != "PostgreSQLReady":
        pending = {"WaitingForResources", "WaitingForBinding", "WaitingForPostgreSQL"}
        retry = {"OwnerStatusUnavailable", "OwnerObservationStale", "AssignmentUnavailable"}
        if reason in {"OwnerStatusNotConfigured", "OwnerEvidenceInvalid", "ProvisioningFailed"}:
            raise AcceptanceFailure("database owner reported " + reason)
        require((reason in pending and status.get("phase") == "Pending" and status.get("nextAction") == "Wait")
                or (reason in retry and status.get("phase") == "Unknown"
                    and status.get("nextAction") == ("CheckAssignment" if reason == "AssignmentUnavailable" else "RetryStatus")), "invalid database provisioning state")
        return False
    observed = verified_instant(status.get("observedAt"))
    evaluated = verified_instant(status.get("evaluatedAt"))
    fresh = verified_instant(status.get("freshUntil"))
    require(status.get("phase") == "Ready" and status.get("nextAction") == "VerifyApplicationAccess"
            and observed <= evaluated < fresh and (fresh - observed).total_seconds() <= 30, "unverified database readiness")
    return True


def verified_database_network(policy, address, revision, version, grant, uid):
    prefix = "iori.pro-robotech.io/"
    meta = policy["metadata"]
    annotations = meta["annotations"]
    raw = annotations[prefix + "database-network-intent"]
    intent = console_json_object(raw)
    scope = intent["Scope"]
    cluster = intent["ClusterName"]
    require(re.fullmatch(r"iori-[0-9a-f]{24}-pg", cluster) and managed_https_uid(intent["ClusterUID"])
            and meta.get("namespace") == "prt-cnpg" and not meta.get("deletionTimestamp")
            and meta.get("name") == "iori-cnpg-workload-" + hashlib.sha256(raw.encode()).hexdigest()[:40]
            and meta.get("ownerReferences") == [{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                                                  "name": cluster, "uid": intent["ClusterUID"]}],
            "database ingress has an unexpected owner")
    require(all(scope.get(k) == address[k] for k in ("accountId", "projectId", "applicationId", "environmentId"))
            and scope.get("componentId") == "app" and scope.get("revision") == str(revision)
            and scope.get("serviceAccountUid") == uid and intent["ServiceAccountID"] == grant["serviceAccountId"],
            "database ingress is not for the enrolled workload revision")
    selectors = [binding["Selector"] for binding in intent["Bindings"]]
    require(len(selectors) == 2 and {s["key"] for s in selectors} == {"dsn", "ca"}
            and all(s["sourceId"] == database_source_id(address) and s["version"] == version for s in selectors)
            and all((s["key"] == "dsn") == (s["slot"] == intent["DSNSlot"]) for s in selectors),
            "database ingress is not for both confirmed references")
    normalized = json.dumps(dict(scope, vaultNamespace=""), separators=(",", ":")).encode("ascii")
    label = hashlib.sha256(b"iori/database/network-source/v1\x00" + normalized).hexdigest()[:48]
    peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": address["accountId"]}},
            "podSelector": {"matchLabels": {prefix + "environment-id": address["environmentId"],
                                             prefix + "database-network": label}}}
    primary = {"cnpg.io/cluster": cluster, "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}
    require(annotations.get(prefix + "database-network-label") == label and policy.get("spec") == {
        "policyTypes": ["Ingress"], "podSelector": {"matchLabels": primary},
        "ingress": [{"from": [peer], "ports": [{"protocol": "TCP", "port": 5432}]}]},
        "PostgreSQL ingress must select this revision and only its primary")
    return cluster, intent["ClusterUID"], label


def verify_database_certificate(cluster, uid, live, certificate):
    name = cluster + "-server-tls"
    meta, status = live["metadata"], live["status"]
    tls = live["spec"]["certificates"]
    require(meta.get("name") == cluster and meta.get("uid") == uid and meta.get("namespace") == "prt-cnpg"
            and not meta.get("deletionTimestamp") and status.get("currentPrimary")
            and status.get("readyInstances", 0) >= 1
            and tls.get("serverCASecret") == "iori-cnpg-server-ca" and tls.get("serverTLSSecret") == name,
            "CNPG primary does not use the expected server identity")
    meta = certificate["metadata"]
    require(certificate.get("kind") == "Certificate" and meta.get("namespace") == "prt-cnpg" and meta.get("name") == name
            and not meta.get("deletionTimestamp") and meta.get("generation") == 1
            and meta.get("labels") == {"app.kubernetes.io/managed-by": "iori-controller"}
            and any(c.get("type") == "Ready" and c.get("status") == "True" and c.get("observedGeneration") == 1
                    for c in certificate.get("status", {}).get("conditions", []))
            and certificate["spec"] == {
                "secretName": name, "secretTemplate": {"labels": {"cnpg.io/reload": "true"}},
                "issuerRef": {"name": TENANT_DATABASE_ISSUER[1], "kind": "Issuer", "group": "cert-manager.io"},
                "dnsNames": [cluster + "-rw.prt-cnpg.svc"], "duration": "24h", "renewBefore": "8h",
                "privateKey": {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"},
                "usages": ["digital signature", "server auth"]},
            "unconfirmed PostgreSQL server certificate")


def verify_database_clients(cluster, live, server, items):
    # The server profile was verified independently. Client credentials have
    # distinct issuers and never inherit its DNS identity or serverAuth usage.
    tls = live["spec"]["certificates"]
    require(tls.get("clientCASecret") == "iori-cnpg-server-ca"
            and tls.get("replicationTLSSecret") == cluster + "-replication-tls",
            "PostgreSQL must use the installed replication client and CA")
    verified = []
    for suffix, issuer in TENANT_DATABASE_CLIENTS.items():
        common_name = cluster + "-" + suffix
        name = common_name + "-tls"
        matches = [item for item in items if item["metadata"].get("namespace") == "prt-cnpg"
                   and item["metadata"]["name"] == name]
        require(len(matches) == 1, "missing or duplicate tenant PostgreSQL client")
        client, = matches
        meta = client["metadata"]
        expected = dict(server["spec"], secretName=name, commonName=common_name,
                        issuerRef={"name": issuer, "kind": "Issuer", "group": "cert-manager.io"},
                        usages=["digital signature", "client auth"])
        del expected["dnsNames"]
        require(client["kind"] == "Certificate" and not meta.get("deletionTimestamp")
                and meta.get("generation") == 1 and meta.get("labels") == {"app.kubernetes.io/managed-by": "iori-controller"}
                and client["spec"] == expected
                and any(c.get("type") == "Ready" and c.get("status") == "True" and c.get("observedGeneration") == 1
                        for c in client.get("status", {}).get("conditions", [])),
                "unconfirmed PostgreSQL client certificate")
        verified.append(client)
    return verified


def web_spec(image, *, updated=False, observation=False):
    marker = "iori-next2" if updated else "iori-ready"
    port = 8081 if updated else 8080
    command, *args = readiness_listener(marker, port, observation=observation)
    return {"schemaVersion": "1", "components": [{
        "componentId": "app", "kind": "web", "replicas": 1, "image": image, "containerPort": port,
        "readinessProbe": {"port": port, "path": "/ready"},
        "command": {"values": [command]}, "args": {"values": args},
    }]}


def web_probe_ingress_time(page, start, end, probes):
    events = page.get("events")
    require(set(page) == {"start", "end", "limit", "events"}
            and all(type(page[key]) is int and page[key] == expected
                    for key, expected in (("start", start), ("end", end), ("limit", WEB_OBSERVATION_LOG_LIMIT)))
            and isinstance(events, list) and len(events) <= WEB_OBSERVATION_LOG_LIMIT,
            "ingress logs did not describe the requested window")
    matched = []
    for event in events:
        require(isinstance(event, dict)
                and set(event) == {"timestamp", "method", "status", "durationMs", "bytesReceived", "bytesSent"},
                "ingress logs did not contain the redacted event fields")
        timestamp = event["timestamp"]
        stamp = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z",
                             timestamp) if isinstance(timestamp, str) else None
        require(stamp is not None, "ingress logs did not contain a UTC event time")
        try:
            when = int(datetime.fromisoformat(stamp[1] + "+00:00").timestamp())
        except ValueError:
            raise AcceptanceFailure("ingress logs did not contain a valid event time") from None
        require(start <= when < end and all(type(event[key]) is int and event[key] >= 0
                                             for key in ("status", "durationMs", "bytesReceived", "bytesSent"))
                and (event["status"] == 0 or 100 <= event["status"] <= 599)
                and event["method"] in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
                                        "OPTIONS", "CONNECT", "TRACE", "OTHER"),
                "ingress logs did not contain a valid event in the requested window")
        # The CLI omits request paths. The probe body has a different size
        # from /ready, and only the times of the actual probe GETs qualify.
        event_ns = when * NANOSECONDS_PER_SECOND + int((stamp[2] or "").ljust(9, "0"))
        if (event["method"] == "GET" and event["status"] == 200 and event["bytesReceived"] == 0
                and event["bytesSent"] == len(WEB_OBSERVATION_BODY)
                and any(sent <= event_ns < completed for sent, completed in probes)):
            matched.append(when)
    return min(matched, default=None)


def web_probe_metrics(receipt, env, start, end, after):
    series = receipt.get("series")
    require(set(receipt) == {"environmentId", "series"} and receipt["environmentId"] == env
            and isinstance(series, list) and len(series) == 2,
            "top did not report both series for the requested environment")
    positive_requests, zero_errors = set(), set()
    series_fields = {"metric", "start", "end", "step", "samples"}
    for metric, entry in zip(("request-rate", "http-5xx-rate"), series):
        require(isinstance(entry, dict) and set(entry) in (series_fields, series_fields | {"coverage"})
                and entry["metric"] == metric
                and all(type(entry[key]) is int and entry[key] == expected for key, expected in (
                    ("start", start), ("end", end), ("step", WEB_OBSERVATION_STEP)))
                and isinstance(entry["samples"], list), "top changed the requested metric or time grid")
        coverage = entry.get("coverage")
        if "coverage" in entry:
            require(isinstance(coverage, list) and 1 <= len(coverage) <= 64, "invalid top coverage")
            previous = start - 1
            for interval in coverage:
                require(isinstance(interval, dict) and set(interval) == {"start", "end"}
                        and type(interval["start"]) is int and type(interval["end"]) is int
                        and previous < interval["start"] < interval["end"] <= end
                        and (interval["start"] - start) % WEB_OBSERVATION_STEP == 0
                        and (interval["end"] - start) % WEB_OBSERVATION_STEP == 0, "invalid top coverage interval")
                previous = interval["end"]
        previous = start if coverage is not None else start - 1
        for sample in entry["samples"]:
            require(isinstance(sample, dict) and set(sample) == {"timestamp", "value"}, "invalid top sample")
            when, value = sample["timestamp"], sample["value"]
            require(type(when) is int and previous < when <= end and (when - start) % WEB_OBSERVATION_STEP == 0
                    and type(value) in (int, float) and 0 <= value <= sys.float_info.max,
                    "top returned an invalid sample on the requested time grid")
            if coverage is not None:
                require(any(interval["start"] <= when - WEB_OBSERVATION_STEP and when <= interval["end"]
                            for interval in coverage), "top returned a sample outside confirmed coverage")
            previous = when
            if when > after:
                if metric == "request-rate" and value > 0:
                    positive_requests.add(when)
                if metric == "http-5xx-rate" and value == 0:
                    zero_errors.add(when)
    return bool(positive_requests & zero_errors)


# Pin the public names, peers and signing roles. The local test derives this
# digest from both packaged inventories. Installed acceptance needs no YAML parser.
CERTIFICATE_BINDINGS_SHA256 = "c96fe2072cf38fae922923cf1131c865bcbb8692e38bd97f5350ad52f272877c"


DATABASE_CERTIFICATE_BINDINGS_SHA256 = "edf971f804f1c252f223c6a0153172c528d33d19a89fd6fbba43c9ffc4720c27"
NATIVE_JOB_CERTIFICATE_BINDINGS_SHA256 = "7f96c25dfe72894285765ac8b45c47729d02e5c30cdee5a603e51f42d8bb450d"
ROOT_WEBHOOK_CERTIFICATES = {
    ("prt-cnpg", "cnpg-webhook"): "tls-cnpg-webhook-server",
    ("prt-observability", "victoria-webhook"): "tls-victoria-operator-webhook-server",
    ("prt-kyverno", "kyverno-admission"): "tls-kyverno-admission-server",
    ("prt-kyverno", "kyverno-cleanup"): "tls-kyverno-cleanup-server",
}
TENANT_DATABASE_ISSUER = ("prt-cnpg", "bao-iori-cnpg-tenant-server")
TENANT_DATABASE_CLIENTS = {"replication": "bao-iori-cnpg-replication-client",
                           "migration-broker": "bao-iori-cnpg-migration-broker-client"}


def certificate_bindings_digest(items):
    records = []
    for obj in items:
        kind, meta, spec = obj["kind"], obj["metadata"], obj["spec"]
        if kind == "Issuer":
            if "vault" in spec:
                vault = spec["vault"]
                auth = vault["auth"]["kubernetes"]
                identity = (vault["path"], auth["mountPath"], auth["role"], auth["serviceAccountRef"]["name"])
            else:
                identity = (sorted(spec), spec.get("ca", {}).get("secretName"))
        else:
            identity = (spec["issuerRef"]["name"], spec["secretName"], spec.get("isCA", False),
                        spec.get("commonName", ""), sorted(spec.get("usages", ())),
                        sorted(spec.get("dnsNames", ())), sorted(spec.get("ipAddresses", ())),
                        sorted(spec.get("uris", ())), sorted(spec.get("emailAddresses", ())))
        records.append((meta["namespace"], kind, meta["name"], identity))
    data = json.dumps(sorted(records), separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


MANAGED_HTTPS_IDS = tuple(re.compile(prefix + r"[0-9a-hjkmnp-tv-z]{17}")
                          for prefix in ("acc", "prj", "iap-", "ien-"))
MANAGED_HTTPS_UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MANAGED_HTTPS_NAMESPACE_UID = "iori.pro-robotech.io/route-namespace-uid"
MANAGED_HTTPS_APPLICATION = "iori.pro-robotech.io/application-id"
MANAGED_HTTPS_ATTEMPT = "iori.pro-robotech.io/route-issuer-attempt"
MANAGED_HTTPS_ISSUANCE_TIMEOUT = 180
MANAGED_HTTPS_DIAGNOSTIC_INTERVAL = 6
MANAGED_HTTPS_ENVOY_NAMESPACE = "prt-envoy"
MANAGED_HTTPS_ENVOY_DNS = ".prt-envoy.svc.cluster.local"
MANAGED_HTTPS_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----")
PUBLIC_CA_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]{64}\n)*"
    r"(?:[A-Za-z0-9+/]{4}){0,15}(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)"
    r"\n-----END CERTIFICATE-----"
)
MANAGED_HTTPS_CONDITION_REASONS = frozenset({
    "VaultError", "DoesNotExist", "Issuing", "Pending", "Failed", "Denied", "Issued",
    "IncorrectIssuer", "SecretMismatch", "InvalidCertificate", "InvalidRequest", "Expired",
})
MANAGED_HTTPS_VAULT_CODE = re.compile(r"\b(?:HTTP(?: status)? |Code: )(400|401|403|404|429|500|502|503|504)\b")
NOTES_SCENARIO = "notes"
NOTES_MIGRATION_MARKER = "iori-notes migration committed"
NOTES_MIGRATION_LOG = re.compile(r"[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} "
                                 + re.escape(NOTES_MIGRATION_MARKER))
JOB_SCENARIO = "job"
JOB_APPLICATION = "alpine-job"
JOB_ENVIRONMENT = "one-shot"
JOB_MANIFEST = "first-job.json"
JOB_APPLY_TIMEOUT = 600
ACCEPTANCE_SCENARIOS = ("worker", "web", "promote", "catalog", "account-replay", "web-update", "revocation",
                        "database", JOB_SCENARIO, NOTES_SCENARIO)
ADMIN_AUTH_CONTEXT_SCENARIO = "admin-auth-context"
ENV_GRANT_SCENARIO = "env-grant"
DATABASE_SCENARIO = "database"
REVOCATION_OBSERVATION_SECONDS = 8 * 60
IORI_API_LABELS = "app.kubernetes.io/name=iori-api,app.kubernetes.io/instance=iori-api"
IORI_PROXY_LABELS = "app.kubernetes.io/name=iori-proxy,app.kubernetes.io/instance=iori-proxy"
WORKLOAD_ENVIRONMENT_LABEL = "iori.pro-robotech.io/environment-id"
WORKLOAD_REVISION_ANNOTATION = "iori.pro-robotech.io/spec-revision"


def workload_use_denial_ref(address, revision, uid, subject_id, kind, reference, *,
                            installation="iori-mvp", cluster="iori-kind", component="app", assignment="1"):
    # Keep this field order and the NUL framing in sync with RuntimeBindingRequest.denialRef.
    fields = ("iori/workload-use-denial/v1", installation, cluster, *(address[key] for key in ADDRESS_KEYS),
              component, assignment, revision, uid, subject_id, kind, reference["id"], reference["version"])
    return "sha256:" + hashlib.sha256("\x00".join(fields).encode()).hexdigest()


def workload_use_denial_logged(logs, decision_ref, started, ended):
    # The deployed API uses Go's default slog handler. kubectl adds the first timestamp.
    record = re.compile(rb"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z) "
                        rb"[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} "
                        rb"WARN Kaname denied workload use decision_ref=" + re.escape(decision_ref.encode()))
    for line in logs.splitlines():
        match = record.fullmatch(line)
        if match:
            try:
                timestamp = datetime.fromisoformat(match[1].decode()[:-1] + "+00:00")
            except ValueError:
                continue
            if started <= timestamp <= ended:
                return True
    return False


def managed_https_uid(value):
    return isinstance(value, str) and MANAGED_HTTPS_UID.fullmatch(value) and value != "00000000-0000-0000-0000-000000000000"


def managed_https_address(raw):
    parts = raw.split("/")
    require(len(parts) == len(MANAGED_HTTPS_IDS) and all(pattern.fullmatch(part) for pattern, part in zip(MANAGED_HTTPS_IDS, parts)),
            "expected --managed-https-route ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT")
    return tuple(parts)


def verified_bundle_ca(source, target, namespace, name, key):
    """Only published Bundle bytes may establish trust for acceptance traffic."""
    sm = source.get("metadata", {})
    ann = sm.get("annotations", {})
    data = source.get("data", {})
    original = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("ascii")
    require(source.get("kind") == "ConfigMap" and source.get("apiVersion") == "v1"
            and source.get("immutable") is True and not source.get("binaryData")
            and sm.get("name") == "openbao-trust-source" and sm.get("namespace") == "prt-trust-manager"
            and managed_https_uid(sm.get("uid")) and sm.get("resourceVersion")
            and not sm.get("deletionTimestamp") and not sm.get("ownerReferences")
            and sm.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm"
            and ann.get("meta.helm.sh/release-name") == "trust-manager"
            and ann.get("meta.helm.sh/release-namespace") == "prt-trust-manager"
            and ann.get("iori.pro-robotech.io/openbao-pki-uid") == sm.get("uid")
            and ann.get("iori.pro-robotech.io/openbao-pki-sha256") == hashlib.sha256(original).hexdigest(),
            "expected the sealed trust-manager source for OpenBao")
    require(all(isinstance(pem, str) and PUBLIC_CA_PEM.fullmatch(pem) for pem in data.values()),
            "expected canonical CA certificates without a trailing LF in the sealed trust-manager source")
    meta = target.get("metadata", {})
    owners = meta.get("ownerReferences", [])
    owner = owners[0] if len(owners) == 1 else {}
    pem = target.get("data", {}).get("ca.crt")
    require(target.get("kind") == "ConfigMap" and target.get("apiVersion") == "v1"
            and not target.get("immutable") and not target.get("binaryData") and not meta.get("deletionTimestamp")
            and meta.get("name") == name and meta.get("namespace") == namespace
            and managed_https_uid(meta.get("uid")) and meta.get("resourceVersion")
            and meta.get("labels", {}).get("trust.cert-manager.io/bundle") == name
            and owner.get("apiVersion") == "trust.cert-manager.io/v1alpha1" and owner.get("kind") == "Bundle"
            and owner.get("name") == name and managed_https_uid(owner.get("uid"))
            and owner.get("controller") is True and owner.get("blockOwnerDeletion") is True
            and isinstance(pem, str) and pem == data.get(key) and len(target["data"]) == 1
            and PUBLIC_CA_PEM.fullmatch(pem)
            and meta.get("annotations", {}).get("trust.cert-manager.io/hash") == hashlib.sha256(pem.encode()).hexdigest(),
            f"expected the verified public CA in {namespace}/{name}")
    return pem


def read_bundle_ca(read, namespace, name, key):
    return verified_bundle_ca(read("configmap", "openbao-trust-source", "-n", "prt-trust-manager"),
                              read("configmap", name, "-n", namespace), namespace, name, key)


def expected_managed_https_certificates(read, targets):
    transport = read_bundle_ca(read, "prt-openbao", "trust-openbao-server", "openbao-server.ca.crt")
    expected = {}
    for raw in targets:
        account, project, app, env = managed_https_address(raw)
        namespace = read("namespace", account)
        deployment = read("deployment", env, "-n", account)
        ns_meta, dep_meta = namespace["metadata"], deployment["metadata"]
        ns_uid, dep_uid = ns_meta.get("uid"), dep_meta.get("uid")
        require(namespace.get("apiVersion") == "v1" and namespace.get("kind") == "Namespace"
                and ns_meta.get("name") == account and not ns_meta.get("deletionTimestamp")
                and namespace.get("status", {}).get("phase") == "Active" and managed_https_uid(ns_uid),
                "expected the active managed HTTPS account namespace")
        require(deployment.get("apiVersion") == "apps/v1" and deployment.get("kind") == "Deployment"
                and dep_meta.get("name") == env and dep_meta.get("namespace") == account and not dep_meta.get("deletionTimestamp")
                and managed_https_uid(dep_uid) and dep_uid != ns_uid
                and deployment["spec"]["template"]["spec"].get("serviceAccountName") == app
                and deployment["spec"]["selector"]["matchLabels"].get("iori.pro-robotech.io/environment-id") == env,
                "expected the active Deployment for the exact managed HTTPS address")
        # Match PlanManagedHTTPSRoute for Kind's app component and internal Envoy Service.
        payload = "\0".join(("iori-managed-https-v1", "iori-mvp", "iori-kind", account, project, app, env, "app"))
        route = "iori-web-" + hashlib.sha256(payload.encode("ascii")).hexdigest()[:32]
        require((account, route) not in expected, "duplicate expected managed HTTPS route")
        expected[account, route] = (ns_uid, dep_uid, app, env, base64.b64encode(transport.encode("ascii")).decode("ascii"))
    return expected


def managed_https_resource_ready(obj):
    generation = obj["metadata"].get("generation")
    return type(generation) is int and generation > 0 and any(
        condition.get("type") == "Ready" and condition.get("status") == "True"
        and condition.get("observedGeneration") == generation for condition in obj.get("status", {}).get("conditions", [])
    )


def managed_https_condition(obj, kind, *, generation=None):
    conditions = [row for row in obj.get("status", {}).get("conditions", []) if row.get("type") == kind]
    if len(conditions) == 1:
        condition = conditions[0]
        observed = condition.get("observedGeneration")
        if generation is None or (type(generation) is int and type(observed) is int and observed == generation > 0):
            return condition
    return {}


def managed_https_condition_diagnostic(stage, condition):
    reason = condition.get("reason")
    if not isinstance(reason, str) or reason not in MANAGED_HTTPS_CONDITION_REASONS:
        return stage
    detail = condition.get("message")
    detail = detail[:4096] if isinstance(detail, str) else ""
    code = None
    # cert-manager uses generic Ready reasons for Vault failures. Classify its
    # fixed prefixes in memory and emit only the phase and allowlisted status.
    if reason in {"VaultError", "Pending"}:
        if "while requesting a token for the service account " in detail:
            stage = "token_request"
            if " is forbidden:" in detail:
                code = "403"
                if ("ValidatingAdmissionPolicy 'managed-https-issuer-token.iori.pro-robotech.io'" in detail
                        and " denied request:" in detail):
                    stage = "token_request_policy"
        elif "while requesting a Vault token using the Kubernetes auth:" in detail:
            stage = "vault_login"
        elif reason == "VaultError" and detail.startswith("Failed to verify Vault is initialized and unsealed:"):
            stage = "vault_health"
    elif reason == "Failed" and detail.startswith("Vault failed to sign certificate:"):
        stage = "vault_sign"
    if stage in {"vault_login", "vault_health", "vault_sign"}:
        match = MANAGED_HTTPS_VAULT_CODE.search(detail)
        code = match[1] if match else None
    return f"{stage} reason={reason}" + (f" code={code}" if code else "")


def verify_managed_https_certificates(items, expected):
    resources = {}
    for (ns, route), (ns_uid, dep_uid, app, env, ca) in expected.items():
        issuer_name, cert_name = "bao-" + route, route + "-tls"
        owner = {"apiVersion": "apps/v1", "kind": "Deployment", "name": env, "uid": dep_uid}
        namespace_annotation = {MANAGED_HTTPS_NAMESPACE_UID: ns_uid}
        issuer_spec = {"vault": {"server": "https://openbao.prt-openbao.svc.cluster.local:8200",
                                 "namespace": "iori-managed-https", "path": f"pki-managed-https/sign/{ns}-{route}",
                                 "caBundle": ca, "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-managed-https",
                                 "role": issuer_name, "serviceAccountRef": {"name": route}}}}}
        cert_spec = {"dnsNames": [f"{route}.prt-envoy.svc.cluster.local"], "secretName": cert_name,
                     "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": issuer_name},
                     "duration": "24h0m0s", "renewBefore": "8h0m0s", "revisionHistoryLimit": 3,
                     "privateKey": {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"},
                     "usages": ["digital signature", "server auth"]}
        resources[ns, "Issuer", issuer_name] = (owner, namespace_annotation, issuer_spec)
        resources[ns, "Certificate", cert_name] = (owner, {**namespace_annotation, MANAGED_HTTPS_APPLICATION: app,
                  "iori.pro-robotech.io/managed-route-id": route}, cert_spec)
    seen = set()
    for obj in items:
        meta, kind = obj["metadata"], obj["kind"]
        identity = (meta["namespace"], kind, meta["name"])
        require(identity in resources, "unexpected or duplicate managed HTTPS certificate or issuer")
        owner, annotations, spec = resources.pop(identity)
        uid = meta.get("uid")
        generation = meta.get("generation")
        require(obj.get("apiVersion") == "cert-manager.io/v1" and not meta.get("deletionTimestamp")
                and managed_https_uid(uid) and uid not in seen and uid not in (owner["uid"], annotations[MANAGED_HTTPS_NAMESPACE_UID])
                and meta.get("ownerReferences") == [owner] and type(generation) is int and generation > 0,
                "managed HTTPS certificate or issuer has an unexpected Kubernetes lifetime")
        seen.add(uid)
        observed_annotations = dict(meta.get("annotations", {}))
        if kind == "Issuer":
            require(managed_https_uid(observed_annotations.pop(MANAGED_HTTPS_ATTEMPT, None)),
                    "managed HTTPS issuer has no owner attempt")
        observed_spec = dict(obj["spec"])
        if kind == "Certificate":
            # Permit only the defaults already accepted by the native observer.
            for field, default in (("isCA", False), ("encodeUsagesInRequest", True)):
                if observed_spec.get(field) is default:
                    observed_spec.pop(field)
        require(observed_annotations == annotations and observed_spec == spec,
                "managed HTTPS certificate or issuer differs from the exact route binding")
        require(managed_https_resource_ready(obj), "managed HTTPS certificate or issuer has no current Ready condition")
    require(not resources, "missing managed HTTPS certificate or issuer for an expected route")


def verify_managed_https_service(service, gateway_class, account, route):
    class_meta = gateway_class["metadata"]
    class_uid = class_meta.get("uid")
    require(gateway_class.get("apiVersion") == "gateway.networking.k8s.io/v1" and gateway_class.get("kind") == "GatewayClass"
            and class_meta.get("name") == "envoy" and managed_https_uid(class_uid) and not class_meta.get("deletionTimestamp")
            and gateway_class["spec"].get("controllerName") == "gateway.envoyproxy.io/prt-envoy",
            "managed HTTPS requires the installed Envoy GatewayClass")
    meta, spec = service["metadata"], service["spec"]
    expected_owner = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "name": "envoy", "uid": class_uid}
    owners = [{key: owner.get(key) for key in expected_owner} for owner in meta.get("ownerReferences", [])]
    labels = {"gateway.envoyproxy.io/owning-gateway-name": route, "gateway.envoyproxy.io/owning-gateway-namespace": account}
    ports, cluster_ips = spec.get("ports", []), spec.get("clusterIPs", [])
    require(service.get("apiVersion") == "v1" and service.get("kind") == "Service" and meta.get("name") == route
            and meta.get("namespace") == MANAGED_HTTPS_ENVOY_NAMESPACE and managed_https_uid(meta.get("uid"))
            and not meta.get("deletionTimestamp") and owners == [expected_owner]
            and all(meta.get("labels", {}).get(key) == value and spec.get("selector", {}).get(key) == value
                    for key, value in labels.items())
            and spec.get("type") == "ClusterIP" and not spec.get("externalName") and not spec.get("externalIPs")
            and len(ports) == 1 and ports[0].get("port") == 443 and ports[0].get("protocol") == "TCP"
            and type(ports[0].get("targetPort")) is int and 0 < ports[0]["targetPort"] <= 65535
            and 1 <= len(cluster_ips) <= 2 and spec.get("clusterIP") == cluster_ips[0],
            "managed HTTPS did not have the exact Envoy front Service on port 443")
    for value in cluster_ips:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise AcceptanceFailure("managed HTTPS front Service has an invalid ClusterIP") from None
        require(not ip.is_unspecified and not ip.is_multicast and not ip.is_loopback,
                "managed HTTPS front Service has an invalid ClusterIP")


@dataclass(frozen=True)
class ReadyWebPod:
    namespace: str
    name: str
    uid: str
    image: str
    port: int


def current_web_pod(obj, account, app, env, revision, image, port):
    meta, spec, status = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    annotations = meta.get("annotations", {})
    containers = [container for container in spec.get("containers", []) if container.get("name") == "app"]
    return (obj.get("apiVersion") == "v1" and obj.get("kind") == "Pod"
            and meta.get("namespace") == account and meta.get("name") and managed_https_uid(meta.get("uid"))
            and not meta.get("deletionTimestamp") and status.get("phase") == "Running"
            and meta.get("labels", {}).get("iori.pro-robotech.io/environment-id") == env
            and annotations.get("iori.pro-robotech.io/spec-revision") == revision
            and annotations.get("iori.pro-robotech.io/assignment-generation") == "1"
            and spec.get("serviceAccountName") == app and len(containers) == 1
            and containers[0].get("image") == image
            and containers[0].get("ports") == [{"containerPort": port, "protocol": "TCP"}]
            and [condition["status"] for condition in status.get("conditions", []) if condition.get("type") == "Ready"] == ["True"])


def managed_https_owner(meta, api_version, kind, *, controller):
    references = meta.get("ownerReferences", [])
    require(len(references) == 1 and references[0].get("apiVersion") == api_version
            and references[0].get("kind") == kind and managed_https_uid(references[0].get("uid"))
            and references[0].get("name") and references[0].get("controller", False) is controller,
            f"managed HTTPS expected its exact {kind} owner")
    return references[0]


def current_managed_https_conditions(conditions, generation, *types):
    return (type(generation) is int and generation > 0 and all(
        [(row.get("status"), type(row.get("observedGeneration")), row.get("observedGeneration"))
         for row in conditions if row.get("type") == condition] == [("True", int, generation)] for condition in types))


MANAGED_HTTPS_GATEWAY_VERSION = "gateway.networking.k8s.io/v1"
MANAGED_HTTPS_BACKENDS = (
    ("service", "-upstream", "Service", "v1"), ("networkpolicy", "", "NetworkPolicy", "networking.k8s.io/v1"),
    ("httproutes.gateway.networking.k8s.io", "", "HTTPRoute", MANAGED_HTTPS_GATEWAY_VERSION),
)


MANAGED_ACCESS_BINDING = "gateway.envoyproxy.io/iori-observability-binding"
MANAGED_ROUTE_CREATOR = re.compile(r"iori-managed-https-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})")


def managed_access_binding(kind, metadata, route, address, namespace_uid, deployment_uid):
    # Recompute from the expected installation and the original field manager.
    # A port update has its own manager and cannot establish another lifetime.
    parts = ["iori.gateway.access.v2", "iori-mvp", "iori-kind", *managed_https_address(address),
             "app", namespace_uid, route]
    if kind == "HTTPRoute":
        entries = metadata.get("managedFields")
        require(isinstance(entries, list) and all(isinstance(entry, dict) for entry in entries),
                "managed HTTPS HTTPRoute has no field ownership evidence")
        creators = []
        for entry in entries:
            fields = entry.get("fieldsV1") or {}
            annotations = fields.get("f:metadata", {}).get("f:annotations", {})
            if "f:" + MANAGED_ACCESS_BINDING not in annotations:
                continue
            creator = MANAGED_ROUTE_CREATOR.fullmatch(entry.get("manager", ""))
            require(creator and entry.get("operation") == "Update" and entry.get("fieldsType") == "FieldsV1"
                    and entry.get("apiVersion") == MANAGED_HTTPS_GATEWAY_VERSION and not entry.get("subresource"),
                    "managed HTTPS HTTPRoute has a different access log owner")
            creators.append(creator[1])
        require(len(creators) == 1, "managed HTTPS HTTPRoute requires one create operation for its access log binding")
        parts.extend(("HTTPRoute", deployment_uid, creators[0]))
    else:
        require(kind == "Gateway", "unexpected managed access log binding")
        parts.append("Gateway")
    return hashlib.sha256("\0".join(parts).encode("ascii")).hexdigest()


def managed_https_backend_metadata(obj, api_version, kind, account, name):
    meta = obj.get("metadata", {})
    require(obj.get("kind") == kind and obj.get("apiVersion") == api_version and meta.get("namespace", "") == account
            and meta.get("name") == name and managed_https_uid(meta.get("uid")) and not meta.get("deletionTimestamp"),
            f"managed HTTPS {kind} differs from its expected address")
    return meta


def managed_https_port_matches(service, policy, http_route, service_name, port):
    ports, ingress, rules = service.get("ports", []), policy.get("ingress", []), http_route.get("rules", [])
    return (len(ports) == 1 and ports[0].get("port") == port and ports[0].get("targetPort") == port
            and len(ingress) == 1 and ingress[0].get("ports") == [{"port": port, "protocol": "TCP"}]
            and len(rules) == 1 and len(rules[0].get("backendRefs", [])) == 1
            and rules[0]["backendRefs"][0].get("name") == service_name and rules[0]["backendRefs"][0].get("port") == port)


def managed_https_gateway_pending(gateway, http_route, account, route):
    group = MANAGED_HTTPS_GATEWAY_VERSION.split("/", 1)[0]
    dns = route + MANAGED_HTTPS_ENVOY_DNS
    listener = gateway["spec"].get("listeners", [])
    require(gateway["spec"].get("gatewayClassName") == "envoy" and len(listener) == 1
            and {key: listener[0].get(key) for key in ("name", "hostname", "protocol", "port")}
            == {"name": "https", "hostname": dns, "protocol": "HTTPS", "port": 443},
            "managed HTTPS Gateway does not bind the exact HTTPS listener")
    tls = listener[0].get("tls", {})
    refs = tls.get("certificateRefs", [])
    require(tls.get("mode") == "Terminate" and len(refs) == 1 and refs[0].get("kind", "Secret") == "Secret"
            and refs[0].get("group", "") == "" and refs[0].get("namespace", account) == account
            and refs[0].get("name") == route + "-tls",
            "managed HTTPS Gateway does not use the exact certificate")

    def own_parent(ref):
        return (ref.get("group", group) == group and ref.get("kind", "Gateway") == "Gateway"
                and ref.get("namespace", account) == account and ref.get("name") == route
                and ref.get("sectionName") == "https" and ref.get("port", 443) == 443)

    spec = http_route["spec"]
    parents = spec.get("parentRefs", [])
    require(spec.get("hostnames") == [dns] and len(parents) == 1 and own_parent(parents[0]),
            "managed HTTPS HTTPRoute does not bind the exact hostname and Gateway")
    backends = spec.get("rules", [])
    if len(backends) != 1 or len(backends[0].get("backendRefs", [])) != 1:
        return "backend_port"
    backend = backends[0]["backendRefs"][0]
    require(backend.get("namespace", account) == account and backend.get("group", "") == ""
            and backend.get("kind", "Service") == "Service" and backend.get("name") == route + "-upstream"
            and backend.get("weight", 1) == 1 and not backend.get("filters") and not backends[0].get("filters")
            and backends[0].get("matches", []) in ([], [{"path": {"type": "PathPrefix", "value": "/"}}]),
            "managed HTTPS HTTPRoute does not use the exact backend Service")

    gateway_status, route_status = gateway.get("status", {}), http_route.get("status", {})
    generation, route_generation = gateway["metadata"].get("generation"), http_route["metadata"].get("generation")
    listeners = gateway_status.get("listeners", [])
    active_parent = route_status.get("parents", [])
    if not (current_managed_https_conditions(gateway_status.get("conditions", []), generation, "Accepted", "Programmed")
            and len(listeners) == 1 and listeners[0].get("name") == "https" and listeners[0].get("attachedRoutes") == 1
            and current_managed_https_conditions(listeners[0].get("conditions", []), generation, "Accepted", "ResolvedRefs", "Programmed")):
        return "gateway_status"
    if not (len(active_parent) == 1 and own_parent(active_parent[0].get("parentRef", {}))
            and active_parent[0].get("controllerName") == "gateway.envoyproxy.io/prt-envoy"
            and current_managed_https_conditions(active_parent[0].get("conditions", []), route_generation, "Accepted", "ResolvedRefs")):
        return "http_route_status"
    return None


PUBLIC_GATEWAY = "iori-gateway"
PUBLIC_GATEWAY_CONTROLLER = "gateway.envoyproxy.io/prt-envoy"
PUBLIC_GATEWAY_LABELS = {"app.kubernetes.io/name": PUBLIC_GATEWAY, "app.kubernetes.io/instance": PUBLIC_GATEWAY}
PUBLIC_GATEWAY_ROUTE_NAMES = {"primary": "iori-api", "registration": "iori-registration-login", "vault": "iori-vault-login"}


def installed_object(obj, version, kind, namespace, name, release=None):
    meta = obj.get("metadata", {})
    require(obj.get("apiVersion") == version and obj.get("kind") == kind and meta.get("namespace") == namespace
            and meta.get("name") == name and managed_https_uid(meta.get("uid")) and not meta.get("deletionTimestamp"),
            f"unexpected {namespace}/{name} {kind} identity")
    if release:
        annotations = meta.get("annotations", {})
        require(meta.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm"
                and annotations.get("meta.helm.sh/release-name") == release
                and annotations.get("meta.helm.sh/release-namespace") == namespace and not meta.get("ownerReferences"),
                f"unexpected {namespace}/{name} {kind} Helm owner")
    return meta


KIND_IMAGE_UPSTREAM = "deploy/kind-mvp/prerequisites/upstream/"
KIND_IMAGE_DIGEST = r"sha256:[0-9a-f]{64}"
KIND_IMAGE_TAG = r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}"

# The guide supplies versions and digests. Keep the role-to-repository and
# publication mode explicit so a valid digest for another role cannot stand in.
KIND_PROVIDER_IMAGE_SOURCES = {
    "cnpg-kaname-postgresql": "ghcr.io/cloudnative-pg/postgresql:16.",
    "cnpg-iori-postgresql": "ghcr.io/cloudnative-pg/postgresql:18.",
    "kyverno-admission": "reg.kyverno.io/kyverno/kyverno:",
    "kyverno-pre": "reg.kyverno.io/kyverno/kyvernopre:",
    "kyverno-background": "reg.kyverno.io/kyverno/background-controller:",
    "kyverno-cleanup": "reg.kyverno.io/kyverno/cleanup-controller:",
    "kyverno-reports": "reg.kyverno.io/kyverno/reports-controller:",
}
KIND_UPSTREAM_IMAGE_SOURCES = {
    "kube-apiserver": ("registry.k8s.io/kube-apiserver:", "oci"),
    "kube-controller-manager": ("registry.k8s.io/kube-controller-manager:", "oci"),
    "kube-scheduler": ("registry.k8s.io/kube-scheduler:", "oci"),
    "etcd": ("registry.k8s.io/etcd:", "oci"),
    "kube-proxy": ("registry.k8s.io/kube-proxy:", "oci"),
    "coredns": ("registry.k8s.io/coredns/coredns:", "oci"),
    "cert-manager-controller": ("quay.io/jetstack/cert-manager-controller", "oci"),
    "cert-manager-webhook": ("quay.io/jetstack/cert-manager-webhook", "oci"),
    "cert-manager-cainjector": ("quay.io/jetstack/cert-manager-cainjector", "oci"),
    "cert-manager-startupapicheck": ("quay.io/jetstack/cert-manager-startupapicheck", "oci"),
    "trust-manager": ("quay.io/jetstack/trust-manager", "manifest"),
    "openbao-agent-envoy": ("ghcr.io/openbao/openbao:", "single-manifest"),
    "zot-registry": ("ghcr.io/project-zot/zot-linux-amd64:", "single-manifest"),
    "cnpg-generated-bootstrap": ("ghcr.io/cloudnative-pg/cloudnative-pg:", "manifest"),
    "kaname-mailbox": ("ghcr.io/axllent/mailpit:", "manifest"),
    "envoy-dataplane": ("docker.io/envoyproxy/envoy:", "manifest"),
    "victoria-operator": ("docker.io/victoriametrics/operator:", "manifest"),
    "victoria-logs": ("docker.io/victoriametrics/victoria-logs", "manifest"),
    "victoria-metrics": ("docker.io/victoriametrics/victoria-metrics", "manifest"),
    "vmagent": ("docker.io/victoriametrics/vmagent", "direct-manifest"),
    "vmagent-reloader": ("docker.io/victoriametrics/operator", "direct-manifest"),
    "kyverno-tests": ("ghcr.io/kyverno/readiness-checker:", "direct-index"),
}
KIND_RELEASE_IMAGES = {
    "IORI_ADAPTER_IMAGE": "iori-adapter",
    "IORI_ADMIN_IMAGE": "iori-admin",
    "IORI_CONTROLLER_IMAGE": "iori-controller",
    "IORI_API_IMAGE": "iori-api",
    "IORI_PROJECTION_IMAGE": "iori-vault-projection-owner",
    "IORI_WAL_IMAGE": "iori-wal-owner",
}
KIND_IMAGE_VARIABLES_HEADER = "| Переменная | Образ или digest linux/amd64 |"
KIND_PROVIDER_IMAGES_HEADER = "| Исходный репозиторий и тег | SHA-256 индекса | Путь в сборочном реестре и digest манифеста |"
KIND_UPSTREAM_IMAGES_HEADER = "| Исходный образ | Индекс поставщика | Манифест linux/amd64 | Точный образ для загрузки |"


def kind_image_package_file(package, name):
    path = package / name
    try:
        require(path.resolve() == path and path.is_file(), f"missing or indirect image evidence: {name}")
        return path.read_bytes()
    except (OSError, RuntimeError):
        raise AcceptanceFailure(f"cannot read image evidence: {name}") from None


def kind_image_checksums(package):
    sums = {}
    try:
        lines = kind_image_package_file(package, "SHA256SUMS").decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise AcceptanceFailure("invalid image package SHA256SUMS") from None
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([a-zA-Z0-9_.+/-]+)", line)
        require(match, "invalid image package SHA256SUMS entry")
        digest, name = match.groups()
        require(all(part not in ("", ".", "..") for part in name.split("/")) and name not in sums,
                "invalid or duplicate image package checksum path")
        sums[name] = digest
    return sums


def kind_image_section(document, name):
    start, end = f"<!-- package:{name} -->", f"<!-- /package:{name} -->"
    if name == "inputs":
        end = "<!-- package:end -->"
    require(document.count(start) == 1 and document.count(end) == 1 and document.index(start) < document.index(end),
            f"missing or duplicate Kind image section: {name}")
    return document.split(start, 1)[1].split(end, 1)[0]


def kind_image_table(document, header):
    rows = re.findall(r"^" + re.escape(header) + r"\n\|[-|]+\|\n((?:\|[^\n]*\n)+)", document, re.MULTILINE)
    require(document.splitlines().count(header) == len(rows) == 1, "missing or duplicate Kind image table")
    columns = header.count(" | ") + 1
    for line in rows[0].splitlines():
        require(line.startswith("| ") and line.endswith(" |"), "invalid Kind image row")
        cells = line[2:-2].split(" | ")
        require(len(cells) == columns, "invalid Kind image columns")
        yield cells


def kind_image_code(cell):
    match = re.fullmatch(r"`([^`\s]+)`", cell)
    require(match, "invalid Kind image value")
    return match[1]


def kind_image_link(cell):
    match = re.fullmatch(r"\[`([^`\s]+)`\]\(\.\./\.\./(" + re.escape(KIND_IMAGE_UPSTREAM)
                         + r"[a-z0-9.-]+\.json)\)", cell)
    require(match, "invalid Kind upstream image evidence link")
    return match.groups()


def kind_image_source(cell, source_prefix):
    repository, tagged, tag_prefix = source_prefix.partition(":")
    source = kind_image_code(cell)
    if tagged:
        image_repository, _, tag = source.partition(":")
        require(image_repository == repository and re.fullmatch(KIND_IMAGE_TAG, tag) and tag.startswith(tag_prefix),
                f"unexpected Kind upstream source: {repository}")
    else:
        require(source == repository, f"unexpected Kind upstream source: {repository}")
    return source


def kind_image_amd64(index, role):
    index = console_json_object(index)
    entries = index.get("manifests")
    require(isinstance(entries, list) and all(isinstance(entry, dict)
            and isinstance(entry.get("platform", {}), dict) for entry in entries),
            f"invalid Kind image index: {role}")
    children = [entry for entry in entries if entry.get("platform", {}).get("os") == "linux"
                and entry["platform"].get("architecture") == "amd64"]
    require(len(children) == 1 and isinstance(children[0].get("digest"), str)
            and re.fullmatch(KIND_IMAGE_DIGEST, children[0]["digest"]),
            f"expected one linux/amd64 image in Kind package: {role}")
    return children[0]


def kind_upstream_image_pins(document, registry, site_asset, sums):
    seen = set()
    for source_cell, index_cell, image_cell in kind_image_table(document, KIND_PROVIDER_IMAGES_HEADER):
        index_digest, index = kind_image_link(index_cell)
        role = index.removeprefix(KIND_IMAGE_UPSTREAM).removesuffix(".json")
        require(role in KIND_PROVIDER_IMAGE_SOURCES and role not in seen, "unexpected or duplicate Kind provider image")
        seen.add(role)
        source = kind_image_source(source_cell, KIND_PROVIDER_IMAGE_SOURCES[role])
        child = kind_image_amd64(site_asset(index), role)
        expected = f"iori/upstream/{source}@{child['digest']}"
        require(index_digest == "sha256:" + sums[index]
                and child.get("mediaType") == "application/vnd.oci.image.manifest.v1+json"
                and kind_image_code(image_cell) == expected, f"Kind provider image differs from checked index: {role}")
        yield role, f"{registry}/{expected}"
    require(seen == KIND_PROVIDER_IMAGE_SOURCES.keys(), "incomplete Kind provider image table")

    seen.clear()
    for source_cell, index_cell, manifest_cell, image_cell in kind_image_table(document, KIND_UPSTREAM_IMAGES_HEADER):
        manifest_digest, manifest = kind_image_link(manifest_cell)
        role = manifest.removeprefix(KIND_IMAGE_UPSTREAM).removesuffix(".manifest.json")
        require(role in KIND_UPSTREAM_IMAGE_SOURCES and role not in seen and manifest.endswith(".manifest.json"),
                "unexpected or duplicate Kind upstream image")
        seen.add(role)
        source_prefix, mode = KIND_UPSTREAM_IMAGE_SOURCES[role]
        source = kind_image_source(source_cell, source_prefix)
        raw = site_asset(manifest)
        require(manifest_digest == "sha256:" + sums[manifest], f"unexpected Kind image manifest digest: {role}")
        base = KIND_IMAGE_UPSTREAM + role
        if mode == "single-manifest":
            require(index_cell == "—", f"unexpected Kind image index: {role}")
        else:
            index_digest, index = kind_image_link(index_cell)
            require(index == base + ".index.json", f"unexpected Kind image index path: {role}")
            child = kind_image_amd64(site_asset(index), role)
            require(index_digest == "sha256:" + sums[index] and child["digest"] == manifest_digest
                    and child.get("size") == len(raw) and child.get("mediaType") == console_json_object(raw).get("mediaType"),
                    f"Kind image manifest differs from checked index: {role}")
        published = {"oci": ".oci.json", "direct-index": ".index.json"}.get(mode, ".manifest.json")
        image, evidence = kind_image_link(image_cell)
        require(evidence == base + published, f"unexpected Kind image publication evidence: {role}")
        site_asset(evidence)
        repository = source if mode.startswith("direct-") else f"{registry}/iori/upstream/{source}"
        require(image == f"{repository}@sha256:{sums[evidence]}", f"Kind upstream image differs from checked evidence: {role}")
        yield role, image
    require(seen == KIND_UPSTREAM_IMAGE_SOURCES.keys(), "incomplete Kind upstream image table")


def installed_image_pins(package, registry):
    """Map install roles to exact pull references in an externally verified release package."""
    require(isinstance(registry, str), "invalid Kind bootstrap registry IPv4 authority")
    address, _, port = registry.partition(":")
    try:
        ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        raise AcceptanceFailure("invalid Kind bootstrap registry IPv4 authority") from None
    require(re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535, "invalid Kind bootstrap registry port")
    package = package.absolute()
    sums = kind_image_checksums(package)

    def verified_asset(name):
        raw = kind_image_package_file(package, name)
        require(sums.get(name) == hashlib.sha256(raw).hexdigest(), f"unexpected image evidence checksum: {name}")
        return raw

    release = console_json_object(verified_asset("release.json"))
    components, assets = release.get("components"), release.get("siteAssets")
    require(release.get("artifact") == "iori-release-components" and release.get("platform") == {"os": "linux", "architecture": "amd64"}
            and isinstance(components, dict) and isinstance(assets, dict), "invalid Kind image release metadata")

    def site_asset(name):
        require(assets.get(name) == {"path": name, "sha256": sums.get(name)},
                f"image evidence differs from release.json: {name}")
        return verified_asset(name)

    def component_digest(name):
        component = components.get(name, {})
        path = f"oci/{name}"
        require(isinstance(component, dict) and component.get("path") == path
                and isinstance(component.get("digest"), str) and re.fullmatch(KIND_IMAGE_DIGEST, component["digest"]),
                f"invalid Kind image component: {name}")
        digest = component["digest"]
        require(kind_image_amd64(verified_asset(path + "/index.json"), name)["digest"] == digest,
                f"Kind image component differs from checked OCI index: {name}")
        return digest

    def one_inline(document, prefix):
        matches = re.findall(r"`(" + re.escape(prefix) + r"[^`\n]*)`", document)
        require(len(matches) == 1, f"missing or duplicate Kind image reference: {prefix}")
        return matches[0]

    guide = site_asset("docs/deployment/openbao-kind.md").decode("utf-8")
    document = kind_image_section(guide, "inputs")
    values = kind_image_section(document, "helm-values")
    blocks = re.findall(r"^```text\n([^\x60]+)^```$", values, re.MULTILINE)
    require(len(blocks) == 1, "missing or duplicate Kind Helm image values")
    helm = {}
    for line in blocks[0].splitlines():
        match = re.fullmatch(r"([A-Z_]+)=([^\s]+)", line)
        require(match and match[1] not in helm, "invalid or duplicate Kind Helm image value")
        helm[match[1]] = match[2]
    require(helm.get("IORI_BOOTSTRAP_REGISTRY") == registry and helm.get("IORI_BOOTSTRAP_REGISTRY_IP") == address,
            "Kind bootstrap registry differs from the checked instructions")

    table = {}
    for key, value in kind_image_table(document, KIND_IMAGE_VARIABLES_HEADER):
        variable = kind_image_code(key)
        require(variable not in table, "duplicate Kind image variable")
        table[variable] = kind_image_code(value)
    mirrored = {"IORI_ENVOY_GATEWAY_IMAGE": "iori/iori-envoy-gateway", "KANAME_IMAGE": "iori/kaname"}
    packaged = {"IORI_CARRIER_DIGEST": "iori-launch-init", "IORI_NOTES_DIGEST": "iori-notes"}
    require(table.keys() == KIND_RELEASE_IMAGES.keys() | mirrored.keys() | packaged.keys(), "unexpected Kind image variable inventory")
    require(helm.keys() == table.keys() | {"IORI_BOOTSTRAP_REGISTRY", "IORI_BOOTSTRAP_REGISTRY_IP", "IORI_BOOTSTRAP_REGISTRY_CA"},
            "unexpected Kind Helm image value inventory")

    pins = {}
    references = set()

    def add(role, image):
        reference, _, digest = image.partition("@")
        require(re.fullmatch(KIND_IMAGE_DIGEST, digest) and role not in pins and reference not in references,
                "invalid or duplicate Kind image role or pull reference")
        pins[role] = image
        references.add(reference)

    for variable, name in KIND_RELEASE_IMAGES.items():
        digest = component_digest(name)
        image = f"docker.io/prorobotech/{name}@{digest}"
        require(table[variable] == f"iori/{name}@{digest}" and helm[variable] == image,
                f"Kind Helm image differs from the checked release component: {name}")
        add(name, image)
    for variable, name in packaged.items():
        require(table[variable] == helm[variable] == component_digest(name),
                f"Kind Helm digest differs from the checked release component: {name}")
    for variable, repository in mirrored.items():
        name, _, digest = table[variable].partition("@")
        image = f"{registry}/{repository}@{digest}"
        require(name == repository and helm[variable] == image, f"conflicting Kind registry image: {repository}")
        if variable == "KANAME_IMAGE":
            evidence = site_asset("deploy/kind-mvp/prerequisites/kaname-runtime/native-oci.digest")
            require(evidence.decode("ascii").strip() == digest, "Kind Kaname image differs from checked OCI digest")
        add(repository.removeprefix("iori/"), image)

    alpine = one_inline(document, "iori/imports/alpine")
    source = site_asset("scripts/build-kind-kaname-oci.py").decode("utf-8")
    require(re.findall(r'^ALPINE_MANIFEST_DIGEST = "(' + KIND_IMAGE_DIGEST + r')"$', source, re.MULTILINE)
            == [alpine.removeprefix("iori/imports/alpine@")] and alpine.startswith("iori/imports/alpine@"),
            "Kind Alpine image differs from checked build input")
    add("alpine", f"{registry}/{alpine}")

    vector = one_inline(document, "docker.io/timberio/vector")
    template = site_asset("deploy/observability/templates/vector.yaml").decode("utf-8")
    require(re.fullmatch(r"docker\.io/timberio/vector:" + KIND_IMAGE_TAG + "@" + KIND_IMAGE_DIGEST, vector)
            and re.findall(r"^ +image: (\S+)$", template, re.MULTILINE) == [vector],
            "Kind Vector image differs from checked DaemonSet")
    add("vector", vector)

    for role, image in kind_upstream_image_pins(document, registry, site_asset, sums):
        add(role, image)
    return pins


def release_manifest(package):
    raw = (package / "release.json").read_bytes()
    sums = (package / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    require([line for line in sums if line.endswith("  release.json")] ==
            [hashlib.sha256(raw).hexdigest() + "  release.json"], "unexpected release.json checksum")
    return console_json_object(raw)


@dataclass(frozen=True)
class InstalledWorkload:
    containers: dict
    init: dict | None = None
    sidecars: tuple = ()
    replicas: int = 1
    kind: str = "Deployment"
    generated_by: str = ""


def platform_image_plan():
    """Expected image roles after admission on the single-node Kind profile."""
    def database(role, replicas):
        return InstalledWorkload({"postgres": role}, {"bootstrap-controller": "cnpg-generated-bootstrap",
                                                      "bootstrap-instance": role}, replicas=replicas, kind="Cluster")

    bao, adapter = "openbao-agent-envoy", "iori-adapter"
    proxy = InstalledWorkload({"envoy": "envoy-dataplane", "shutdown-manager": "iori-envoy-gateway"},
                              generated_by="GatewayClass")
    return {
        "prt-cert-manager": {
            "cert-manager": InstalledWorkload({"cert-manager-controller": "cert-manager-controller"}),
            "cert-manager-cainjector": InstalledWorkload({"cert-manager-cainjector": "cert-manager-cainjector"}),
            "cert-manager-webhook": InstalledWorkload({"cert-manager-webhook": "cert-manager-webhook"}),
        },
        "prt-trust-manager": {"trust-manager": InstalledWorkload({"trust-manager": "trust-manager"})},
        "prt-openbao": {
            "openbao": InstalledWorkload({"openbao": bao, "openbao-tls": adapter},
                                         {"install-openbao-hook": adapter, "prepare-openbao-tls": adapter}, kind="StatefulSet"),
            "openbao-platform-controller": InstalledWorkload({"openbao-database-v2-agent": bao}, {"controller": adapter},
                                                             sidecars=("controller",)),
            "iori-managed-https-issuer-owner": InstalledWorkload({"issuer": adapter}),
        },
        "prt-cnpg": {
            "cnpg": InstalledWorkload({"manager": "cnpg-generated-bootstrap"}),
            "iori-cnpg-qualification-capture": InstalledWorkload({"audit": adapter}),
        },
        "prt-zot": {
            "zot": InstalledWorkload({"zot": "zot-registry"}, kind="StatefulSet"),
            "iori-kind-zot-trust": InstalledWorkload({"publish": adapter}, kind="DaemonSet"),
        },
        "prt-envoy": {
            "envoy-gateway": InstalledWorkload({"envoy-gateway": "iori-envoy-gateway"}, {"openbao-agent": bao}),
            "envoy-prt-envoy-public-gw": proxy,
            "envoy-prt-iori-internal-gw": proxy,
        },
        "prt-observability": {
            "iori-victoria-operator": InstalledWorkload({"operator": "victoria-operator"}),
            "iori-observability-managed-vector": InstalledWorkload({"vector": "vector"}, kind="DaemonSet"),
            "vlsingle-iori-observability": InstalledWorkload({"vlsingle": "victoria-logs"}, generated_by="VLSingle"),
            "vmsingle-iori-observability": InstalledWorkload({"vmsingle": "victoria-metrics"}, generated_by="VMSingle"),
            "vmagent-iori-observability": InstalledWorkload(
                {"vmagent": "vmagent", "config-reloader": "vmagent-reloader"},
                {"config-init": "vmagent-reloader"}, generated_by="VMAgent"),
        },
        "prt-kyverno": {
            "kyverno-admission-controller": InstalledWorkload({"kyverno": "kyverno-admission"},
                                                             {"install-iori-registry-helper": "iori-admin"}),
            **{f"kyverno-{name}-controller": InstalledWorkload({"controller": f"kyverno-{name}"})
               for name in ("background", "cleanup", "reports")},
        },
        "prt-kaname": {
            "kaname-postgres": database("cnpg-kaname-postgresql", 1),
            "kaname": InstalledWorkload({"kaname": "kaname"}, {"openbao-private-agent": bao, "migrate": "kaname",
                                         "publish-model": "kaname"}, sidecars=("openbao-private-agent",)),
            "kaname-mailbox": InstalledWorkload({"mailbox": "kaname-mailbox"}, kind="StatefulSet"),
        },
        "prt-oci-publish": {"application-publisher": InstalledWorkload({"application-publisher": adapter})},
        "prt-iori": {
            "iori-postgres": database("cnpg-iori-postgresql", 2),
            "iori-acl-controller": InstalledWorkload({"iori-vault-projection-owner": "iori-vault-projection-owner"}),
            "iori-admin": InstalledWorkload({"iori-admin": "iori-admin"}, {"prepare-user-workspace": "iori-admin"}, kind="StatefulSet"),
            "iori-api": InstalledWorkload({"iori-api": "iori-api", "iori-infrastructure-controller": "iori-api"},
                                          {"openbao-agent": bao, "iori-migrate": "iori-api"}, replicas=2),
            "iori-controller": InstalledWorkload({"iori-controller": "iori-controller"}, {"openbao-agent": bao}),
            "iori-gateway": InstalledWorkload({"iori-gateway": adapter}, kind="StatefulSet", replicas=2),
            "iori-openbao-binding-lease": InstalledWorkload({"iori-openbao-binding-lease": adapter}, {"openbao-d5-key-agent": bao}),
            "iori-proxy": InstalledWorkload({"iori-proxy": adapter}, {"openbao-agent": bao, "openbao-v2-proof-agent": bao}),
        },
    }


def image_inventory_owner(obj, by_uid):
    parents = [ref for ref in obj["metadata"].get("ownerReferences", []) if ref.get("controller") is True]
    require(len(parents) == 1, "expected one controlling owner for the installed workload")
    ref = parents[0]
    parent = by_uid.get(ref.get("uid"))
    require(parent and ref.get("kind") == parent["kind"] and ref.get("apiVersion") == parent["apiVersion"]
            and parent["metadata"]["name"] == ref.get("name"), "installed workload owner UID or name differs")
    return parent


def verify_container_images(pod, workload, pins, location):
    """Use imageID for the running manifest. The CRI image field may contain only a config digest."""
    spec, status = pod["spec"], pod["status"]
    require(status.get("phase") == "Running" and not spec.get("ephemeralContainers")
            and not status.get("ephemeralContainerStatuses")
            and [c.get("status") for c in status.get("conditions", []) if c.get("type") == "Ready"] == ["True"],
            f"{location} needs a ready Pod without ephemeral containers")
    evidence = {}
    for key, states, images in (("initContainers", "initContainerStatuses", workload.init or {}),
                                ("containers", "containerStatuses", workload.containers)):
        containers, observed = spec.get(key, []), status.get(states, [])
        require(len(containers) == len(observed) == len(images)
                and {c.get("name") for c in containers} == {c.get("name") for c in observed} == images.keys(),
                f"{location} has a different {key} inventory")
        by_name = {c["name"]: c for c in observed}
        for container in containers:
            name = container["name"]
            image = pins.get(images[name])
            current = by_name[name]
            require(image and container.get("image") == image, f"{location}/{name} differs from the packaged image")
            repository, digest = image.split("@")
            # Containerd drops a tag from a tag@digest reference. Keep registry ports intact.
            host, leaf = repository.rsplit("/", 1)
            canonical = f"{host}/{leaf.split(':', 1)[0]}@{digest}"
            actual = current.get("imageID")
            require(isinstance(actual, str) and actual.removeprefix("docker-pullable://") in (image, canonical),
                    f"{location}/{name} runtime manifest differs from the package")
            running = key == "containers" or name in workload.sidecars
            state = current.get("state", {})
            expected = "running" if running else "terminated"
            require(container.get("restartPolicy") == ("Always" if name in workload.sidecars else None)
                    and current.get("ready") is True and set(state) == {expected}
                    and isinstance(state[expected], dict)
                    and (running or state["terminated"].get("exitCode") == 0),
                    f"{location}/{name} is not in its expected state")
            evidence[f"{key}/{name}"] = canonical
    return evidence


def check_image_namespace(namespace, items, plan, pins):
    """Resolve Pod → ReplicaSet → Deployment and direct operator ownership by UID."""
    by_uid, workloads, seen, report = {}, {}, set(), []
    for obj in items:
        kind, meta = obj.get("kind"), obj.get("metadata", {})
        version = {"Pod": "v1", "Cluster": "postgresql.cnpg.io/v1"}.get(kind, "apps/v1")
        name = meta.get("name")
        require(catalog_id(name, r"[a-z0-9][a-z0-9.-]*") and kind in
                {"Pod", "ReplicaSet", "Deployment", "StatefulSet", "DaemonSet", "Cluster"},
                f"invalid workload inventory in {namespace}")
        installed_object(obj, version, kind, namespace, name)
        require(meta["uid"] not in by_uid and (kind, name) not in seen, f"duplicate object in {namespace}")
        by_uid[meta["uid"]] = obj
        seen.add((kind, name))
        if kind in ("Pod", "ReplicaSet"):
            continue
        slot = re.sub(r"-[0-9a-f]{8}$", "", name) if namespace == "prt-envoy" and name.startswith("envoy-prt-") else name
        expected = plan.get(slot)
        require(expected and kind == expected.kind and slot not in workloads, f"unexpected workload in {namespace}")
        if expected.generated_by:
            envoy = expected.generated_by == "GatewayClass"
            refs = meta.get("ownerReferences", [])
            api = ("gateway.networking.k8s.io/v1" if envoy else "operator.victoriametrics.com/" +
                   ("v1" if expected.generated_by == "VLSingle" else "v1beta1"))
            require(len(refs) == 1 and refs[0].get("kind") == expected.generated_by
                    and refs[0].get("apiVersion") == api and (envoy or refs[0].get("controller") is True)
                    and refs[0].get("name") == ("envoy" if envoy else "iori-observability")
                    and managed_https_uid(refs[0].get("uid"))
                    and (not envoy or re.fullmatch(re.escape(slot) + r"-[0-9a-f]{8}", name)),
                    f"{namespace}/{slot} has an unexpected operator owner")
        else:
            installed_object(obj, version, kind, namespace, name, RELEASES[namespace][0])
        spec, status = obj["spec"], obj["status"]
        if kind == "Cluster":
            desired, ready = spec.get("instances"), status.get("readyInstances")
        elif kind == "DaemonSet":
            desired, ready = status.get("desiredNumberScheduled"), status.get("numberReady")
        else:
            desired, ready = spec.get("replicas"), status.get("readyReplicas")
        if kind != "Cluster":
            require(type(meta.get("generation")) is int and status.get("observedGeneration") == meta["generation"],
                    f"{namespace}/{slot} has a pending generation")
        require(type(desired) is int and type(ready) is int and desired == ready == expected.replicas,
                f"{namespace}/{slot} is missing expected replicas")
        workloads[slot] = meta["uid"]
    require(workloads.keys() == plan.keys(), f"missing platform workloads in {namespace}")

    owners = {value: slot for slot, value in workloads.items() if plan[slot].kind != "Deployment"}
    for obj in items:
        if obj["kind"] != "ReplicaSet":
            continue
        parent = image_inventory_owner(obj, by_uid)
        require(parent["kind"] == "Deployment", f"unrecognized ReplicaSet owner in {namespace}")
        if obj["spec"].get("replicas") == 0:
            continue
        slot = next((key for key, uid in workloads.items() if uid == parent["metadata"]["uid"]), None)
        require(slot and slot not in owners.values()
                and obj["spec"].get("replicas") == obj["status"].get("readyReplicas") == plan[slot].replicas,
                f"unexpected active ReplicaSet in {namespace}")
        owners[obj["metadata"]["uid"]] = slot

    replicas = {key: 0 for key in plan}
    for pod in items:
        if pod["kind"] != "Pod":
            continue
        owner = image_inventory_owner(pod, by_uid)
        slot = owners.get(owner["metadata"]["uid"])
        require(slot, f"Pod has no active platform owner in {namespace}")
        replicas[slot] += 1
        meta = pod["metadata"]
        if plan[slot].generated_by == "GatewayClass":
            labels = meta.get("labels", {})
            require(slot == "envoy-{}-{}".format(labels.get("gateway.envoyproxy.io/owning-gateway-namespace"),
                                                 labels.get("gateway.envoyproxy.io/owning-gateway-name")),
                    f"unexpected Envoy gateway in {namespace}")
        images = verify_container_images(pod, plan[slot], pins, f"{namespace}/{slot}")
        report.append({"namespace": namespace, "owner": slot, "ownerUID": workloads[slot],
                       "pod": meta["name"], "podUID": meta["uid"], "images": images})
    require(all(replicas[key] == workload.replicas for key, workload in plan.items()),
            f"Pod count differs from the platform profile in {namespace}")
    return report


def verify_platform_images(read, package, registry, revision):
    def cluster_uid():
        obj = read("get", "namespace", "kube-system")
        meta = obj.get("metadata", {})
        require(obj.get("kind") == "Namespace" and obj.get("apiVersion") == "v1"
                and meta.get("name") == "kube-system" and not meta.get("deletionTimestamp")
                and managed_https_uid(meta.get("uid")), "invalid Kind cluster identity")
        return meta["uid"]

    plan = platform_image_plan()
    require(plan.keys() == RELEASES.keys(), "incomplete platform image profile")
    pins = installed_image_pins(package, registry)
    uid = cluster_uid()
    report = []
    for namespace, workloads in sorted(plan.items()):
        resources = "pods,replicasets.apps,deployments.apps,daemonsets.apps,statefulsets.apps"
        if any(workload.kind == "Cluster" for workload in workloads.values()):
            resources += ",clusters.postgresql.cnpg.io"
        items = read("-n", namespace, "get", resources).get("items")
        require(isinstance(items, list), f"missing image inventory in {namespace}")
        report.extend(check_image_namespace(namespace, items, workloads, pins))
    require(cluster_uid() == uid, "Kind cluster changed during the platform image check")
    evidence = {"sourceRevision": revision, "kubeSystemUID": uid,
                "pods": sorted(report, key=lambda p: (p["namespace"], p["pod"]))}
    print("CHECK installed platform images", json.dumps(evidence, sort_keys=True, separators=(",", ":")), flush=True)


def verify_console_candidate(read, client, registry):
    """The local attach client and both running Pod images must belong to the same package."""
    manifest = release_manifest(client.parent.parent)
    revision = manifest.get("sourceRevision")
    components = manifest["components"]
    local, admin = components["iori"], components["iori-admin"]
    notes = components.get("iori-notes", {})
    notes_digest = notes.get("digest")
    require(notes.get("path") == "oci/iori-notes" and isinstance(notes_digest, str)
            and re.fullmatch("sha256:[0-9a-f]{64}", notes_digest), "invalid Notes image in the candidate")
    notes_env = {"name": "IORI_ADMIN_NOTES_IMAGE", "value": f"{registry}/iori/imports/notes@{notes_digest}"}
    digest = admin.get("digest")
    require(isinstance(revision, str) and re.fullmatch("[0-9a-f]{40}", revision)
            and local.get("path") == "bin/iori" and client.name == "iori" and client.parent.name == "bin"
            and admin.get("path") == "oci/iori-admin" and isinstance(digest, str)
            and re.fullmatch("sha256:[0-9a-f]{64}", digest), "invalid admin or local CLI package coordinates")
    checksum = hashlib.sha256()
    with client.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            checksum.update(chunk)
    require(checksum.hexdigest() == local.get("sha256"), "local iori client differs from the candidate")

    ns = "prt-iori"
    sts = read("-n", ns, "get", "statefulset.apps", "iori-admin")
    holder = installed_object(sts, "apps/v1", "StatefulSet", ns, "iori-admin", "iori")
    pod = read("-n", ns, "get", "pod", "iori-admin-0")
    meta = installed_object(pod, "v1", "Pod", ns, "iori-admin-0")
    owners = meta.get("ownerReferences", [])
    status = pod.get("status", {})
    require(len(owners) == 1 and owners[0].get("kind") == "StatefulSet" and owners[0].get("apiVersion") == "apps/v1"
            and owners[0].get("name") == "iori-admin" and owners[0].get("uid") == holder["uid"]
            and owners[0].get("controller") is True and status.get("phase") == "Running"
            and [c.get("status") for c in status.get("conditions", []) if c.get("type") == "Ready"] == ["True"],
            "admin Pod is not ready under the installed StatefulSet")
    template = sts["spec"]["template"]
    expected = None
    for obj in (template, pod):
        spec = obj.get("spec", {})
        require(obj["metadata"].get("labels", {}).get("app.kubernetes.io/version") == revision
                and spec.get("serviceAccountName") == "iori-admin" and spec.get("automountServiceAccountToken") is False,
                "admin revision or Kubernetes identity differs from the candidate")
        for group, states, name in (("initContainers", "initContainerStatuses", "prepare-user-workspace"),
                                    ("containers", "containerStatuses", "iori-admin")):
            containers, actual = spec.get(group, []), status.get(states, [])
            require(len(containers) == len(actual) == 1 and containers[0].get("name") == actual[0].get("name") == name,
                    "unexpected admin containers")
            image = containers[0].get("image")
            require(isinstance(image, str) and re.fullmatch(r"[^@\s]+/iori-admin@" + digest, image)
                    and (expected is None or image == expected) and actual[0].get("imageID") == image
                    and actual[0].get("ready") is True, "running admin image differs from the candidate")
            expected = image
            pins = [e for e in containers[0].get("env", []) if e.get("name") == notes_env["name"]]
            require(pins == ([notes_env] if group == "containers" else []),
                    "admin Notes source differs from the verified package or import registry")
    return revision, notes_digest


def installed_public_map(read, namespace, name, keys, *, keep=False):
    obj = read("-n", namespace, "get", "configmap", name)
    meta = installed_object(obj, "v1", "ConfigMap", namespace, name, RELEASES[namespace][0])
    data = obj.get("data")
    require(meta.get("resourceVersion") and obj.get("immutable") is True and not obj.get("binaryData")
            and (not keep or meta["annotations"].get("helm.sh/resource-policy") == "keep")
            and isinstance(data, dict) and set(data) == set(keys)
            and all(isinstance(value, str) and value for value in data.values()),
            f"missing or unsealed controller record {namespace}/{name}")
    return meta["annotations"], data


def verify_platform_keys(read):
    for ns in ("prt-envoy", "prt-kaname", "prt-iori"):
        _, data = installed_public_map(read, ns, "bao-agent-keys-state", {"phase", "format"}, keep=True)
        require(data == {"phase": "ready", "format": "1"}, f"OpenBao application keys pending in {ns}")
    ann, data = installed_public_map(read, "prt-iori", "iori-d5-lease-key", {"phase", "ed25519"}, keep=True)
    key = data["ed25519"]
    require(ann.get("iori.pro-robotech.io/installation-id") == "iori-mvp" and data["phase"] == "ready"
            and re.fullmatch(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", key)
            and ann.get("iori.pro-robotech.io/d5-public-key", key) == key,
            "invalid D5 lease signing key or installation")


def verify_kyverno_startup(read):
    ns = "prt-kyverno"
    leases = read("-n", ns, "get", "leases.coordination.k8s.io").get("items")
    require(isinstance(leases, list) and all(item.get("metadata", {}).get("name") not in
            {"kyvernopre", "kyvernopre-lock"} for item in leases), "Kyverno ran the legacy cleanup election")
    pods = read("-n", ns, "get", "pods").get("items")
    require(isinstance(pods, list), "missing Kyverno Pod inventory")
    admission = [p for p in pods if p.get("spec", {}).get("serviceAccountName") == "kyverno-admission-controller"]
    require(admission, "missing Kyverno admission Pod")
    for pod in admission:
        spec, status = pod["spec"], pod.get("status", {})
        init = spec.get("initContainers", [])
        completed = status.get("initContainerStatuses", [])
        require([c["name"] for c in init] == ["install-iori-registry-helper"]
                and init[0].get("command") == ["/iori", "install-kyverno-registry-helper"]
                and [c["name"] for c in completed] == ["install-iori-registry-helper"]
                and completed[0].get("state", {}).get("terminated", {}).get("exitCode") == 0,
                "Kyverno admission Pod has an unexpected or incomplete init container")
        mounts = init[0].get("volumeMounts", [])
        require(len(mounts) == 2 and {(m["name"], m["mountPath"], m.get("readOnly", False)) for m in mounts} == {
                    ("iori-registry-helper-no-api-token", "/var/run/secrets/kubernetes.io/serviceaccount", True),
                    ("iori-zot-helper", "/run/iori/registry-helper", False)}
                and {v["name"] for v in spec.get("volumes", []) if "emptyDir" in v} >= {m["name"] for m in mounts},
                "Kyverno registry helper can access material outside the local emptyDir volumes")


DATABASE_PROBE_TOKENS = (
    {"audience": "iori://kind/iori-database-data-probe", "path": "data-probe-token", "expirationSeconds": 600},
    {"audience": "iori://kind/iori-database-binding-probe", "path": "binding-probe-token", "expirationSeconds": 600},
)
VAULT_PROJECTION_CONFIG = "openbao-iori-projection-profile"
VAULT_PROJECTION_AUDIENCE = "vault://prt-iori/iori-projection-"
VAULT_PROJECTION_ACCOUNTS = {"proof": "iori-api", "reconcile": "iori-vault-projection-reconcile"}
VAULT_PROJECTION_RETIRED_MAPS = ("openbao-iori-projection-cert-profile", "iori-projection-public")
VAULT_PROJECTION_RETIRED_SECRETS = frozenset({
    "tls-iori-acl-controller-to-api-client", "tls-iori-acl-controller-to-proxy-client",
    "tls-iori-acl-controller-to-postgres-client",
    *(f"tls-{component}-to-openbao-{purpose}-client"
      for component in ("iori-infrastructure-controller", "iori-acl-controller") for purpose in ("metadata", "profile")),
})


def vault_projection_tokens(mode):
    return [{"serviceAccountToken": {"audience": f"{VAULT_PROJECTION_AUDIENCE}{mode}-{purpose}",
                                     "path": f"{purpose}.jwt", "expirationSeconds": 600}}
            for purpose in ("metadata", "profile")]


def vault_projection_readback(optional):
    return {"name": "openbao-readback", "configMap": {
        "name": VAULT_PROJECTION_CONFIG, "defaultMode": 0o440, "optional": optional,
        "items": [{"key": "profile.json", "path": "profile.json"}],
    }}


def vault_projection_ca(name, path):
    return {"configMap": {"name": name, "items": [{"key": "ca.crt", "path": path}]}}


def projected_vault_role_sources(spec):
    sources = []
    paths = {"metadata.jwt", "profile.jwt"}
    for volume in spec.get("volumes", []):
        for source in volume.get("projected", {}).get("sources", []):
            token = source.get("serviceAccountToken", {})
            audience = token.get("audience", "")
            if ((isinstance(audience, str) and audience.startswith(VAULT_PROJECTION_AUDIENCE)) or token.get("path") in paths
                    or any(item.get("path") in paths for kind in ("configMap", "secret", "downwardAPI")
                           for item in source.get(kind, {}).get("items", []))):
                sources.append((volume["name"], source))
    return sources


def vault_projection_retired_material(spec):
    for volume in spec.get("volumes", []):
        for source in (volume, *volume.get("projected", {}).get("sources", [])):
            secret, config = source.get("secret", {}), source.get("configMap", {})
            if (secret.get("name") in VAULT_PROJECTION_RETIRED_SECRETS
                    or secret.get("secretName") in VAULT_PROJECTION_RETIRED_SECRETS
                    or config.get("name") in (*VAULT_PROJECTION_RETIRED_MAPS, "trust-projection-client")):
                return True
    return False


def verify_openbao_projection_profile(read):
    ns = "prt-iori"
    items = read("-n", ns, "get", "configmaps", VAULT_PROJECTION_CONFIG,
                 *VAULT_PROJECTION_RETIRED_MAPS, "--ignore-not-found=true").get("items", [])
    require(len(items) == 1, "expected the OpenBao projection profile without retired ConfigMaps")
    obj = items[0]
    meta = installed_object(obj, "v1", "ConfigMap", ns, VAULT_PROJECTION_CONFIG, RELEASES[ns][0])
    data = obj.get("data")
    require(meta.get("resourceVersion") and obj.get("immutable") is True and not obj.get("binaryData")
            and meta.get("labels", {}).get("iori.pro-robotech.io/installation-id") == "iori-mvp"
            and isinstance(data, dict) and set(data) == {"profile.json"} and isinstance(data["profile.json"], str),
            "expected the immutable OpenBao projection profile")
    profile = console_json_object(data["profile.json"])
    bindings = {}
    for mode, account in VAULT_PROJECTION_ACCOUNTS.items():
        bindings[mode] = {}
        for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
            role = f"iori-projection-{mode}-{purpose}"
            bindings[mode][field] = {"role": role, "policy": role, "namespace": ns, "serviceAccount": account,
                                     "audience": f"vault://{ns}/{role}"}
    human, workload = profile.get("jwtMountAccessor"), profile.get("jwtWorkloadMountAccessor")
    human_policies = profile.get("humanTokenPolicies")
    require(set(profile) == {"version", "authMount", "installationId", "serverSpkiSha256", "profileDigest", "subjects",
                             "jwtMountAccessor", "jwtWorkloadMountAccessor", "workloads", "humanTokenPolicies"}
            and type(profile["version"]) is int and profile["version"] == 3 and profile["authMount"] == "k8s-kind"
            and profile["installationId"] == "iori-mvp" and profile["subjects"] == {} and profile["workloads"] == bindings
            and catalog_id(profile["serverSpkiSha256"], r"[a-f0-9]{64}") and profile["serverSpkiSha256"] != "0" * 64
            and catalog_id(profile["profileDigest"], r"sha256:[a-f0-9]{64}")
            and catalog_id(human, r"auth_jwt_[A-Za-z0-9_-]{6,96}")
            and catalog_id(workload, r"auth_jwt_[A-Za-z0-9_-]{6,96}") and human != workload
            and isinstance(human_policies, dict) and set(human_policies) == {"installationId", "clientId"}
            and human_policies["installationId"] == "iori-mvp"
            and catalog_id(human_policies["clientId"], r"oic-[0-9abcdefghjkmnpqrstvwxyz]{17}"),
            "OpenBao projection profile differs from the installed v3 role bindings")


def verify_projection_reconcile_isolation(read):
    pods = read("-n", "prt-iori", "get", "pods").get("items", [])
    reconcile = []
    for pod in pods:
        meta, spec = pod["metadata"], pod["spec"]
        sources = projected_vault_role_sources(spec)
        require(not vault_projection_retired_material(spec), "Pod projects retired OpenBao projection materials")
        labels = meta.get("labels", {})
        api = all(labels.get(key) == "iori-api" for key in ("app.kubernetes.io/name", "app.kubernetes.io/instance"))
        writer = all(labels.get(key) == "iori-acl-controller" for key in ("app.kubernetes.io/name", "app.kubernetes.io/instance"))
        if api:
            require(spec.get("serviceAccountName") == VAULT_PROJECTION_ACCOUNTS["proof"]
                    and sources == [("vault-projection-proof", token) for token in vault_projection_tokens("proof")],
                    "API proof JWTs must be confined to the infrastructure controller's proof volume")
        elif writer:
            reconcile.append(pod)
            require(labels.get("app.kubernetes.io/component") == "vault-projection-reconcile"
                    and sources == [("material", token) for token in vault_projection_tokens("reconcile")],
                    "reconciler must project only the two reconcile JWT audiences")
        else:
            require(not sources, "unexpected Pod can project OpenBao projection credentials")
    require(len(reconcile) == 1, "expected the single OpenBao projection reconciler Pod")
    pod = reconcile[0]
    spec = pod["spec"]
    containers = spec.get("containers", [])
    require(not pod["metadata"].get("deletionTimestamp") and spec.get("automountServiceAccountToken") is False
            and spec.get("serviceAccountName") == VAULT_PROJECTION_ACCOUNTS["reconcile"]
            and [c.get("name") for c in containers] == ["iori-vault-projection-owner"]
            and not any(spec.get(key) for key in ("initContainers", "ephemeralContainers", "shareProcessNamespace")),
            "unexpected OpenBao projection reconciler identity or container boundary")
    mount = "/run/iori/vault-projection-reconcile"
    owner = containers[0]
    volumes = spec.get("volumes", [])
    materials = [v.get("projected", {}) for v in volumes if v.get("name") == "material"]
    require(owner.get("args", [])[:4] == ["--mode", "reconcile", "--config", f"{mount}/config.json"]
            and {"name": "material", "mountPath": mount, "readOnly": True} in owner.get("volumeMounts", [])
            and {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True}
                in owner.get("volumeMounts", [])
            and [v for v in volumes if v.get("name") == "openbao-readback"] == [vault_projection_readback(False)]
            and len(materials) == 1 and materials[0].get("defaultMode") == 0o440
            and all(vault_projection_ca(name, path) in materials[0].get("sources", []) for name, path in
                    (("trust-openbao-server", "openbao-ca.crt"), ("trust-kaname-server", "kaname-jwks-ca.crt"))),
            "reconciler requires its read-only JWT, public CA and v3 readback volumes")
    paths = set()
    for source in materials[0].get("sources", []):
        require(len(source) == 1, "unexpected reconciler material projection")
        kind, data = next(iter(source.items()))
        items = [data] if kind == "serviceAccountToken" else data.get("items", [])
        require(kind in {"serviceAccountToken", "configMap", "secret"} and items,
                "reconciler requires named files for its projected material")
        for item in items:
            path = item.get("path")
            require(path and path not in paths, "duplicate reconciler material path")
            paths.add(path)
    require("config.json" in paths, "reconciler is missing its projected configuration")


def projected_database_probes(spec):
    probes = []
    for volume in spec.get("volumes", []):
        for source in volume.get("projected", {}).get("sources", []):
            token = source.get("serviceAccountToken", {})
            if any(token.get("audience") == probe["audience"] or token.get("path") == probe["path"]
                   for probe in DATABASE_PROBE_TOKENS):
                probes.append((volume["name"], token))
    return probes


METRICS_REGISTRY = "iori-metrics-registry"
METRICS_DIRECTORY = "/etc/iori/observations"


def verify_metrics_reader(spec, reader):
    # Validate the actual mount, including init containers. A subPath mount
    # pins an old inode across controller publications and misses revocations.
    volume = {"name": "metrics-registry", "configMap": {
        "name": METRICS_REGISTRY, "defaultMode": 0o440,
        "items": [{"key": "registry.json", "path": "registry.json"}],
    }}
    sources = [v for v in spec.get("volumes", []) if v.get("name") == volume["name"]
               or any(s.get("configMap", {}).get("name") == METRICS_REGISTRY
                      for s in (v, *v.get("projected", {}).get("sources", [])))]
    require(sources == [volume], "expected only the installed metrics registry projection")
    mounts = [(c.get("name"), m) for key in ("containers", "initContainers", "ephemeralContainers")
              for c in spec.get(key, []) for m in c.get("volumeMounts", [])
              if m.get("name") == volume["name"] or m.get("mountPath") == METRICS_DIRECTORY]
    require(mounts == [(reader, {"name": volume["name"], "mountPath": METRICS_DIRECTORY, "readOnly": True})],
            "only the intended reader may mount the rotating metrics directory read-only")


def read_metrics_registry(read, namespace, name):
    obj = read("-n", namespace, "get", "configmap", name)
    meta = installed_object(obj, "v1", "ConfigMap", namespace, name, RELEASES[namespace][0])
    data = obj.get("data")
    require(meta.get("resourceVersion") and meta["annotations"].get("helm.sh/resource-policy") == "keep"
            and not obj.get("immutable") and not obj.get("binaryData") and isinstance(data, dict)
            and set(data) == {"registry.json"} and isinstance(data["registry.json"], str),
            "expected retained mutable observation registry")
    try:
        snapshot = json.loads(data["registry.json"], object_pairs_hook=unique_json_object)
    except (ValueError, AcceptanceFailure, RecursionError):
        raise AcceptanceFailure("malformed observation registry") from None
    require(isinstance(snapshot, dict) and type(snapshot.get("version")) is int and snapshot["version"] == 1
            and all(isinstance(snapshot.get(k), dict) for k in ("tenants", "routes", "revoked"))
            and all(isinstance(snapshot.get(k, {}), dict) for k in ("metric_routes", "metric_revoked")),
            "invalid observation registry format")
    return meta["uid"], snapshot


def current_metrics_binding(snapshot, expected):
    digest, target, revision = expected
    route = snapshot["routes"].get(digest)
    proof = snapshot.get("metric_routes", {}).get(digest)
    if not isinstance(route, dict) or not isinstance(proof, dict) or proof.get("binding") != route:
        return False
    checked, observed = proof.get("checked_at"), proof.get("observed_at")
    now = time.time_ns() // 1_000_000
    return (type(checked) is int and type(observed) is int and 0 < checked <= observed <= now < checked + 120_000
            and all(route.get(k) == value for k, value in target.items())
            and isinstance(route.get("revision"), dict) and route["revision"].get("revision") == int(revision)
            and digest not in snapshot["revoked"] and digest not in snapshot.get("metric_revoked", {}))


def verify_metrics_projection(read, timeout=60, *, binding=None):
    # A fresh install can be observed between the two controller CAS writes.
    # Compare only the route scope. Workload and database observations can
    # change independently and must never be copied into the readers' namespace.
    deadline = time.monotonic() + timeout
    placement = None
    while True:
        original, primary = read_metrics_registry(read, "prt-observability", "iori-observation-registry")
        mirror, actual = read_metrics_registry(read, "prt-iori", METRICS_REGISTRY)
        current = {"source_uid": original, "destination_uid": mirror}
        require(original != mirror and (placement is None or placement == current)
                and "metric_projection" not in primary and primary.get("metric_destination_uid", mirror) == mirror
                and actual.get("metric_projection", current) == current, "observation registry identity changed")
        placement = current
        allowed = {"version", "tenants", "routes", "revoked", "metric_routes", "metric_revoked", "metric_projection"}
        require(set(actual) <= allowed, "unexpected data in metrics projection")
        if "metric_projection" not in actual:
            require(actual == {"version": 1, "tenants": {}, "routes": {}, "revoked": {}},
                    "unbound metrics projection contains data")
        else:
            require("metric_destination_uid" in primary, "metrics projection has no primary reservation")
            tenants = {}
            for field in ("routes", "revoked"):
                for route in primary[field].values():
                    require(isinstance(route, dict) and all(isinstance(route.get(k), str) and route[k]
                            for k in ("account_id", "application_id", "project_id")), "malformed observation route")
                    key = route["account_id"] + "/" + route["application_id"]
                    tenant = primary["tenants"].get(key)
                    require(isinstance(tenant, dict) and tenant.get("project_id") == route["project_id"],
                            "observation route has no matching tenant")
                    tenants[key] = tenant
            expected = {k: primary[k] for k in ("version", "routes", "revoked", "metric_routes", "metric_revoked") if k in primary}
            expected.update(metric_projection=current, tenants=tenants)
            if (json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
                    and (binding is None or current_metrics_binding(actual, binding))):
                return
        time.sleep(min(2, seconds_left(deadline, "metrics projection did not converge to the installed route registry")))


def verify_proxy_database_probe_isolation(read):
    pods = read("-n", "prt-iori", "get", "pods", "-l", IORI_PROXY_LABELS).get("items", [])
    require(pods, "missing Iori proxy Pods")
    require(not any(projected_database_probes(pod["spec"]) for pod in pods),
            "Iori proxy Pod can access database probe credentials")
    for pod in pods:
        spec = pod["spec"]
        verify_metrics_reader(spec, "iori-proxy")
        volumes = spec.get("volumes", [])
        has_readback = any(source.get("configMap", {}).get("name") == VAULT_PROJECTION_CONFIG
                           for v in volumes for source in (v, *v.get("projected", {}).get("sources", [])))
        require(not projected_vault_role_sources(spec) and not vault_projection_retired_material(spec)
                and not has_readback and all(v.get("name") != "openbao-readback" for v in volumes),
                "Iori proxy Pod can access the controller's OpenBao proof materials")


def verify_api_migrations(read):
    pods = read("-n", "prt-iori", "get", "pods", "-l", IORI_API_LABELS).get("items", [])
    require(len(pods) == 2 and len({p["metadata"]["uid"] for p in pods}) == 2,
            "expected two distinct API Pods after migration")
    sources = [
        {"configMap": {"name": "iori-api-postgres-connections", "items": [{"key": "dsn", "path": "dsn"}]}},
        {"configMap": {"name": "trust-iori-postgres-anchor", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        {"secret": {"name": "tls-iori-migrator-to-postgres-client", "items": [
            {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"}]}},
    ]
    control_sources = [
        {"configMap": {"name": name, "items": [{"key": key, "path": path}]}}
        for name, key, path in (
            ("trust-openbao-root", "ca.crt", "openbao-root.crt"),
            ("trust-openbao-server", "ca.crt", "openbao-serving-ca.crt"),
            ("trust-d5-binding-client", "ca.crt", "openbao-data-client-ca.crt"),
            ("iori-d5-lease-key", "ed25519", "lease-public.ed25519"),
        )
    ]
    identity = {"IORI_CONTROLLER_POD_NAME": "metadata.name", "IORI_CONTROLLER_POD_UID": "metadata.uid"}
    proof_volumes = {"vault-projection-proof", "openbao-readback"}
    for pod in pods:
        spec, status = pod["spec"], pod["status"]
        init = spec.get("initContainers", [])
        main = [c for c in spec.get("containers", []) if c.get("name") == "iori-api"]
        require(not pod["metadata"].get("deletionTimestamp") and spec.get("automountServiceAccountToken") is False
                and spec.get("serviceAccountName") == "iori-api" and len(main) == 1
                and [c.get("name") for c in init] == ["openbao-agent", "iori-migrate"],
                "unexpected API bootstrap or identity")
        controllers = [c for c in spec["containers"] if c.get("name") == "iori-infrastructure-controller"]
        require(len(spec["containers"]) == 2 and len(controllers) == 1
                and not spec.get("shareProcessNamespace") and not spec.get("ephemeralContainers"),
                "unexpected infrastructure controller boundary")
        api, control = main[0], controllers[0]
        token_volumes = {v["name"] for v in spec.get("volumes", [])
                         if any("serviceAccountToken" in source for source in v.get("projected", {}).get("sources", []))}
        mounts = {m["name"] for m in api.get("volumeMounts", [])}
        require("infrastructure-control" in mounts and "cnpg-writer-fence" in token_volumes
                and not mounts.intersection(token_volumes | proof_volumes | {"observations", "infrastructure-control-input"})
                and not any(m.get("name") in proof_volumes | {"infrastructure-control", "infrastructure-control-input", "cnpg-writer-fence"}
                            for c in init for m in c.get("volumeMounts", []))
                and control.get("image") == api["image"] and not control.get("command")
                and control.get("args") == ["infrastructure-controller", "--config",
                                            "/var/run/iori/control-input/config.json"]
                and control.get("volumeMounts") == [
                    {"name": "infrastructure-control", "mountPath": "/run/iori/control", "readOnly": True},
                    {"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
                    {"name": "vault-projection-proof", "mountPath": "/run/iori/vault-projection-proof", "readOnly": True},
                    {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True},
                    {"name": "cnpg-writer-fence", "mountPath": "/var/run/iori/cnpg-writer-fence", "readOnly": True}],
                "Kubernetes and signing credentials must belong to the infrastructure controller")
        volumes = spec["volumes"]
        proof = [v for v in volumes if v.get("name") == "vault-projection-proof"]
        readback = [v for v in volumes if v.get("name") == "openbao-readback"]
        require(len(proof) == 1 and readback == [vault_projection_readback(True)]
                and not vault_projection_retired_material(spec)
                and projected_vault_role_sources(spec) == [
                    ("vault-projection-proof", source) for source in vault_projection_tokens("proof")],
                "unexpected controller OpenBao proof or readback volume")
        proof_material = proof[0].get("projected", {})
        proof_sources = proof_material.get("sources", [])
        require(proof_material.get("defaultMode") == 0o440 and len(proof_sources) == 5,
                "unexpected controller OpenBao proof credential projection")
        proof_config = proof_sources[0].get("configMap", {})
        require(re.fullmatch(r"iori-controller-vault-projection-proof-material-[0-9a-f]{16}", proof_config.get("name", ""))
                and proof_sources[0] == {"configMap": {"name": proof_config["name"],
                                                       "items": [{"key": "config.json", "path": "config.json"}]}}
                and all(vault_projection_ca(name, path) in proof_sources for name, path in
                        (("trust-openbao-server", "openbao-ca.crt"), ("trust-kaname-server", "kaname-jwks-ca.crt"))),
                "unexpected controller OpenBao proof JWT, CA or configuration source")
        inputs = [v["projected"] for v in volumes if v.get("name") == "infrastructure-control-input"]
        probes = projected_database_probes(spec)
        require(len(inputs) == 1 and inputs[0].get("defaultMode") == 0o440
                and all(source in inputs[0].get("sources", []) for source in control_sources)
                and probes == [("infrastructure-control-input", token) for token in DATABASE_PROBE_TOKENS]
                and len(control.get("env", [])) == len(identity)
                and {env["name"]: env.get("valueFrom", {}).get("fieldRef", {}).get("fieldPath")
                     for env in control.get("env", [])} == identity
                and not any(env.get("name") in identity for c in [api, *init] for env in c.get("env", [])),
                "database probe credentials and Pod identity must belong to the infrastructure controller")
        migration = init[-1]
        require(migration.get("image") == main[0]["image"]
                and migration.get("args") == ["migrate", "--dsn-file", "/var/run/iori/migrate/dsn",
                                               "--ca-file", "/var/run/iori/migrate/ca.crt"]
                and not any(migration.get(k) for k in ("command", "env", "envFrom", "restartPolicy", "lifecycle"))
                and migration.get("volumeMounts") == [
                    {"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True}],
                "SQL migration must consume only its mounted PostgreSQL material")
        vols = [v for v in spec.get("volumes", []) if v.get("name") == "migration-material"]
        require(len(vols) == 1 and vols[0].get("projected") == {"defaultMode": 0o440, "sources": sources}
                and not any(v.get("name") in {"database-clients", "genesis-material"} for v in spec["volumes"]),
                "API Pod has unexpected migration sources or WAL controller materials")
        done = [c for c in status.get("initContainerStatuses", []) if c.get("name") == "iori-migrate"]
        require(len(done) == 1 and done[0].get("state", {}).get("terminated", {}).get("exitCode") == 0
                and status.get("phase") == "Running" and managed_https_condition(pod, "Ready").get("status") == "True",
                "API migration has not completed successfully on a ready Pod")


def verify_no_installation_jobs(read):
    # CNPG and the workload controllers legitimately own runtime Jobs.
    for ns in ("prt-openbao", "prt-envoy", "prt-zot", "prt-kaname", "prt-oci-publish", "prt-iori"):
        jobs = read("-n", ns, "get", "jobs.batch").get("items")
        require(isinstance(jobs, list), f"missing Job inventory in {ns}")
        for job in jobs:
            meta = job.get("metadata", {})
            name = meta.get("name")
            require(meta.get("namespace") == ns and isinstance(name, str) and name
                    and not name.startswith(RETIRED_INSTALL_JOBS)
                    and meta.get("annotations", {}).get("meta.helm.sh/release-name") != RELEASES[ns][0],
                    f"unexpected installation Job in {ns}")


def kaname_delivery_hash(data):
    # Helm mustToJson canonicalizes string maps with Go encoding/json.
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for char in "<>&\u2028\u2029":
        raw = raw.replace(char, f"\\u{ord(char):04x}")
    return hashlib.sha256(raw.encode()).hexdigest()


def verify_kaname_publication(read, registry):
    ns, profile = "prt-kaname", "kaname-model-installation/v1"
    image = f"{registry}/iori/kaname@{KANAME_NATIVE_DIGEST}"
    owner_ann, owner = installed_public_map(read, ns, "kaname-publication-owner", {"delivery.json", "migration-version"})
    db_ann, pin = installed_public_map(read, ns, "kaname-model-database", {"database.json"})
    pub_ann, pub = installed_public_map(read, ns, "kaname-publication-receipt", {"state.json", "receipt.json"})
    _, manifests = installed_public_map(read, ns, "kaname-authority-delivery",
                                        {"iori-acl-controller.iam.yaml", "iori-controller.iam.yaml",
                                         "iori-installation.iam.yaml", "iori.iam.yaml"})
    _, bootstrap = installed_public_map(read, ns, "bao-certificates-public", {"bootstrap-public.sha256"})
    _, identity = installed_public_map(read, ns, "iori-kind-identity",
                                       {"initial-federation.json", "initial-federation.sha256",
                                        "acl-initial-federation.json", "acl-initial-federation.sha256", "signer.kid"})
    descriptor = console_json_object(owner["delivery.json"])
    database = console_json_object(pin["database.json"])
    state = console_json_object(pub["state.json"])
    receipt = console_json_object(pub["receipt.json"])
    fingerprint = "sha256:" + hashlib.sha256(owner["delivery.json"].encode()).hexdigest()
    manifest_hash = kaname_delivery_hash(manifests)
    head, db_image = descriptor.get("migrationHead"), descriptor.get("databaseImage")
    require(len(descriptor) == 5 and descriptor.get("profile") == profile and descriptor.get("kanameImage") == image
            and descriptor.get("manifestSha256") == manifest_hash and isinstance(db_image, str)
            and re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", db_image) and head == 20261220130000
            and owner["migration-version"].strip() == str(head), "unexpected Kaname model inputs")
    cluster = read("-n", ns, "get", "clusters.postgresql.cnpg.io", "kaname-postgres")
    meta = installed_object(cluster, "postgresql.cnpg.io/v1", "Cluster", ns, "kaname-postgres", "kaname")
    spec, status = cluster.get("spec", {}), cluster.get("status", {})
    initdb = spec.get("bootstrap", {}).get("initdb", {})
    require(meta.get("resourceVersion") and spec.get("imageName") == db_image and spec.get("enableSuperuserAccess") is False
            and initdb.get("database") == "kaname" and initdb.get("owner") == "kaname_migrator"
            and [c.get("status") for c in status.get("conditions", []) if c.get("type") == "Ready"] == ["True"]
            and status.get("readyInstances", 0) > 0 and re.fullmatch(r"kaname-postgres-[1-9][0-9]*", status.get("currentPrimary", ""))
            and re.fullmatch(r"-?[1-9][0-9]{0,18}", status.get("systemID", ""))
            and len(database) == 3 and database.get("clusterUID") == meta["uid"]
            and database.get("systemIdentifier") == status["systemID"]
            and re.fullmatch("[1-9][0-9]{0,9}", database.get("databaseOID", ""))
            and state == {"phase": "sealed", "database": database}, "Kaname receipt does not match live PostgreSQL")
    delivery = {"profile": profile, "manifestSha256": manifest_hash, "bootstrapPemSha256": bootstrap["bootstrap-public.sha256"],
                "initialFederationSha256": hashlib.sha256(identity["initial-federation.json"].encode()).hexdigest(),
                "aclInitialFederationSha256": hashlib.sha256(identity["acl-initial-federation.json"].encode()).hexdigest()}
    digest = "sha256:" + hashlib.sha256(json.dumps(delivery, separators=(",", ":")).encode()).hexdigest()
    require(re.fullmatch("[0-9a-f]{64}", delivery["bootstrapPemSha256"])
            and identity["initial-federation.sha256"] == delivery["initialFederationSha256"]
            and identity["acl-initial-federation.sha256"] == delivery["aclInitialFederationSha256"]
            and len(receipt) == 7 and receipt.get("profile") == profile and receipt.get("database") == database
            and receipt.get("migrationHead") == head and receipt.get("delivery") == delivery
            and receipt.get("deliveryDigest") == digest, "Kaname receipt differs from the sealed model inputs")
    origin, active = receipt.get("origin"), receipt.get("active")
    for revision in (origin, active):
        require(isinstance(revision, dict) and type(revision.get("revision")) is int and revision["revision"] > 0
                and re.fullmatch("sha256:[a-f0-9]{64}", revision.get("digest", ""))
                and re.fullmatch("[a-f0-9]{64}", revision.get("catalogId", "")), "invalid Kaname authority revision")
    require(len(origin) == 3 and origin["revision"] == 1 and len(active) == 4 and active.get("projectorVersion") == "granteffect/v2"
            and (active["revision"] > 1 or origin.items() <= active.items()), "Kaname origin or active projection changed")
    app = read("-n", ns, "get", "deployment.apps", "kaname")
    meta = installed_object(app, "apps/v1", "Deployment", ns, "kaname", "kaname")
    template = app.get("spec", {}).get("template", {})
    for ann in (owner_ann, db_ann, pub_ann, meta["annotations"], template.get("metadata", {}).get("annotations", {})):
        require(ann.get("kaname.cloud/publication-profile") == profile
                and ann.get("kaname.cloud/publication-delivery-fingerprint") == fingerprint, "foreign Kaname publication")
    spec, status = template.get("spec", {}), app.get("status", {})
    init, main = spec.get("initContainers", []), spec.get("containers", [])
    replicas = app["spec"].get("replicas", 1)
    require(meta.get("resourceVersion") and meta.get("generation") and status.get("observedGeneration") == meta["generation"]
            and replicas >= 1 and all(status.get(k) == replicas for k in ("updatedReplicas", "replicas", "readyReplicas", "availableReplicas"))
            and spec.get("serviceAccountName") == "kaname" and spec.get("automountServiceAccountToken") is False
            and [c.get("name") for c in init] == ["openbao-private-agent", "migrate", "publish-model"]
            and [c.get("name") for c in main] == ["kaname"] and init[0].get("restartPolicy") == "Always"
            and init[0].get("image", "").endswith("/openbao/openbao:2.7.3@" + OPENBAO_AGENT_DIGEST)
            and all(c.get("image") == image and not c.get("restartPolicy") for c in [*init[1:], *main])
            and init[1].get("command") == ["/usr/local/bin/kaname-migrator", "up"]
            and init[2].get("command") == ["/usr/local/bin/kaname-migrator"]
            and init[2].get("args", [])[:2] == ["model", "startup"]
            and main[0].get("command") == ["/usr/local/bin/kaname", "serve"], "unready or foreign Kaname Pod template")
    source = "kaname-publication-receipt"
    volumes = [v for v in spec.get("volumes", []) if v.get("name") == "publication-state"]
    require(len(volumes) == 1, "missing or duplicated Kaname model state volume")
    volume, = volumes
    projection = volume.get("projected", {})
    sources = projection.get("sources", [])
    require(projection.get("defaultMode") == 0o440 and len(sources) == 2,
            "Kaname needs state and receipt in one projected volume")
    for item, key, optional in zip(sources, ("state.json", "receipt.json"), (False, True), strict=True):
        cm = item.get("configMap", {})
        require(set(item) == {"configMap"} and cm.get("name") == source and cm.get("optional", False) is optional
                and cm.get("items") == [{"key": key, "path": key}], "incorrect Kaname publication projection")
    for container in [*init, *main]:
        path = "/etc/kaname/publication"
        mounts = [v for v in container.get("volumeMounts", []) if v.get("name") == "publication-state"
                  or v.get("mountPath") == path]
        require(mounts == ([{"name": "publication-state", "mountPath": path, "readOnly": True}]
                           if container["name"] == "publish-model" else []), "incorrect Kaname publication mount")
        gate = ("IORI_MODEL_PUBLICATION_RECEIPT", "receipt.json") if container["name"] == "kaname" else None
        require(all(v.get("configMapRef", {}).get("name") != source for v in container.get("envFrom", [])),
                "Kaname publication requires individual ConfigMap keys")
        found = []
        for var in container.get("env", []):
            ref = var.get("valueFrom", {}).get("configMapKeyRef", {})
            if var.get("name") in ("IORI_MODEL_INSTALLATION_STATE", "IORI_MODEL_PUBLICATION_RECEIPT") or ref.get("name") == source:
                require(not var.get("value") and set(var.get("valueFrom", {})) == {"configMapKeyRef"}
                        and ref.get("optional", False) is False and ref.get("name") == source,
                        "Kaname publication key must be mandatory")
                found.append((var["name"], ref.get("key")))
        require(found == ([gate] if gate else []), "Kaname publication key assigned to the wrong stage")


def verify_kaname_federation(read):
    namespace, name = "prt-kaname", "iori-kind-identity"
    jobs = read("-n", namespace, "get", "jobs.batch")
    require(isinstance(jobs.get("items"), list) and
            all(j["metadata"]["name"] != name for j in jobs["items"]), "obsolete Kaname federation Job")
    record = read("-n", namespace, "get", "configmap", name)
    meta = record.get("metadata", {})
    annotations = meta.get("annotations", {})
    data = record.get("data", {})
    require(record.get("kind") == "ConfigMap" and record.get("immutable") is True and
            meta.get("uid") and meta.get("name") == name and meta.get("namespace") == namespace and
            not meta.get("deletionTimestamp") and not meta.get("ownerReferences") and not record.get("binaryData") and
            meta.get("labels", {}).get("app.kubernetes.io/managed-by") == "Helm" and
            annotations.get("meta.helm.sh/release-name") == "kaname" and
            annotations.get("meta.helm.sh/release-namespace") == namespace and
            set(data) == {"initial-federation.json", "initial-federation.sha256",
                          "acl-initial-federation.json", "acl-initial-federation.sha256", "signer.kid"},
            "Kaname federation reservation was not sealed by the installed release")
    raw = data["initial-federation.json"]
    require(hashlib.sha256(raw.encode()).hexdigest() == data["initial-federation.sha256"],
            "Kaname federation receipt digest mismatch")
    try:
        intent = json.loads(raw)
        pem = intent["publicKeyPem"].splitlines()
        spki = base64.b64decode("".join(pem[1:-1]), validate=True)
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise AcceptanceFailure("invalid Kaname federation public record") from exc
    expected = {"module": "iori-controller-installation", "accountId": "acc1a18042d81fb438d6",
                "serviceAccountName": "kacho-iori-controller", "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443",
                "issuer": "https://kubernetes.default.svc.cluster.local", "keyAlgorithm": "RS256",
                "subject": "system:serviceaccount:prt-iori:iori-controller"}
    require(set(intent) == set(expected) | {"clientId", "expiresAt", "publicKeyPem"} and
            all(intent.get(k) == value for k, value in expected.items()) and
            isinstance(intent.get("clientId"), str) and re.fullmatch(r"soc[0-9a-hjkmnp-tv-z]{17}", intent["clientId"]) and
            isinstance(intent.get("expiresAt"), int) and time.time() < intent["expiresAt"] <= time.time() + 48 * 3600 and
            len(pem) >= 3 and pem[0] == "-----BEGIN PUBLIC KEY-----" and pem[-1] == "-----END PUBLIC KEY-----" and
            spki and base64.urlsafe_b64encode(hashlib.sha256(spki).digest()).rstrip(b"=").decode() == data["signer.kid"],
            "Kaname federation signer or controller binding does not match this installation")
    acl_raw = data["acl-initial-federation.json"]
    acl = console_json_object(acl_raw)
    acl_expected = {
        **intent,
        "module": "iori-acl-controller-installation",
        "serviceAccountName": "kacho-iori-acl-controller",
        "subject": "system:serviceaccount:prt-iori:iori-vault-projection-reconcile",
        "audience": "https://iori-api-projection.prt-iori.svc.cluster.local:11444",
        "clientId": acl.get("clientId"),
    }
    require(hashlib.sha256(acl_raw.encode()).hexdigest() == data["acl-initial-federation.sha256"]
            and acl == acl_expected and isinstance(acl.get("clientId"), str)
            and re.fullmatch(r"soc[0-9a-hjkmnp-tv-z]{17}", acl["clientId"]) and acl["clientId"] != intent["clientId"],
            "Kaname ACL federation differs from its separate installed controller binding")


def verify_carrier_publication(read, package):
    """Bind the pre-verified package to the immutable Zot input and publication receipt."""
    component = release_manifest(package)["components"]["iori-launch-init"]
    digest = component.get("digest")
    require(component.get("path") == "oci/iori-launch-init" and isinstance(digest, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid packaged carrier manifest reference")
    image = "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@" + digest

    _, configuration = installed_public_map(read, "prt-zot", "iori-launch-publisher-config", {"carrier-digest"})
    require(configuration["carrier-digest"] == digest, "Zot publisher input differs from the packaged local carrier")
    _, receipt = installed_public_map(read, "prt-zot", "iori-launch-publisher", {
        "carrier-image", "publisher-public.pem", "publisher-key.sha256", "signature-bundle.json"})
    key = receipt.get("publisher-public.pem", "")
    require(receipt["carrier-image"] == image and receipt["publisher-key.sha256"] == hashlib.sha256(key.encode()).hexdigest(),
            "Zot carrier publication differs from the packaged manifest or signer")
    return image


def verify_public_gateway_mounts(container, expected):
    mounts = container.get("volumeMounts", [])
    require(len(mounts) == len(expected)
            and {mount.get("name"): (mount.get("mountPath"), mount.get("readOnly", False)) for mount in mounts} == expected
            and all(not any(mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation")) for mount in mounts)
            and not container.get("volumeDevices"),
            "public gateway container has unexpected volume access")


def verify_public_gateway_runtime_projection(volume):
    require(set(volume) == {"name", "projected"}, "public gateway runtime requires its projected volume")
    sources = volume["projected"].get("sources", [])
    expected = {
        ("configMap", "trust-backend-servers"): {"ca.crt": "backend-ca.crt"},
        ("configMap", "trust-kaname-server"): {"ca.crt": "kaname-ca.crt"},
        ("configMap", "trust-kaname-internal"): {"ca.crt": "iam-ca.crt"},
        ("configMap", "trust-kaname-login-edge"): {"ca.crt": "login-ca.crt"},
        ("secret", "tls-iori-gateway-server"): {"tls.crt": "server.crt", "tls.key": "server.key"},
        ("secret", "tls-iori-gateway-to-kaname-client"): {"tls.crt": "iam.crt", "tls.key": "iam.key"},
        ("secret", "tls-iori-gateway-to-kaname-login-client"): {"tls.crt": "login.crt", "tls.key": "login.key"},
        ("configMap", "iori-api-oauth-primary-receipt"): {"client-id": "primary.id"},
        ("configMap", "iori-api-oauth-registration-receipt"): {"client-id": "registration.id"},
    }
    for source in sources:
        require(len(source) == 1, "public gateway runtime has an unexpected projection")
        kind, reference = next(iter(source.items()))
        require(not reference.get("optional"), "public gateway requires mandatory runtime projections")
        wanted = expected.pop((kind, reference.get("name")), None)
        items = reference.get("items", [])
        require(wanted is not None and len(items) == len(wanted)
                and {item.get("key"): item.get("path") for item in items} == wanted,
                "public gateway runtime projects unexpected credentials")
    require(not expected, "public gateway runtime projection is incomplete")


def verify_public_gateway_pods(read):
    ns, account = "prt-iori", "kacho-iori-gateway"
    sts = read("get", "statefulset.apps", PUBLIC_GATEWAY, "-n", ns)
    meta = installed_object(sts, "apps/v1", "StatefulSet", ns, PUBLIC_GATEWAY, "iori")
    spec, status = sts["spec"], sts.get("status", {})
    revision = status.get("currentRevision")
    require(spec.get("replicas") == 2 and spec.get("serviceName") == PUBLIC_GATEWAY
            and spec.get("podManagementPolicy") == "OrderedReady" and spec.get("selector") == {"matchLabels": PUBLIC_GATEWAY_LABELS}
            and type(meta.get("generation")) is int and meta["generation"] > 0 and status.get("observedGeneration") == meta["generation"]
            and all(status.get(key) == 2 for key in ("replicas", "readyReplicas", "currentReplicas", "updatedReplicas"))
            and revision and revision == status.get("updateRevision"),
            "public gateway StatefulSet does not have two current, ready replicas")
    sa = read("get", "serviceaccount", account, "-n", ns)
    installed_object(sa, "v1", "ServiceAccount", ns, account, "iori")
    require(sa.get("automountServiceAccountToken") is False, "public gateway ServiceAccount enables token automount")
    selector = ",".join(f"{key}={value}" for key, value in PUBLIC_GATEWAY_LABELS.items())
    pods = read("get", "pods", "-n", ns, "-l", selector).get("items", [])
    expected_names = {f"{PUBLIC_GATEWAY}-{ordinal}" for ordinal in range(2)}
    require(len(pods) == 2 and {pod.get("metadata", {}).get("name") for pod in pods} == expected_names,
            "public gateway does not have its two expected Pods")
    pod_uids = set()
    for pod in pods:
        pod_meta = installed_object(pod, "v1", "Pod", ns, pod["metadata"]["name"])
        pod_uids.add(pod_meta["uid"])
        owners = pod_meta.get("ownerReferences", [])
        require(len(owners) == 1
                and all(owners[0].get(key) == value for key, value in
                        {"apiVersion": "apps/v1", "kind": "StatefulSet", "name": PUBLIC_GATEWAY,
                         "uid": meta["uid"], "controller": True}.items())
                and pod_meta.get("labels", {}).get("controller-revision-hash") == revision,
                "public gateway Pod has a foreign owner or revision")
        pod_spec, pod_status = pod["spec"], pod.get("status", {})
        require(pod_spec.get("serviceAccountName") == account and pod_spec.get("automountServiceAccountToken") is False
                and not any(pod_spec.get(key) for key in ("shareProcessNamespace", "hostPID", "hostIPC", "hostNetwork", "ephemeralContainers")),
                "public gateway Pod exposes installation credentials to runtime")
        require(pod_status.get("phase") == "Running" and
                all(managed_https_condition(pod, name).get("status") == "True" for name in ("Ready", "Initialized")),
                "public gateway Pod is not ready")
        require(not pod_spec.get("initContainers") and not pod_status.get("initContainerStatuses"),
                "public gateway must not run bootstrap containers")
        containers = pod_spec.get("containers", [])
        container_statuses = pod_status.get("containerStatuses", [])
        require(len(containers) == len(container_statuses) == 1 and containers[0].get("name") == PUBLIC_GATEWAY
                and containers[0].get("args") == ["public-gateway"]
                and container_statuses[0].get("name") == PUBLIC_GATEWAY and container_statuses[0].get("ready") is True
                and "running" in container_statuses[0].get("state", {})
                and not containers[0].get("command") and not containers[0].get("envFrom"),
                "public gateway runtime is not ready or has unexpected configuration")
        # These two non-secret, pinned Kaname subjects delimit the project
        # grants the gateway can recognize. Reject extra variables, valueFrom,
        # aliases, duplicates, and reader/controller substitutions.
        require(containers[0].get("env") == [
            {"name": "IORI_GATEWAY_READER_ID", "value": REGISTRATION_READER},
            {"name": "IORI_GATEWAY_CONTROLLER_ID", "value": KIND_CONTROLLER},
        ], "public gateway grant subjects differ from the installed Kind profile")
        verify_public_gateway_mounts(containers[0], {"gateway": ("/var/run/iori/gateway", True),
                                                    "metrics-registry": (METRICS_DIRECTORY, True)})
        volumes = pod_spec.get("volumes", [])
        runtime_volumes = [volume for volume in volumes if volume.get("name") == "gateway"]
        require(len(runtime_volumes) == 1 and len(volumes) == 2,
                "public gateway requires only its runtime volume and the metrics registry")
        verify_metrics_reader(pod_spec, PUBLIC_GATEWAY)
        verify_public_gateway_runtime_projection(runtime_volumes[0])
    require(len(pod_uids) == 2, "public gateway Pod identities are not distinct")


def verify_public_gateway_receipts(read):
    ns, release, install = "prt-iori", "iori", "iori-mvp"
    audiences = {"primary": PORTALS[0][1], "registration": KANAME, "vault": "https://openbao.prt-openbao.svc.cluster.local:8200"}
    identities = {key: set() for key in ("uid", "resource-id", "client-id", "attempt")}
    for purpose, origin in PORTALS:
        job_name = f"iori-api-oauth-{purpose}"
        jobs = read("get", "jobs.batch", "-n", ns, "--field-selector", f"metadata.name={job_name}")
        require(jobs.get("items") == [], "a retired public gateway OAuth Job is still present")
        name, client, callback = f"{job_name}-receipt", f"iori-cli-{purpose}", f"{origin}/cli/v1/oauth/callback"
        receipt = read("get", "configmap", name, "-n", ns)
        meta = installed_object(receipt, "v1", "ConfigMap", ns, name, release)
        audience = audiences[purpose]
        annotations = {
            "helm.sh/resource-policy": "keep",
            "iori.pro-robotech.io/portal-client-name": client,
            "iori.pro-robotech.io/kaname-issuer": KANAME,
            "iori.pro-robotech.io/kaname-audience": audience,
            "iori.pro-robotech.io/portal-oauth-callback": callback,
            "iori.pro-robotech.io/portal-enrollment-purpose": purpose,
        }
        scope = ["iori.portal-oauth.v2", install, ns, release, name, meta["uid"], purpose, client, KANAME, audience, callback]
        binding = hashlib.sha256(json.dumps(scope, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
        data = receipt.get("data", {})
        require(receipt.get("immutable") is True and not receipt.get("binaryData")
                and meta.get("labels", {}).get("iori.pro-robotech.io/installation-id") == install
                and all(meta.get("annotations", {}).get(key) == value for key, value in annotations.items())
                and set(data) == {"attempt", "binding", "resource-id", "client-id"} and data.get("binding") == binding
                and all(isinstance(data.get(key), str) and re.fullmatch(pattern, data[key]) for key, pattern in
                        {"attempt": r"[0-9a-f]{32}", "resource-id": r"ic-[0-9a-hjkmnp-tv-z]{17}",
                         "client-id": r"oic-[0-9a-hjkmnp-tv-z]{17}"}.items()),
                f"public gateway OAuth receipt is not sealed for {purpose}")
        identities["uid"].add(meta["uid"])
        for key in ("resource-id", "client-id", "attempt"):
            identities[key].add(data[key])
    require(all(len(values) == len(PORTALS) for values in identities.values()),
            "public gateway OAuth receipt identities are not distinct")


def public_gateway_parent(ref, namespace, section=None):
    group = MANAGED_HTTPS_GATEWAY_VERSION.split("/", 1)[0]
    return (ref.get("group", group) == group and ref.get("kind", "Gateway") == "Gateway"
            and ref.get("namespace", namespace) == "prt-envoy" and ref.get("name") == "public-gw"
            and (section is None or ref.get("sectionName") == section and
                 ref.get("port", 9096 if section == "kaname-auth" else 443) == (9096 if section == "kaname-auth" else 443)))


def verify_public_gateway_route_rules(rules, namespace, section):
    if namespace == "prt-iori":
        prefix = "/" if section == "iori-api" else "/cli/v1"
        require(len(rules) == 1 and rules[0].get("matches") == [{"path": {"type": "PathPrefix", "value": prefix}}]
                and not rules[0].get("filters"), "public Iori route differs from its listener scope")
    static = {
        "kaname-auth-edge-form": {"/login", "/registration", "/verification"},
        "kaname-auth-edge-script": {"/kaname-auth.js"},
    } if namespace == "prt-kaname" else {}
    backends = 0
    for rule in rules:
        refs, filters = rule.get("backendRefs", []), rule.get("filters", [])
        if refs:
            backends += 1
            backend = refs[0]
            require(len(refs) == 1 and backend.get("name") == PUBLIC_GATEWAY and backend.get("group", "") == ""
                    and backend.get("kind", "Service") == "Service" and backend.get("namespace", namespace) == "prt-iori"
                    and backend.get("port") == 443 and backend.get("weight", 1) == 1 and not backend.get("filters")
                    and all(item.get("type") in ("RequestHeaderModifier", "ResponseHeaderModifier") for item in filters),
                    "public HTTPRoute has a backend or filter outside the gateway")
        else:
            require(len(filters) == 1 and filters[0].get("type") == "ExtensionRef",
                    "public HTTPRoute has a rule without its gateway backend")
            extension = filters[0].get("extensionRef", {})
            paths = static.pop(extension.get("name"), None)
            matches = rule.get("matches", [])
            require(paths is not None and extension.get("kind") == "HTTPRouteFilter"
                    and extension.get("group") == "gateway.envoyproxy.io" and len(matches) == len(paths)
                    and all(match.keys() == {"method", "path"} and match["method"] == "GET" and match["path"].get("type") == "Exact"
                            for match in matches) and {match["path"].get("value") for match in matches} == paths,
                    "public HTTPRoute has an unexpected inline response")
    require(backends > 0 and not static, "public HTTPRoute lacks its gateway backend or inline responses")


def verify_public_gateway_routes(read):
    ns, group = "prt-iori", MANAGED_HTTPS_GATEWAY_VERSION.split("/", 1)[0]
    service = read("get", "service", PUBLIC_GATEWAY, "-n", ns)
    installed_object(service, "v1", "Service", ns, PUBLIC_GATEWAY, "iori")
    ports = service["spec"].get("ports", [])
    require(service["spec"].get("selector") == PUBLIC_GATEWAY_LABELS and service["spec"].get("type") == "ClusterIP"
            and len(ports) == 1 and all(ports[0].get(key) == value for key, value in
                                      {"name": "public", "port": 443, "targetPort": "public", "protocol": "TCP"}.items()),
            "public gateway Service does not select the TLS listener")
    grant_name = "kaname-to-iori-gateway"
    grant = read("get", "referencegrants." + group, grant_name, "-n", ns)
    installed_object(grant, MANAGED_HTTPS_GATEWAY_VERSION, "ReferenceGrant", ns, grant_name, "iori")
    require(grant["spec"] == {"from": [{"group": group, "kind": "HTTPRoute", "namespace": "prt-kaname"}],
                              "to": [{"group": "", "kind": "Service", "name": PUBLIC_GATEWAY}]},
            "public gateway cross-namespace ReferenceGrant has an unexpected scope")

    policy = read("get", "backendtlspolicies." + group, PUBLIC_GATEWAY, "-n", ns)
    meta = installed_object(policy, MANAGED_HTTPS_GATEWAY_VERSION, "BackendTLSPolicy", ns, PUBLIC_GATEWAY, "iori")
    targets = policy["spec"].get("targetRefs", [])
    tls = policy["spec"].get("validation", {})
    hostname = f"{PUBLIC_GATEWAY}.prt-iori.svc.cluster.local"
    require(targets == [{"group": "", "kind": "Service", "name": PUBLIC_GATEWAY, "sectionName": "public"}]
            and tls.get("hostname") == hostname and tls.get("subjectAltNames") == [{"type": "Hostname", "hostname": hostname}]
            and tls.get("caCertificateRefs") == [{"group": "", "kind": "ConfigMap", "name": "trust-backend-servers"}]
            and not tls.get("wellKnownCACertificates"),
            "public gateway BackendTLSPolicy has an unexpected target or trust profile")
    ancestors = policy.get("status", {}).get("ancestors", [])
    expected = {(ns, PUBLIC_GATEWAY_ROUTE_NAMES[purpose]): (PUBLIC_GATEWAY_ROUTE_NAMES[purpose], parse.urlsplit(origin).hostname)
                for purpose, origin in PORTALS}
    expected["prt-kaname", "kaname-auth-edge"] = ("kaname-auth", parse.urlsplit(KANAME).hostname)
    for namespace, release in ((ns, "iori"), ("prt-kaname", "kaname")):
        routes = read("get", "httproutes." + group, "-n", namespace).get("items", [])
        for route in routes:
            parents = route["spec"].get("parentRefs", [])
            if not any(public_gateway_parent(parent, namespace) for parent in parents):
                continue
            name = route.get("metadata", {}).get("name")
            target = expected.pop((namespace, name), None)
            require(target is not None, "unexpected HTTPRoute on the shared public Gateway")
            section, host = target
            route_meta = installed_object(route, MANAGED_HTTPS_GATEWAY_VERSION, "HTTPRoute", namespace, name, release)
            require(len(parents) == 1 and public_gateway_parent(parents[0], namespace, section)
                    and route["spec"].get("hostnames") == [host],
                    "public HTTPRoute has an unexpected listener or hostname")
            verify_public_gateway_route_rules(route["spec"].get("rules", []), namespace, section)
            statuses = route.get("status", {}).get("parents", [])
            require(len(statuses) == 1 and public_gateway_parent(statuses[0].get("parentRef", {}), namespace, section)
                    and statuses[0].get("controllerName") == PUBLIC_GATEWAY_CONTROLLER
                    and current_managed_https_conditions(statuses[0].get("conditions", []), route_meta.get("generation"),
                                                         "Accepted", "ResolvedRefs"),
                    "public HTTPRoute is not accepted with resolved references")
            attached = [row for row in ancestors if public_gateway_parent(row.get("ancestorRef", {}), ns, section)
                        and row.get("controllerName") == PUBLIC_GATEWAY_CONTROLLER]
            require(len(attached) == 1 and current_managed_https_conditions(attached[0].get("conditions", []), meta.get("generation"),
                                                                          "Accepted", "ResolvedRefs"),
                    "public gateway BackendTLSPolicy is not ready for its listener")
    require(not expected, "an expected public HTTPRoute is missing")


def verify_public_gateway(runner):
    verify_public_gateway_pods(runner.read_kube)
    verify_public_gateway_receipts(runner.read_kube)
    verify_public_gateway_routes(runner.read_kube)


def wait_envoy_response(deadline, connect, port, wire, marker, revision, *, previous=None):
    # Gateway Programmed can precede activation of the listener and its
    # endpoints. A readiness sample never counts towards the two final GETs.
    message = "managed HTTPS did not become ready before the deadline (stage=envoy_response)"
    if previous is None:
        previous = {"2": b"iori-ready", "3": b"iori-next2"}.get(revision)
    reported = False
    while True:
        remaining = seconds_left(deadline, message)
        try:
            with ExitStack() as stack:
                conn = connect(stack, port, min(10, remaining))
                conn.sendall(wire)
                with http.client.HTTPResponse(conn) as response:
                    response.begin()
                    if response.status == 200:
                        body = response.read(len(marker) + 1)
                        if body == marker:
                            seconds_left(deadline, message)
                            return
                        require(previous is not None and body == previous,
                                "managed HTTPS readiness returned an unknown revision")
                    else:
                        require(response.status in (502, 503, 504), "unexpected managed HTTPS readiness status")
        except (ConnectionResetError, ConnectionRefusedError, TimeoutError, ssl.SSLEOFError):
            # An unprogrammed listener can close the socket before TLS.
            # Trust, hostname and leaf verification errors remain terminal.
            pass
        remaining = seconds_left(deadline, message)
        if not reported:
            print("CHECK managed HTTPS waiting stage=envoy_response", f"remaining_ms={int(remaining * 1000)}", flush=True)
            reported = True
        time.sleep(min(2, remaining))


def managed_https_endpoints_ready(slices, service, pod, port):
    service_meta, pod_meta, pod_status = service["metadata"], pod["metadata"], pod.get("status", {})
    account, service_name = service_meta["namespace"], service_meta["name"]
    families = service["spec"].get("ipFamilies", [])
    primary = pod_status.get("podIP")
    addresses = [item.get("ip") for item in pod_status.get("podIPs", [])] or [primary]
    if not primary or addresses[0] != primary or not all(isinstance(address, str) for address in addresses):
        return False
    try:
        ips = [ipaddress.ip_address(value) for value in addresses]
    except ValueError:
        return False
    expected = {f"IPv{ip.version}": str(ip) for ip in ips if f"IPv{ip.version}" in families}
    if len(ips) != len({ip.version for ip in ips}) or not expected or set(expected) != set(families):
        return False
    matched, slice_uids = set(), set()
    for entry in slices.get("items", []):
        meta = entry.get("metadata", {})
        uid = meta.get("uid")
        labels = meta.get("labels", {})
        require(entry.get("apiVersion") == "discovery.k8s.io/v1" and entry.get("kind") == "EndpointSlice"
                and meta.get("namespace") == account and managed_https_uid(uid) and uid not in slice_uids
                and not meta.get("deletionTimestamp") and labels.get("kubernetes.io/service-name") == service_name
                and labels.get("endpointslice.kubernetes.io/managed-by") == "endpointslice-controller.k8s.io",
                "managed HTTPS received an unexpected EndpointSlice")
        slice_uids.add(uid)
        owner = managed_https_owner(meta, "v1", "Service", controller=True)
        require((owner["name"], owner["uid"]) == (service_name, service_meta["uid"]),
                "managed HTTPS EndpointSlice has a different Service owner")
        endpoints, ports = entry.get("endpoints", []), entry.get("ports", [])
        if not endpoints and not ports:
            continue
        family = entry.get("addressType")
        if (family not in expected or len(ports) != 1 or
                {key: ports[0].get(key) for key in ("name", "protocol", "port")}
                != {"name": "http", "protocol": "TCP", "port": port}):
            return False
        for endpoint in endpoints:
            ref, conditions = endpoint.get("targetRef", {}), endpoint.get("conditions", {})
            if (family in matched or endpoint.get("addresses") != [expected[family]]
                    or ref.get("kind") != "Pod" or ref.get("apiVersion", "v1") != "v1" or ref.get("fieldPath")
                    or (ref.get("namespace"), ref.get("name"), ref.get("uid")) != (account, pod_meta["name"], pod_meta["uid"])
                    or (endpoint.get("nodeName") and endpoint["nodeName"] != pod["spec"].get("nodeName"))
                    or conditions.get("ready") is not True or conditions.get("serving") is not True
                    or conditions.get("terminating") is not False):
                return False
            matched.add(family)
    return matched == set(expected)


def managed_https_request_matches(certificate, issued, requester, revision):
    cert_meta = certificate["metadata"]
    name, namespace = cert_meta["name"], cert_meta["namespace"]
    meta, spec = issued.get("metadata", {}), issued.get("spec", {})
    annotations = meta.get("annotations", {})
    owners = meta.get("ownerReferences", [])
    return (issued.get("apiVersion") == "cert-manager.io/v1" and issued.get("kind") == "CertificateRequest"
            and meta.get("namespace") == namespace and meta.get("name") == f"{name}-{revision}"
            and managed_https_uid(meta.get("uid")) and not meta.get("deletionTimestamp") and len(owners) == 1
            and all(owners[0].get(key) == value for key, value in {
                "kind": "Certificate", "apiVersion": "cert-manager.io/v1", "name": name,
                "uid": cert_meta["uid"], "controller": True,
            }.items())
            and annotations.get("cert-manager.io/certificate-name") == name
            and annotations.get("cert-manager.io/certificate-revision") == str(revision)
            and spec.get("issuerRef") == certificate["spec"]["issuerRef"] and not spec.get("isCA")
            and spec.get("username") == "system:serviceaccount:prt-cert-manager:cert-manager"
            and spec.get("uid") == requester)


def managed_https_pending_request_revision(certificate, account, name):
    meta, status = certificate.get("metadata", {}), certificate.get("status", {})
    generation = meta.get("generation")
    issuer = {"group": "cert-manager.io", "kind": "Issuer", "name": "bao-" + name.removesuffix("-tls")}
    if (certificate.get("apiVersion") != "cert-manager.io/v1" or certificate.get("kind") != "Certificate"
            or meta.get("namespace") != account or meta.get("name") != name
            or not managed_https_uid(meta.get("uid")) or meta.get("deletionTimestamp")
            or type(generation) is not int or generation <= 0
            or certificate.get("spec", {}).get("issuerRef") != issuer):
        return None
    issuing = managed_https_condition(certificate, "Issuing", generation=generation)
    if issuing.get("status") == "True":
        if not status.get("nextPrivateKeySecretName"):
            return None
    elif issuing.get("status") != "False" or not status.get("lastFailureTime"):
        return None
    revision = status.get("revision", 0)
    if type(revision) is int and 0 <= revision < 2**63 - 1:
        return revision + 1
    return None


def verify_managed_https_issuance(certificate, issued, requester):
    require(managed_https_request_matches(certificate, issued, requester, certificate["status"]["revision"]),
            "managed HTTPS CertificateRequest does not belong to the current issuer and certificate")
    status = issued.get("status", {})
    conditions = status.get("conditions", [])
    by_type = {condition["type"]: condition for condition in conditions}
    require(len(by_type) == len(conditions) and "Denied" not in by_type,
            "managed HTTPS CertificateRequest has denied or ambiguous conditions")
    ready = by_type.get("Ready", {})
    if (ready.get("status"), ready.get("reason"), by_type.get("Approved", {}).get("status")) != ("True", "Issued", "True"):
        return None
    raw = status.get("certificate")
    require(isinstance(raw, str) and 0 < len(raw) <= 256 * 1024, "managed HTTPS issuance has no bounded public certificate")
    try:
        pem = MANAGED_HTTPS_PEM.match(base64.b64decode(raw, validate=True))
        require(pem is not None, "managed HTTPS issuance has no PEM leaf")
        return ssl.PEM_cert_to_DER_cert(pem[0].decode("ascii"))
    except ValueError:
        raise AcceptanceFailure("managed HTTPS issuance has invalid public certificate encoding") from None


def verify_trust_manager_identity(pair):
    dns = "trust-manager.prt-trust-manager.svc"
    require(len(pair) == 2 and {item["kind"] for item in pair} == {"Issuer", "Certificate"},
            "expected exactly the trust-manager webhook issuer and certificate")
    for obj in pair:
        meta, spec = obj["metadata"], obj["spec"]
        labels, annotations = meta.get("labels", {}), meta.get("annotations", {})
        require(obj.get("apiVersion") == "cert-manager.io/v1" and meta.get("name") == "trust-manager"
                and meta.get("namespace") == "prt-trust-manager" and not meta.get("deletionTimestamp")
                and labels.get("app.kubernetes.io/managed-by") == "Helm"
                and annotations.get("meta.helm.sh/release-name") == "trust-manager"
                and annotations.get("meta.helm.sh/release-namespace") == "prt-trust-manager"
                and any(c["type"] == "Ready" and c["status"] == "True"
                        and c.get("observedGeneration", meta["generation"]) == meta["generation"]
                        for c in obj.get("status", {}).get("conditions", [])),
                "expected a current Helm-owned trust-manager webhook identity")
        if obj["kind"] == "Issuer":
            require(spec == {"selfSigned": {}}, "unexpected trust-manager webhook issuer")
        else:
            require(spec.get("secretName") == "trust-manager-tls" and spec.get("commonName") == dns
                    and spec.get("dnsNames") == [dns] and spec.get("revisionHistoryLimit") == 1
                    and spec.get("issuerRef") == {"name": "trust-manager", "kind": "Issuer", "group": "cert-manager.io"}
                    and not any(spec.get(k) for k in ("isCA", "ipAddresses", "uris", "emailAddresses", "otherNames"))
                    and spec.get("privateKey", {}).get("rotationPolicy") == "Always"
                    and spec.get("secretTemplate", {}).get("annotations") == {"cert-manager.io/allow-direct-injection": "true"}
                    and set(spec.get("usages", ())) <= {"digital signature", "key encipherment", "server auth"},
                    "unexpected trust-manager webhook certificate profile")


OPENBAO_BOOTSTRAP_ISSUER = "iori-kind-selfsigned"
OPENBAO_BOOTSTRAP_CERTIFICATE = "tls-openbao-bootstrap-server"
OPENBAO_BOOTSTRAP_TRUST = {"name": "openbao-tls", "key": "tls.crt"}
OPENBAO_BOOTSTRAP_URL = "https://openbao.prt-openbao.svc.cluster.local:8215"


def verify_openbao_bootstrap_ca_absent(kube):
    retired = output(*kube, "get", "secret", "iori-kind-openbao-ca", "-n", "prt-openbao",
                     "--ignore-not-found", "-o", "name")
    require(not retired.strip(), "prt-openbao still has the retired bootstrap CA Secret")


def verify_openbao_bootstrap_profile(spec):
    expected_dns = ["openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"]
    require(spec.get("secretName") == OPENBAO_BOOTSTRAP_TRUST["name"]
            and spec.get("issuerRef") == {"name": OPENBAO_BOOTSTRAP_ISSUER, "kind": "Issuer", "group": "cert-manager.io"}
            and spec.get("commonName") == expected_dns[-1]
            and sorted(spec.get("dnsNames", ())) == expected_dns
            and sorted(spec.get("usages", ())) == ["digital signature", "server auth"]
            and spec.get("duration") in ("2160h", "2160h0m0s")
            and spec.get("renewBefore") in ("360h", "360h0m0s")
            and spec.get("privateKey") == {"algorithm": "ECDSA", "encoding": "PKCS8", "size": 256,
                                           "rotationPolicy": "Always"}
            and not any(spec.get(key) for key in ("isCA", "ipAddresses", "uris", "emailAddresses", "otherNames",
                                                  "subject", "literalSubject", "renewBeforePercentage")),
            "unexpected OpenBao bootstrap server certificate profile")


def verify_installed_certificates(items, managed=None, *, database=False, native_jobs=True):
    counts = {"prt-iori": 27, "prt-kaname": 10, "prt-openbao": 6, "prt-envoy": 4,
              "prt-cnpg": 1, "prt-zot": 1, "prt-oci-publish": 3, "prt-observability": 3, "prt-kyverno": 2}
    if database:
        counts.update({"prt-iori": 45, "prt-cnpg": 9, "prt-openbao": 9})
    unbound = {TENANT_DATABASE_ISSUER} if database else set()
    expected_digest = DATABASE_CERTIFICATE_BINDINGS_SHA256 if database else CERTIFICATE_BINDINGS_SHA256
    if database and native_jobs:
        counts.update({"prt-iori": 46, "prt-openbao": 10})
        unbound.update(("prt-cnpg", name) for name in TENANT_DATABASE_CLIENTS.values())
        expected_digest = NATIVE_JOB_CERTIFICATE_BINDINGS_SHA256
    total = sum(counts.values())
    issuers, references, leaves, outputs = set(), set(), set(), set()
    root_issuers = set()
    system, dynamic, trust_manager = [], [], []
    for obj in items:
        meta, spec = obj["metadata"], obj["spec"]
        ns, name = meta["namespace"], meta["name"]
        if ns == "prt-trust-manager":
            trust_manager.append(obj)
            continue
        if ns not in counts:
            require(managed, "unexpected namespace in certificate inventory")
            dynamic.append(obj)
            continue
        system.append(obj)
        require(any(c["type"] == "Ready" and c["status"] == "True" and
                    c.get("observedGeneration", meta["generation"]) == meta["generation"]
                    for c in obj.get("status", {}).get("conditions", [])),
                f"{ns}/{name} has no current Ready condition")
        if obj["kind"] == "Issuer":
            path = spec.get("vault", {}).get("path", "")
            if path.partition("/")[0] == "pki-root":
                role = name.removeprefix("bao-")
                address = ns, role
                auth = spec["vault"].get("auth", {}).get("kubernetes")
                require(address in ROOT_WEBHOOK_CERTIFICATES and name == "bao-" + role
                        and path == f"pki-root/sign/{role}" and address not in root_issuers
                        and auth == {"mountPath": "/v1/auth/k8s-kind", "role": name,
                                     "serviceAccountRef": {"name": name}},
                        f"{ns}/{name}: unexpected system-root webhook Issuer")
                root_issuers.add(address)
            if (ns, name) == ("prt-openbao", OPENBAO_BOOTSTRAP_ISSUER):
                require(spec == {"selfSigned": {}}, "unexpected OpenBao bootstrap Issuer")
            if (ns, name) == ("prt-openbao", "bao-openbao-server"):
                vault = spec.get("vault", {})
                require(vault.get("server") == OPENBAO_BOOTSTRAP_URL
                        and vault.get("caBundleSecretRef") == OPENBAO_BOOTSTRAP_TRUST and "caBundle" not in vault,
                        "unexpected OpenBao bootstrap Vault trust")
            issuers.add((ns, name))
            continue
        require(obj["kind"] == "Certificate", "unexpected PKI resource")
        require(not spec.get("isCA"), "unexpected certificate authority")
        if (ns, name) == ("prt-openbao", OPENBAO_BOOTSTRAP_CERTIFICATE):
            verify_openbao_bootstrap_profile(spec)
        if ns == "prt-iori":
            require(spec["secretName"] == name, f"{ns}/{name} does not own its namesake Secret")
        counts[ns] -= 1
        ref = spec["issuerRef"]
        require(ref.get("kind", "Issuer") == "Issuer" and ref.get("group", "cert-manager.io") == "cert-manager.io",
                "expected a namespaced cert-manager issuer")
        references.add((ns, ref["name"]))
        leaves.add((ns, name))
        outputs.add((ns, spec["secretName"]))
        if ns == "prt-observability":
            expected = {
                "tls-victoria-operator-webhook-server": ("bao-victoria-webhook", "iori-victoria-operator-validation"),
                "tls-victoria-logs-server": ("bao-victoria-logs-server", "tls-victoria-logs-server"),
                "tls-victoria-metrics-server": ("bao-victoria-metrics-server", "tls-victoria-metrics-server"),
            }
            require(expected.get(name) == (ref["name"], spec["secretName"]), "unexpected observability server identity")
        usage = set(spec.get("usages", ())) & {"client auth", "server auth"}
        role = {frozenset(): "signer", frozenset({"server auth"}): "server",
                frozenset({"client auth"}): "client", frozenset({"client auth", "server auth"}): "peer"}[frozenset(usage)]
        require(name.startswith("tls-") and name.endswith("-" + role), f"{ns}/{name} differs from its certificate usage")
    verify_trust_manager_identity(trust_manager)
    require(root_issuers == ROOT_WEBHOOK_CERTIFICATES.keys(), "missing system-root webhook Issuer")
    require(not any(counts.values()) and len(leaves) == len(outputs) == len(references) == total
            and references.isdisjoint(unbound) and issuers == references | unbound,
            "unexpected certificate, output or issuer inventory")
    require(len(system) == total + len(issuers) and certificate_bindings_digest(system) == expected_digest,
            "installed certificate identities, signing roles or output names differ from the Kind package")
    if managed:
        verify_managed_https_certificates(dynamic, managed)
    return system


ADMISSION_SERVICE = "iori-controller-native-create"
ADMISSION_SOURCE = "prt-iori/tls-iori-controller-admission-server"
MANAGED_HTTPS_ADMISSION_PATH = "/validate/managed-https-create"
MANAGED_HTTPS_REQUEST_ADMISSION_PATH = "/validate/managed-https-request"
MANAGED_HTTPS_ADMISSION_CONDITION = (
    'request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" || '
    "(has(request.namespace) && request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$') && "
    "object.metadata.name.matches('^iori-web-[a-f0-9]{32}(-upstream|-tls)?$'))"
)
WAL_CLIENT_POLICY_CONDITION = (
    '!(request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" && '
    "request.operation == 'UPDATE' && request.resource.group == 'networking.k8s.io' && "
    "request.resource.version == 'v1' && request.resource.resource == 'networkpolicies' && "
    "request.namespace == 'prt-iori' && request.name == 'iori-postgres-clients')"
)
CNPG_INGRESS_POLICY_CONDITION = (
    '!(request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" && '
    "request.resource.group == 'networking.k8s.io' && request.resource.version == 'v1' && "
    "request.resource.resource == 'networkpolicies' && request.namespace == 'prt-cnpg' && "
    "((request.operation in ['CREATE', 'UPDATE'] && "
    "object.metadata.name.matches('^iori-cnpg-(workload|migration)-[0-9a-f]{40}$')) || "
    "(request.operation == 'CREATE' && has(request.dryRun) && request.dryRun && "
    "object.metadata.name.matches('^iori-cnpg-net-canary-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'))))"
)
MANAGED_HTTPS_ADMISSION_RULES = [
    {"operations": ["CREATE", "UPDATE"] if guarded else ["CREATE"], "apiGroups": [group],
     "apiVersions": ["*"], "resources": [resource], "scope": "Namespaced"}
    for group, resource, guarded in (
        ("", "services", True), ("networking.k8s.io", "networkpolicies", True),
        ("cert-manager.io", "certificates", False), ("gateway.envoyproxy.io", "envoyproxies", False),
        ("gateway.networking.k8s.io", "gateways", False), ("gateway.networking.k8s.io", "httproutes", True),
    )
]
MANAGED_HTTPS_REQUEST_ADMISSION_RULES = [
    {"operations": [operation], "apiGroups": ["cert-manager.io"],
     "apiVersions": ["*"], "resources": [resource], "scope": "Namespaced"}
    for operation, resource in (("CREATE", "certificaterequests"), ("UPDATE", "certificaterequests/status"))
]
MANAGED_HTTPS_REQUEST_ADMISSION_CONDITIONS = [
    ("reserved-route-certificate-request",
     "(has(object.spec) && has(object.spec.issuerRef) && has(object.spec.issuerRef.name) && "
     "object.spec.issuerRef.name.startsWith('bao-iori-web-')) || "
     "(has(object.metadata.name) && object.metadata.name.startsWith('iori-web-')) || "
     "(has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(ref, "
     "ref.apiVersion.startsWith('cert-manager.io/') && ref.kind == 'Certificate' && "
     "ref.name.startsWith('iori-web-')))"),
    ("create-or-first-approval",
     "request.operation == 'CREATE' || "
     "(has(object.status) && has(object.status.conditions) && "
     "object.status.conditions.exists(condition, condition.type == 'Approved' && condition.status == 'True') && "
     "!(oldObject != null && has(oldObject.status) && has(oldObject.status.conditions) && "
     "oldObject.status.conditions.exists(condition, condition.type == 'Approved' && condition.status == 'True')))"),
]
ADMISSION_PATHS = {
    "MutatingWebhookConfiguration": {"/mutate", "/mutate/native-job-pod"},
    "ValidatingWebhookConfiguration": {
        "/validate", "/validate/native-create", "/validate/native-update", "/validate/native-material-create",
        "/validate/native-job", "/validate/native-job-pod", MANAGED_HTTPS_ADMISSION_PATH, MANAGED_HTTPS_REQUEST_ADMISSION_PATH,
    },
}


def verify_managed_https_admission_route(hook, *, native_cnpg_ingress=False):
    conditions = [(item.get("name"), " ".join(item.get("expression", "").split())) for item in hook.get("matchConditions", [])]
    expected = [("controller-or-reserved-route-resource", MANAGED_HTTPS_ADMISSION_CONDITION),
                ("separate-wal-client-policy", WAL_CLIENT_POLICY_CONDITION)]
    if native_cnpg_ingress:
        expected.append(("separate-cnpg-ingress-policies", CNPG_INGRESS_POLICY_CONDITION))
    require(hook.get("name") == "managed-https-create.iori.pro-robotech.io" and hook.get("admissionReviewVersions") == ["v1"]
            and hook.get("sideEffects") == "NoneOnDryRun" and hook.get("matchPolicy") == "Exact" and hook.get("timeoutSeconds") == 5
            and hook.get("namespaceSelector", {}) == {} and hook.get("objectSelector", {}) == {}
            and hook.get("rules") == MANAGED_HTTPS_ADMISSION_RULES and conditions == expected,
            "managed HTTPS admission route does not match the pinned CREATE and UPDATE rules and condition")


def verify_managed_https_request_admission_route(hook):
    conditions = [(item.get("name"), " ".join(item.get("expression", "").split())) for item in hook.get("matchConditions", [])]
    require(hook.get("name") == "managed-https-request.iori.pro-robotech.io" and hook.get("admissionReviewVersions") == ["v1"]
            and hook.get("sideEffects") == "None" and hook.get("matchPolicy") == "Exact" and hook.get("timeoutSeconds") == 5
            and hook.get("namespaceSelector", {}) == {} and hook.get("objectSelector", {}) == {}
            and hook.get("rules") == MANAGED_HTTPS_REQUEST_ADMISSION_RULES and conditions == MANAGED_HTTPS_REQUEST_ADMISSION_CONDITIONS,
            "managed HTTPS request admission route does not match the pinned CREATE and first approval rules and conditions")


def verify_admission_bundles(configs, root, *, native_cnpg_ingress=False):
    require(len(configs) == 2 and {c["kind"] for c in configs} == set(ADMISSION_PATHS),
            "both Iori webhook registrations are required")
    for config in configs:
        meta = config["metadata"]
        annotations = meta.get("annotations", {})
        require(meta["name"] == ADMISSION_SERVICE and
                annotations.get("cert-manager.io/inject-ca-from") == ADMISSION_SOURCE and
                not {"cert-manager.io/inject-ca-from-secret", "cert-manager.io/inject-apiserver-ca"} & annotations.keys(),
                "unexpected Iori webhook CA source")
        remaining = ADMISSION_PATHS[config["kind"]].copy()
        for hook in config["webhooks"]:
            client = hook["clientConfig"]
            service = client.get("service", {})
            path = service.get("path")
            require(hook.get("failurePolicy") == "Fail" and "url" not in client and
                    service.get("name") == ADMISSION_SERVICE and service.get("namespace") == "prt-iori" and
                    service.get("port") == 443 and path in remaining, "unexpected Iori webhook route or failure policy")
            remaining.remove(path)
            if path == MANAGED_HTTPS_ADMISSION_PATH:
                verify_managed_https_admission_route(hook, native_cnpg_ingress=native_cnpg_ingress)
            elif path == MANAGED_HTTPS_REQUEST_ADMISSION_PATH:
                verify_managed_https_request_admission_route(hook)
            try:
                bundle = base64.b64decode(client.get("caBundle", ""), validate=True)
            except (TypeError, ValueError) as error:
                raise AcceptanceFailure(f"invalid injected CA for {path}") from error
            require(bundle and bundle.strip() == root.encode("ascii").strip(),
                    f"expected the OpenBao root injected by cert-manager for {path}")
        require(not remaining, "missing Iori admission routes")


CNPG_ADMISSION_REGISTRATION = "iori-controller-cnpg-create"
CNPG_DRY_RUN_CONDITION_SHA256 = "0087350a2703fe0203c39b9828f92e5600d8db12f2f9eab4c60c7ac08319e6b6"


def installed_cnpg_ingress_policy(read):
    return bool(read("validatingadmissionpolicies.admissionregistration.k8s.io",
                     "--field-selector=metadata.name=iori-cnpg-workload-ingress")["items"])


def verify_cnpg_admission(read, root):
    namespace = read("namespace", "prt-cnpg")
    actor = read("serviceaccount", "iori-cnpg-qualification-capture", "-n", "prt-cnpg")
    ns_uid, actor_uid = (obj["metadata"]["uid"] for obj in (namespace, actor))
    require(ns_uid != actor_uid and all(MANAGED_HTTPS_UID.fullmatch(uid) for uid in (ns_uid, actor_uid))
            and not any(obj["metadata"].get("deletionTimestamp") for obj in (namespace, actor))
            and actor.get("automountServiceAccountToken") is False, "invalid CNPG qualification identity")
    registration = read("validatingwebhookconfigurations.admissionregistration.k8s.io", CNPG_ADMISSION_REGISTRATION)
    annotations = registration["metadata"]["annotations"]
    require(registration["metadata"]["name"] == CNPG_ADMISSION_REGISTRATION
            and annotations.get("cert-manager.io/inject-ca-from") == ADMISSION_SOURCE
            and not {"cert-manager.io/inject-ca-from-secret", "cert-manager.io/inject-apiserver-ca"} & annotations.keys()
            and len(registration["webhooks"]) == 1, "unexpected CNPG admission registration")
    hook = registration["webhooks"][0]
    client = hook["clientConfig"]
    require(hook["name"] == "cnpg-create.iori.pro-robotech.io" and hook["failurePolicy"] == "Fail"
            and hook["admissionReviewVersions"] == ["v1"] and hook["sideEffects"] == "NoneOnDryRun"
            and hook["timeoutSeconds"] == 5 and hook["matchPolicy"] == "Exact"
            and hook.get("objectSelector", {}) == {}
            and hook["namespaceSelector"] == {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}}
            and hook["rules"] == [{"operations": ["CREATE"], "apiGroups": ["postgresql.cnpg.io"], "apiVersions": ["v1"],
                                  "resources": ["clusters", "databases", "databaseroles"], "scope": "Namespaced"}]
            and set(client) == {"service", "caBundle"} and client["service"] == {
                "name": ADMISSION_SERVICE, "namespace": "prt-iori", "path": "/validate-cnpg-create", "port": 443},
            "invalid CNPG admission targets or failure policy")
    try:
        bundle = base64.b64decode(client["caBundle"], validate=True)
    except (ValueError, TypeError) as error:
        raise AcceptanceFailure("invalid CNPG admission CA") from error
    require(bundle and bundle.strip() == root.encode("ascii").strip(), "unexpected CNPG admission CA")
    conditions = hook.get("matchConditions", [])
    digest = hashlib.sha256(f"{ns_uid}/{actor_uid}".encode()).hexdigest()
    require(len(conditions) == 1 and conditions[0].get("name") == "qualify-" + digest[:24],
            "CNPG admission condition does not match the installed qualification identity")
    expression = conditions[0].get("expression", "")
    normalized = expression.replace(actor_uid, "__CAPTURE_UID__")
    require(expression.count(actor_uid) == 1 and hashlib.sha256(normalized.encode()).hexdigest() == CNPG_DRY_RUN_CONDITION_SHA256,
            "CNPG admission dry-run exception differs from the packaged rule")


def verify_admission_control_plane(pods, daemonsets):
    require(len(pods) == 1, "expected one Kind API server")
    spec = pods[0]["spec"]
    servers = [c for c in spec["containers"] if c["name"] == "kube-apiserver"]
    require(len(servers) == 1, "missing Kind API server container")
    flags = servers[0].get("command", []) + servers[0].get("args", [])
    require(not any(flag.split("=", 1)[0] in ("--admission-control-config-file", "--service-account-jwks-uri")
                    for flag in flags), "unexpected custom webhook or JWKS configuration on kube-apiserver")
    require(not any("iori" in v.get("hostPath", {}).get("path", "") and
                    "admission" in v["hostPath"]["path"] for v in spec.get("volumes", [])),
            "unexpected Iori admission host volume")
    require(not any(ds["metadata"]["name"] == "iori-kind-admission-client" for ds in daemonsets),
            "retired admission client is still installed")


def verify_admission_network(policy):
    def selector(name):
        return {"matchLabels": {"app.kubernetes.io/name": name, "app.kubernetes.io/instance": name}}

    require(policy.get("podSelector") == selector("iori-controller") and
            sorted(policy.get("policyTypes", [])) == ["Egress", "Ingress"],
            "expected the Iori controller ingress and egress policy")
    # The installed database profile exposes two distinct listeners. The node
    # must never reach the database directory through the webhook rule.
    admission = {"from": [{"ipBlock": {"cidr": "10.244.0.1/32"}}],
                 "ports": [{"protocol": "TCP", "port": 9444}]}
    directory = {"from": [{"podSelector": selector(name)} for name in ("iori-api", "iori-proxy")],
                 "ports": [{"protocol": "TCP", "port": 20443}]}
    require(policy.get("ingress") == [admission, directory],
            "expected Kind node /32 only on admission and Iori API and proxy only on the database directory")


# These are the exact policy specs rendered by the packaged Helm chart.
MANAGED_HTTPS_ISSUER_POLICY_DIGESTS = {
    "managed-https-issuer-account-reference.iori.pro-robotech.io": "3bb4d3c488f3b8f6caed16c0fb4aee7c7d7282de129143b0583b0c1e1d25ce87",
    "managed-https-issuer-certificate-request.iori.pro-robotech.io": "7683d831e6107d7bc0b9b794080600a68e4c3c64fdfd903cce995d5f6f7eedbb",
    "managed-https-issuer-certificate.iori.pro-robotech.io": "b90f9454c85ab7680455012c7e34b79425c1b9e64b28db091e647ff2123ad8e3",
    "managed-https-issuer-issuers.iori.pro-robotech.io": "d2d85949c9f7f71f2023ac5b1cca55772e8966fbbbcf53cfe18bb52759143e92",
    "managed-https-issuer-legacy-token.iori.pro-robotech.io": "d9f9658f97d755dd59494fcee69c955d8b7775248df59cafa4ccd8608b61afd0",
    "managed-https-issuer-pod.iori.pro-robotech.io": "8d7dc2ed7440a4000fde72536b7cde31a7695aba94014a328bb76b440fbd13f2",
    "managed-https-issuer-rolebindings.iori.pro-robotech.io": "ceeda9f5ecdc3f317ee2f59d8c1a7c8bc5fd4b88d7e89c077f31bffd6933fea7",
    "managed-https-issuer-roles.iori.pro-robotech.io": "ea63e14afe3770abeeb6ed7c209d7805a13da490c1dd683a4b3d0ed406025388",
    "managed-https-issuer-serviceaccounts.iori.pro-robotech.io": "1ab2633989ee3258f580b99a23e8ca5564fcea417a63f19d3043b2877782ab9d",
    "managed-https-issuer-status.iori.pro-robotech.io": "d31031104d59143d12c544fa1800dc9f5dcac7f85017b7739f1ea1eb731c395a",
    "managed-https-issuer-token.iori.pro-robotech.io": "d33df54271aaf1a1e3ba4c9d5c213870680903f8eda44d708c86a603be4d6e60",
}


def managed_https_issuer_admission_digest(spec):
    """Normalize the v1 admission API defaults before comparing chart content."""
    spec = spec.copy()
    for key in ("matchConstraints", "matchResources"):
        if key not in spec:
            continue
        match = {k: v for k, v in spec[key].items() if (k, v) not in (
            ("matchPolicy", "Equivalent"), ("namespaceSelector", {}), ("objectSelector", {}),
        )}
        for field in ("resourceRules", "excludeResourceRules"):
            if field in match:
                match[field] = [{k: v for k, v in rule.items() if (k, v) != ("scope", "*")} for rule in match[field]]
        if not match and key == "matchResources":
            del spec[key]
        else:
            spec[key] = match
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_managed_https_issuer_admission(runner):
    expected = MANAGED_HTTPS_ISSUER_POLICY_DIGESTS
    for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"):
        resource = "validatingadmissionpolicies" if kind == "ValidatingAdmissionPolicy" else "validatingadmissionpolicybindings"
        items = runner.read_kube("get", resource + ".admissionregistration.k8s.io", *sorted(expected))["items"]
        names = set()
        for item in items:
            meta = item["metadata"]
            name = meta.get("name")
            labels, annotations = meta.get("labels", {}), meta.get("annotations", {})
            require(item.get("apiVersion") == "admissionregistration.k8s.io/v1" and item.get("kind") == kind
                    and name in expected and name not in names and managed_https_uid(meta.get("uid"))
                    and not meta.get("deletionTimestamp") and not meta.get("namespace")
                    and labels.get("app.kubernetes.io/managed-by") == "Helm"
                    and annotations.get("meta.helm.sh/release-name") == "openbao"
                    and annotations.get("meta.helm.sh/release-namespace") == "prt-openbao",
                    "unexpected managed HTTPS issuer admission object")
            names.add(name)
            spec = item["spec"]
            if kind == "ValidatingAdmissionPolicyBinding":
                binding = {"policyName": name, "validationActions": ["Deny"]}
                require(managed_https_issuer_admission_digest(spec) == managed_https_issuer_admission_digest(binding),
                        "managed HTTPS issuer admission binding differs from the packaged chart " + name)
                continue
            require(managed_https_issuer_admission_digest(spec) == expected[name],
                    "managed HTTPS issuer admission policy differs from the packaged chart " + name)
            status = item.get("status", {})
            type_checking = status.get("typeChecking")
            generation = meta.get("generation", 0)
            require(generation > 0 and status.get("observedGeneration") == generation
                    and isinstance(type_checking, dict) and not type_checking.get("expressionWarnings"),
                    "managed HTTPS issuer admission policy lacks a current clean type check " + name)
        require(names == set(expected), "missing managed HTTPS issuer admission objects")


def admission_readiness(runner, baseline=None):
    # Every probe failure changes the Ready transition time, even if the
    # controller has recovered before the next acceptance checkpoint.
    pods = runner.read_kube("-n", "prt-iori", "get", "pods", "-l",
                            "app.kubernetes.io/name=iori-controller")["items"]
    require(len(pods) == 1, "expected one installed admission controller Pod")
    pod = pods[0]
    metadata, status = pod.get("metadata", {}), pod.get("status", {})
    conditions = [c for c in status.get("conditions", []) if c.get("type") == "Ready"]
    containers = [c for c in status.get("containerStatuses", []) if c.get("name") == "iori-controller"]
    uid = metadata.get("uid")
    require(managed_https_uid(uid) and metadata.get("namespace") == "prt-iori"
            and not metadata.get("deletionTimestamp") and status.get("phase") == "Running"
            and pod.get("spec", {}).get("serviceAccountName") == "iori-controller"
            and len(conditions) == 1 and conditions[0].get("status") == "True"
            and len(containers) == 1 and containers[0].get("ready") is True,
            "admission controller is not Ready")
    transition = conditions[0].get("lastTransitionTime")
    restarts = containers[0].get("restartCount")
    require(isinstance(transition, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", transition)
            and type(restarts) is int and restarts >= 0, "missing admission readiness evidence")
    try:
        datetime.fromisoformat(transition[:-1] + "+00:00")
    except ValueError:
        raise AcceptanceFailure("invalid admission readiness timestamp") from None
    current = (uid, transition, restarts)
    require(baseline is None or current == baseline,
            "admission controller changed Pod, restarted or lost Ready during acceptance")
    return current


KYVERNO_IMAGE_POLICY = "iori-base-signed-images"
KYVERNO_IMAGE_PATH = "/ivpol/validate/" + KYVERNO_IMAGE_POLICY
KYVERNO_ACCOUNT_CONDITION = {
    "name": "iori-account-namespace",
    "expression": "request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')",
}


def verify_kyverno_webhook_ca_secrets(read, root):
    expected = {"tls.crt": base64.b64encode(root.encode("ascii")).decode("ascii")}
    for name in ("iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca",
                 "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca"):
        secret = read("secret", name, "-n", "prt-kyverno")
        meta = secret.get("metadata", {})
        require(secret.get("apiVersion") == "v1" and secret.get("kind") == "Secret"
                and meta.get("name") == name and meta.get("namespace") == "prt-kyverno"
                and managed_https_uid(meta.get("uid")) and meta.get("resourceVersion")
                and meta.get("labels") == {"app.kubernetes.io/managed-by": "openbao-platform-controller"}
                and not any(meta.get(field) for field in ("annotations", "ownerReferences", "deletionTimestamp",
                                                         "finalizers", "generateName"))
                and secret.get("immutable") is True and secret.get("type") == "Opaque" and not secret.get("stringData")
                and secret.get("data") == expected,
                f"prt-kyverno/{name}: expected the controller's immutable public OpenBao root")


def verify_kyverno_image_admission(policy, registrations, root):
    meta = policy.get("metadata", {})
    spec = policy.get("spec", {})
    status = policy.get("status", {}).get("conditionStatus", {})
    require(policy.get("kind") == "ImageValidatingPolicy" and meta.get("name") == KYVERNO_IMAGE_POLICY
            and not meta.get("deletionTimestamp") and status.get("ready") is True
            and spec.get("failurePolicy") == "Fail" and spec.get("validationActions") == ["Deny"]
            and spec.get("evaluation", {}).get("admission", {}).get("enabled") is True,
            "Kyverno image signature policy is not enforcing admission")
    for condition in status.get("conditions", []):
        if condition.get("type") == "Ready":
            require(condition.get("status") == "True"
                    and condition.get("observedGeneration", meta.get("generation")) == meta.get("generation"),
                    "Kyverno image signature policy readiness is stale")
    settings = spec.get("validationConfigurations", {})
    require(settings.get("required") is True and settings.get("verifyDigest") is True
            and settings.get("mutateDigest") is False
            and spec.get("credentials", {}).get("allowInsecureRegistry", False) is False,
            "Kyverno image digest or registry transport enforcement is missing")
    matches = [hook for item in registrations if not item.get("metadata", {}).get("deletionTimestamp")
               for hook in item.get("webhooks", [])
               if hook.get("clientConfig", {}).get("service", {}).get("path") == KYVERNO_IMAGE_PATH]
    require(len(matches) == 1, "missing or ambiguous Kyverno image validation webhook")
    hook = matches[0]
    client = hook["clientConfig"]
    require(hook.get("failurePolicy") == "Fail" and "v1" in hook.get("admissionReviewVersions", [])
            and "url" not in client and client["service"] == {
                "name": "iori-kyverno-svc", "namespace": "prt-kyverno", "port": 443, "path": KYVERNO_IMAGE_PATH,
            }, "unexpected Kyverno image validation endpoint or failure policy")
    try:
        injected = base64.b64decode(client.get("caBundle", ""), validate=True)
    except (ValueError, TypeError) as error:
        raise AcceptanceFailure("invalid Kyverno admission CA bundle") from error
    require(injected and injected.strip() == root.encode("ascii").strip(),
            "Kyverno image webhook CA differs from the OpenBao root")
    for origin, configuration, rules in (
            ("policy", spec, spec.get("matchConstraints", {}).get("resourceRules", [])),
            ("webhook", hook, hook.get("rules", []))):
        require(configuration.get("matchConditions") == [KYVERNO_ACCOUNT_CONDITION],
                f"unexpected Kyverno account condition on the {origin}")
        operations = {(resource, op) for rule in rules
                      if rule.get("apiGroups") == [""] and rule.get("apiVersions") == ["v1"]
                      and rule.get("scope", "*") in ("*", "Namespaced")
                      for resource in rule.get("resources", []) for op in rule.get("operations", [])}
        require(operations == {("pods", "CREATE"), ("pods", "UPDATE"), ("pods/ephemeralcontainers", "UPDATE")},
                f"missing or unexpected Kyverno Pod operations on the {origin}")


def verify_admission_transport(runner):
    read = runner.read_kube
    verify_admission_control_plane(
        read("-n", "kube-system", "get", "pods", "-l", "component=kube-apiserver")["items"],
        read("-n", "prt-openbao", "get", "daemonsets.apps")["items"],
    )
    verify_admission_network(read("-n", "prt-iori", "get", "networkpolicy", "iori-controller")["spec"])
    root = read_bundle_ca(lambda *args: read("get", *args), "prt-iori", "trust-openbao-root", "root.crt")
    configs = [read("get", kind.lower() + "s.admissionregistration.k8s.io", ADMISSION_SERVICE)
               for kind in ADMISSION_PATHS]
    verify_admission_bundles(configs, root, native_cnpg_ingress=installed_cnpg_ingress_policy(lambda *args: read("get", *args)))
    verify_cnpg_admission(lambda *args: read("get", *args), root)
    verify_kyverno_webhook_ca_secrets(lambda *args: read("get", *args), root)
    verify_kyverno_image_admission(
        read("get", "imagevalidatingpolicies.policies.kyverno.io", KYVERNO_IMAGE_POLICY),
        read("get", "validatingwebhookconfigurations.admissionregistration.k8s.io")["items"], root,
    )
    # Complete a real HTTP exchange with no client key. GET cannot submit a review.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=root)
    dns = f"{ADMISSION_SERVICE}.prt-iori.svc"
    with port_forward(runner.kubectl, "prt-iori", f"svc/{ADMISSION_SERVICE}", 443) as port, \
            socket.create_connection(("127.0.0.1", port), timeout=10) as tcp, \
            context.wrap_socket(tcp, server_hostname=dns) as conn:
        conn.sendall(f"GET /mutate HTTP/1.1\r\nHost: {dns}\r\nConnection: close\r\n\r\n".encode("ascii"))
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            require(response.status == 405 and response.getheader("Allow") == "POST",
                    "expected the admission handler over server-authenticated TLS")


@dataclass(frozen=True)
class ReplayDeployment:
    address: dict[str, str]
    revision: str
    principal: str


@dataclass(frozen=True)
class ScaledWorker:
    address: dict[str, str]
    image: str
    first: str
    scaled: str
    service_account_uid: str
    grants: tuple


class Acceptance:
    def __init__(self):
        self.stage = "arguments"
        self.scenario = "worker"
        self.notes_source = None
        self.login_expiries = {}
        self.session_portals = PORTALS
        self.confirmed_managed_https_routes = {}
        self.confirmed_databases = {}

    def phase(self, name):
        self.stage = name
        print("CHECK", name, flush=True)

    def read_kube(self, *args):
        return json.loads(output(*self.kubectl, *args, "-o", "json"))

    def command(self, console, phase, *args, timeout=75, assignment_intent=None, notices=COMMAND_NOTICE,
                catalog_retry=False, catalog_delete_intent=None):
        if assignment_intent is not None:
            require(assignment_intent in (ASSIGNMENT_INTENT, SECOND_ASSIGNMENT_INTENT)
                    and args[-2:] == ("--intent-file", assignment_intent)
                    and (args[:2] == ("env", "assign") or args == ("resume", "--intent-file", assignment_intent)),
                    "assignment must specify its expected journal")
        self.phase(phase)
        self.ensure_sign_in(console, self.session_portals)
        console.command(*args)
        if args[:3] == ("project", "grant", "--project"):
            return console.project_grant_reply(args[3], timeout=timeout)
        binding_id = args[-1] if args[:2] == ("workload", "grant") and args[-2:-1] == ("--binding",) else None
        reservation = args[:2] in (("app", "create"), ("env", "create")) and "--reserve-only" in args
        if reservation:
            require(args[-2] == "--intent-file" and
                    (args[-1] in APP_REGISTRATION_INTENTS if args[0] == "app" else args[-1] in ENV_RESERVATION_INTENTS),
                    "reservation must specify its expected journal")
        receipt = console.reply(timeout=timeout, notices=notices, assignment_intent=assignment_intent,
                                reservation_intent=args[-1] if reservation else None,
                                recovery_operation=args[:2] == ("resume", "--operation"),
                                catalog_retry=catalog_retry, catalog_delete_intent=catalog_delete_intent,
                                spec_validation=args[:2] == ("spec", "validate"),
                                workload_binding_id=binding_id,
                                include_assignment_request_id=self.scenario != "catalog")
        operation = receipt.get("operation")
        require(operation is None or isinstance(operation, dict), "invalid operation response")
        require(not receipt.get("error") and not (operation or {}).get("error"), "user command returned an error")
        return receipt

    def validate_spec(self, console, phase, *args):
        for attempt in range(len(READ_RETRY_DELAYS) + 1):
            try:
                return self.command(console, phase, "spec", "validate", *args, notices=None)
            except SpecValidationUnavailable:
                if attempt == len(READ_RETRY_DELAYS):
                    raise AcceptanceFailure("spec validation dependency remained unavailable (HTTP 503)") from None
                print("CHECK retry the same spec validation after HTTP 503", flush=True)
                time.sleep(READ_RETRY_DELAYS[attempt])

    def read_catalog_metadata(self, console, phase, *args):
        # The CLI owns retries for metadata GETs. Decode its final reply once.
        try:
            return self.command(console, phase, *args, notices=None, catalog_retry=True)
        except CatalogUnavailable:
            raise AcceptanceFailure("catalog metadata dependency remained unavailable (HTTP 503, DEPENDENCY_UNAVAILABLE)") from None

    def retry_catalog_command(self, console, phase, *args, delete_intent=None):
        # Confirmation uses the same create operation ID. A failed values read
        # discards its destination. A Delete can only resume the existing journal.
        delays = READ_RETRY_DELAYS if delete_intent is None else READ_RETRY_DELAYS[:1]
        timeout = 75 if delete_intent is None else VAULT_MUTATION_TIMEOUT
        for attempt in range(len(delays) + 1):
            try:
                return self.command(console, phase, *args, timeout=timeout, notices=None,
                                    catalog_retry=True, catalog_delete_intent=delete_intent)
            except CatalogUnavailable as error:
                if attempt == len(delays):
                    raise AcceptanceFailure("catalog dependency remained unavailable (HTTP 503)") from None
                if delete_intent is not None:
                    require(error.intent_path is not None, "catalog deletion has no confirmed saved intent")
                    delete_intent = error.intent_path
                    args = ("resume", "--intent-file", delete_intent)
                print("CHECK retry the same catalog action after HTTP 503", flush=True)
                time.sleep(delays[attempt])

    def write_revision(self, console, phase, *args, intent, timeout):
        self.phase(phase)
        deadline = time.monotonic() + REVISION_MUTATION_BUDGET
        deadline_error = "Iori revision write exceeded its time budget"
        command = (*args, "--intent-file", intent)
        retries = len(REVISION_RETRY_DELAYS)
        for attempt in range(retries + 1):
            self.ensure_sign_in(console, self.session_portals, deadline=deadline)
            send_timeout = min(15, seconds_left(deadline, deadline_error))
            if attempt:
                print(f"CHECK resume the saved revision intent after HTTP 503 ({attempt}/{retries})", flush=True)
            console.command(*command, timeout=send_timeout)
            try:
                receipt = console.reply(timeout=min(timeout, seconds_left(deadline, deadline_error)),
                                        revision_intent=intent)
            except RevisionUnavailable as error:
                if attempt == retries:
                    raise AcceptanceFailure(
                        f"Iori revision write dependency unavailable after {retries} resume attempts (HTTP 503)"
                    ) from None
                delay = REVISION_RETRY_DELAYS[attempt]
                require(seconds_left(deadline, deadline_error) > delay,
                        "Iori revision write cannot fit another retry within its time budget (HTTP 503)")
                time.sleep(delay)
                intent = error.intent_path
                command = ("resume", "--intent-file", intent)
                continue
            seconds_left(deadline, deadline_error)
            operation, revision = receipt.get("operation"), receipt.get("revision")
            require(isinstance(operation, dict) and operation.get("done") is True and "error" not in operation
                    and "error" not in receipt and isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]*", revision),
                    "invalid Iori revision write receipt")
            return receipt

    def register_reservation(self, console, address, intent):
        require(intent in (*APP_REGISTRATION_INTENTS, "second.intent.json"), "unexpected registration journal")
        self.phase("register the reserved application and environment" if intent in APP_REGISTRATION_INTENTS
                   else "register the second environment")
        deadline = time.monotonic() + REGISTRATION_BUDGET
        expired = "registration exceeded its time budget"
        server_error_seen = False
        for attempt in range(len(REGISTRATION_DELAYS) + 1):
            self.ensure_sign_in(console, self.session_portals, deadline=deadline)
            console.command("resume", "--intent-file", intent, timeout=min(15, seconds_left(deadline, expired)))
            try:
                result = console.reply(timeout=seconds_left(deadline, expired), notices=COMMAND_NOTICE,
                                       registration_intent=intent)
            except ConfirmationUnavailable as error:
                if isinstance(error, ChildRegistrationServerError):
                    require(not server_error_seen, "Kaname returned HTTP 500 again for the same reservation")
                    server_error_seen = True
                if attempt == len(REGISTRATION_DELAYS):
                    raise AcceptanceFailure("registration remained unavailable after three resumes") from None
                delay = REGISTRATION_DELAYS[attempt]
                require(seconds_left(deadline, expired) > delay, expired)
                print("CHECK resume the same registration after", error, flush=True)
                time.sleep(delay)
                continue
            seconds_left(deadline, expired)
            return self.verify_registration_receipt(console, address, result)

    def verify_registration_receipt(self, console, address, result):
        op = result.get("operation")
        require(isinstance(op, dict) and op.get("done") is True and "error" not in result and "error" not in op
                and re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", op.get("id", "")), "invalid confirmation operation")
        receipt = op.get("response")
        require(isinstance(receipt, dict) and receipt.get("address") == address
                and receipt.get("@type") == "type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt"
                and receipt.get("result") in ("confirmed", "already_confirmed")
                and op.get("principalType") == "user" and op.get("principalId")
                and op.get("principalId") == op.get("createdBy"), "invalid registration confirmation receipt")
        read = self.command(console, "verify the registration operation and its exact address",
                            "operation", "get", "--id", op["id"])["operation"]
        require(read == op, "saved registration confirmation differs from its read-back")
        return result


    def recover_reservation(self, console, reservation):
        operation = reservation["id"]
        address = reservation["response"]["initialEnvironment"]
        require(re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", operation), "invalid application reservation ID")
        seen = self.command(console, "read the reservation after reconnecting", "operation", "get", "--id", operation)
        require(seen.get("operation") == reservation, "the reservation changed between admin sessions")
        result = self.command(console, "recover the reservation without its original journal", "resume", "--operation",
                              operation, timeout=REGISTRATION_BUDGET)
        self.verify_registration_receipt(console, address, result)
        confirmation = result["operation"]
        require(confirmation["id"] != operation and confirmation["principalId"] == reservation.get("principalId"),
                "registration recovery changed the caller or reused the reservation ID")
        again = self.command(console, "repeat registration recovery without issuing another identity",
                             "resume", "--operation", operation, timeout=REGISTRATION_BUDGET)
        require(again.get("operation") == confirmation, "registration recovery changed its confirmed operation")
        return result

    def assign_initial_environment(self, console, account, project_id, app, env, *, intent=ASSIGNMENT_INTENT,
                                   expected_revision=None):
        if expected_revision is not None:
            require(catalog_id(expected_revision, r"[1-9][0-9]{0,18}"), "invalid expected assignment revision")
        revision_args = () if expected_revision is None else ("--expected-spec-revision", expected_revision)
        try:
            result = self.command(
                console, "assign the environment for the first time", "env", "assign", "--env", env,
                "--controller", KIND_CONTROLLER, "--expected-generation", "0", *revision_args, "--intent-file", intent,
                assignment_intent=intent,
            )
        except AssignmentUnavailable as error:
            print("NOTICE", error, flush=True)
            result = self.command(
                console, "resume the original environment assignment", "resume", "--intent-file", intent,
                assignment_intent=intent,
            )
        operation = result.get("operation")
        require(isinstance(operation, dict) and operation.get("done") is True and
                isinstance(operation.get("id"), str) and re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", operation["id"]),
                "invalid assignment operation")
        assignment = operation.get("response")
        require(isinstance(assignment, dict) and
                assignment.get("@type") == "type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt" and
                assignment.get("result") == "requested", "invalid assignment receipt")
        require(assignment.get("generation") == "1", "initial assignment did not reach generation 1")
        require(assignment.get("address") == {"accountId": account, "projectId": project_id, "applicationId": app,
                                             "environmentId": env}, "assignment changed scope")
        return result

    def verify_controller_state(self):
        verify_no_installation_jobs(self.read_kube)
        verify_api_migrations(self.read_kube)
        verify_proxy_database_probe_isolation(self.read_kube)
        verify_metrics_projection(self.read_kube)
        verify_openbao_projection_profile(self.read_kube)
        verify_projection_reconcile_isolation(self.read_kube)
        verify_kyverno_startup(self.read_kube)
        verify_platform_keys(self.read_kube)
        verify_kaname_publication(self.read_kube, self.registry)

    def run(self, context, client, registry, scenario="worker", managed_https_routes=(), notes_source=None):
        self.scenario = scenario
        self.notes_source = None
        self.confirmed_managed_https_routes.clear()
        self.confirmed_databases.clear()
        self.kubectl = ("kubectl", "--context", context)
        self.registry = registry
        self.phase("verify the isolated Kind context")
        current = output("kubectl", "config", "current-context").rstrip(b"\r\n")
        require(current == context.encode(), "requested context differs from kubectl current-context")
        self.phase(f"verify {len(RELEASES)} installed Helm releases, one per platform namespace")
        releases = json.loads(output("helm", "--kube-context", context, "list", "-A", "-o", "json"))
        expected = {(namespace, name, "deployed") for namespace, names in RELEASES.items() for name in names}
        actual = {(release["namespace"], release["name"], release["status"]) for release in releases}
        require(len(releases) == len(RELEASES) == 11 and actual == expected, "expected release inventory is not deployed")
        require(all(str(release.get("revision")) == "1" for release in releases), "expected first Helm revisions")
        if scenario == "platform-images":
            self.phase("verify platform workload owners and running manifests before Helm tests")
            revision, _ = verify_console_candidate(self.read_kube, client, registry)
            verify_platform_images(self.read_kube, client.parent.parent, registry, revision)
            return
        self.phase("verify controller-owned OpenBao and Kaname records and the absence of setup Jobs")
        self.verify_controller_state()
        self.phase("verify the Kaname federation reservation and controller binding")
        verify_kaname_federation(self.read_kube)
        self.phase("check the packaged attach client and the live admin revision and image")
        revision, self.notes_digest = verify_console_candidate(self.read_kube, client, registry)
        print("CHECK verified installed admin source", revision, flush=True)
        self.phase("match the packaged carrier to the Zot publisher input and sealed receipt")
        self.carrier = verify_carrier_publication(self.read_kube, client.parent.parent)
        self.verify_certificate_inventory(managed_https_routes)
        self.phase("verify the public gateway replicas, sealed OAuth receipts and accepted TLS routes")
        verify_public_gateway(self)

        self.phase("verify cert-manager injection on all Iori and CNPG admission routes and server-only TLS")
        verify_admission_transport(self)
        self.phase("verify the installed managed HTTPS issuer admission policies and Deny bindings")
        verify_managed_https_issuer_admission(self)
        if scenario == "all":
            self.phase("record admission controller readiness before load")
            controller = admission_readiness(self)
        with ExitStack() as stack:
            self.phase("start loopback forwards to admin and public Envoy")
            admin = (self.kubectl, "prt-iori", "pod/iori-admin-0")
            gateway = (self.kubectl, "prt-envoy", "svc/public-gw-envoy")
            admin_port = stack.enter_context(port_forward(*admin, 17240))
            stack.enter_context(port_forward(*admin, CALLBACK_PORT, CALLBACK_PORT))
            iori_port = stack.enter_context(port_forward(*gateway, 443))
            kaname_port = stack.enter_context(port_forward(*gateway, 9096))
            ca = read_bundle_ca(lambda *args: self.read_kube("get", *args), "prt-iori",
                                "trust-public-gateway", "public-gateway.ca.crt")
            browser_settings = (ca, iori_port, kaname_port)
            attach = (str(client), "admin", "attach", "--port", str(admin_port))
            trials = [(scenario, notes_source)]
            if scenario == "all":
                trials = [(name, None) for name in ACCEPTANCE_SCENARIOS]
                if notes_source:
                    trials.append((NOTES_SCENARIO, notes_source))
            for current, source in trials:
                self.scenario = current
                self.notes_source = source
                label = "notes from project CI" if source else current
                if scenario == "all":
                    self.phase("run acceptance scenario " + label)
                if current == "account-replay":
                    self.account_replay(attach, browser_settings)
                elif current == ADMIN_AUTH_CONTEXT_SCENARIO:
                    self.admin_auth_context(attach, browser_settings)
                elif current == ENV_GRANT_SCENARIO:
                    self.env_grant(attach, browser_settings)
                else:
                    self.deploy_as_fresh_user(attach, Browser(*browser_settings))
                if scenario in ("all", "revocation", DATABASE_SCENARIO, NOTES_SCENARIO) or self.confirmed_managed_https_routes:
                    self.verify_certificate_inventory((*managed_https_routes, *self.confirmed_managed_https_routes))
                if scenario == "all":
                    self.phase("verify continuous admission controller readiness after " + label)
                    admission_readiness(self, controller)
        if scenario == "all":
            self.phase(f"verify admission TLS and controller readiness after all {len(trials)} scenarios")
            verify_admission_transport(self)
            admission_readiness(self, controller)
        print("PASS OpenBao Kind acceptance", flush=True)

    def verify_certificate_inventory(self, managed_https_routes):
        self.phase("verify the managed database PKI, platform identities and trust-manager webhook")
        certificates = self.read_kube("get", "certificates.cert-manager.io,issuers.cert-manager.io", "-A")["items"]
        for cluster, uid in self.confirmed_databases.items():
            live = self.read_kube("-n", "prt-cnpg", "get", "clusters.postgresql.cnpg.io", cluster)
            matches = [obj for obj in certificates if obj["metadata"].get("namespace") == "prt-cnpg"
                       and obj["metadata"].get("name") == cluster + "-server-tls"]
            require(len(matches) == 1, "missing or ambiguous tenant PostgreSQL certificate")
            verify_database_certificate(cluster, uid, live, matches[0])
            for client in verify_database_clients(cluster, live, matches[0], certificates):
                certificates.remove(client)
            certificates.remove(matches[0])
        if managed_https_routes:
            managed = expected_managed_https_certificates(lambda *args: self.read_kube("get", *args), managed_https_routes)
            verify_installed_certificates(certificates, managed, database=True)
        else:
            verify_installed_certificates(certificates, database=True)
        verify_openbao_bootstrap_ca_absent(self.kubectl)

    def register_through_mailbox(self, attach):
        self.phase("register a fresh user through admin")
        password = secrets.token_urlsafe(26) + "!Qi7"
        with running((*attach, "register", "--test-mailbox")) as process:
            register = AdminStream(process)
            register.expect(PASSWORD_PROMPT)
            register.send(password)
            self.phase("verify the email through the TLS test mailbox")
            reply = register.expect(VERIFIED_EMAIL, timeout=105)
            email = VERIFIED_EMAIL.search(reply)[1].decode()
            register.wait()
        return email, password

    def register_user(self, attach, browser):
        email, password = self.register_through_mailbox(attach)
        self.phase("sign in on the public Kaname login page")
        browser.login(email, password)
        self.phase("enroll and verify the Kaname second factor at ACR 2")
        backup_code = browser.enroll_second_factor()
        if self.scenario == "worker":
            self.phase("sign out, sign in again and confirm the second factor with a backup code")
            browser.sign_in_with_backup_code(email, password, backup_code)
        browser.verified_email = email

    @contextmanager
    def open_console(self, attach, browser, *, portals=None, check_fresh=False):
        # A plain deployment must not create or refresh a Vault session.
        # The worker, catalog, revocation and Notes flows exercise the KV login.
        if portals is None:
            portals = PORTALS[:2] if self.scenario in ("web", "web-update", "promote", DATABASE_SCENARIO, JOB_SCENARIO) else PORTALS
        self.session_portals = portals
        self.browser = browser
        self.login_expiries.clear()
        self.phase("open the private admin console")
        with running((*attach, "console")) as process:
            console = AdminStream(process)
            console.expect(CONSOLE_PROMPT)
            def close_console(failed):
                # At the prompt the child accepts an explicit exit. Wait for the
                # tunnel to remove the workspace and release its single slot
                # before the next user connects, even after a failed assertion.
                if failed and not console.at_prompt:
                    return
                self.phase("close the private admin console")
                console.command("exit")
                if failed:
                    # An explicit exit returns the status of the last command.
                    process.wait(timeout=10)
                else:
                    console.wait()

            with self.checked_cleanup(close_console):
                if check_fresh:
                    self.verify_fresh_admin_console(console)
                for name, origin in portals:
                    self.phase("approve OAuth and PKCE sign-in for the " + name + " portal")
                    self.sign_in(console, name, origin)
                yield console

    def admin_auth_reply(self, attach, args, prompts, *, exit_code=0):
        with running((*attach, "auth", *args, "-o", "json")) as process:
            stream = AdminStream(process)
            for prompt, value in prompts:
                require(stream.expect(re.compile(re.escape(prompt))) == prompt,
                        "unexpected output before a protected authentication prompt")
                stream.send(value)
            if exit_code == 0:
                frame = stream.expect(re.compile(rb"(?m)^\{[^\r\n]+\}\n$"))
                receipt = console_json_object(frame[:-1])
            else:
                refusal = b"Kaname sign-in failed: Kaname rejected the request (HTTP 401), check the supplied values.\n"
                frame = stream.expect(re.compile(re.escape(refusal)))
                receipt = None
                require(frame == (
                    b"To continue verification for a registered address, run iori admin attach --port PORT auth verify-email. "
                    b"For a forgotten password, run iori admin attach --port PORT auth recover.\n" + refusal
                ), "expected the public Kaname sign-in denial and recovery guidance")
            require(process.wait(timeout=10) == exit_code and not stream.buffer and not process.stdout.read(1),
                    "unexpected attached authentication status or extra output")
            return receipt

    def verify_fresh_admin_console(self, console):
        self.phase("confirm the new private console starts with no prior profile state")
        console.command("auth", "status", "-o", "json")
        status = console.reply(notices=None)
        require(status.get("profile") == "default" and status.get("verification") == "local"
                and status.get("iori") == {"source": "browser", "state": "not-signed-in"}
                and all(not row.get("subjectId") for row in (status.get("registration", {}), status.get("vault", {}))),
                "a new console inherited a browser or file credential")
        for args in (("context", "current"), ("get", "apps")):
            console.command(*args, "-o", "json")
            require(console.reply_body(timeout=15) == ADMIN_CONTEXT_MISSING,
                    "a new console inherited a project selection")
        console.command("context", "current", "--profile", "other")
        require(console.reply_body(timeout=15) == b"The attached console uses the installed Iori profile.\n",
                "context accepted an alternate installed profile")
        console.command("put", "../auth-context-marker")
        require(console.reply_body(timeout=15) == b"Specify a new file name in this session.\n",
                "console accepted a path outside its private workspace")
        console.command("put", "auth-context-marker")
        console.expect(PUT_PROMPT)
        console.send("session marker\n.")
        require(console.reply_body(timeout=15) == b"", "a new console inherited the prior private file")

    def admin_context_identity(self, console, *, portals=PORTALS[:2]):
        status = self.command(console, "verify the actual browser user and ACR",
                              "auth", "status", "-o", "json", notices=None)
        subject = status.get("iori", {}).get("subjectId")
        require(status.get("profile") == "default" and status.get("verification") == "local"
                and catalog_id(subject, r"user:usr[0-9a-hjkmnp-tv-z]{17}"),
                "admin auth status did not report the signed-in user")
        for name, _ in portals:
            credential = status.get("iori" if name == "primary" else name, {})
            expires = datetime.fromtimestamp(self.login_expiries[name], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            require(credential.get("source") == "browser" and credential.get("state") == "verified"
                    and credential.get("subjectId") == subject and credential.get("acr") in ("2", "3")
                    and credential.get("expiresAt") == expires,
                    "admin console did not verify the same MFA browser user on all requested portals")

        accounts = self.team_read(console, ("get", "accounts")).get("accounts")
        require(isinstance(accounts, list) and len(accounts) == 1 and isinstance(accounts[0], dict),
                "fresh user must see exactly one personal account")
        account, name = accounts[0].get("accountId"), accounts[0].get("name")
        require(catalog_id(account, r"acc[0-9a-hjkmnp-tv-z]{17}") and isinstance(name, str) and name,
                "personal account catalog did not return a valid identity")
        projects = self.team_read(console, ("get", "projects", "--account", "account/" + account)).get("projects")
        require(isinstance(projects, list) and len(projects) == 1 and isinstance(projects[0], dict),
                "fresh user must see exactly one personal project")
        project = projects[0].get("projectId")
        require(catalog_id(project, r"prj[0-9a-hjkmnp-tv-z]{17}")
                and projects[0] == {"accountId": account, "projectId": project, "name": "default", "accountName": name},
                "personal project catalog did not confirm the exact account and project")
        return subject, account, project

    def use_admin_context(self, console, account, project):
        self.phase("select and read back the exact authorized account and project")
        expected = {"profile": "default", "accountId": account, "projectId": project}
        require(self.team_read(console, ("context", "use", "--account", "account/" + account,
                                         "--project", "project/" + project)) == expected
                and self.team_read(console, ("context", "current")) == expected,
                "admin context output differs from the authorized selection")
        return expected

    def admin_auth_context(self, attach, browser_settings):
        owner_email, owner_password = self.register_through_mailbox(attach)
        email_prompt = b"Kaname email address.\n"
        password_prompt = b"Kaname password.\n"
        self.phase("check a public Kaname HTTP 401 through the attached self-service command")
        self.admin_auth_reply(attach, ("verify-email",), (
            (email_prompt, owner_email), (password_prompt, secrets.token_urlsafe(26)),
        ), exit_code=10)
        self.phase("check the confirmed email by signing in through the same protected command")
        verified = self.admin_auth_reply(attach, ("verify-email",), (
            (email_prompt, owner_email), (password_prompt, owner_password),
        ))
        require(verified == {"status": "verified", "next": "Email verified. Sign in with auth login --acr 2 "
                                                       "inside iori admin attach --port PORT console."},
                "attached verification did not confirm the email and its installed sign-in path")
        self.phase("verify the generic recovery request on the public login lane")
        recovery = self.admin_auth_reply(attach, ("recover",), (
            (email_prompt, "iori-" + secrets.token_hex(16) + "@kaname-helm.test"),
        ))
        require(recovery == {"status": "requested", "next": "If recovery is available for this address, check your email. "
                                                          "Use the code with iori admin attach --port PORT auth recover --complete."},
                "recovery disclosed an address outcome or omitted the protected next command")

        owner, other = Browser(*browser_settings), Browser(*browser_settings)
        self.phase("enroll and verify the owner's actual Kaname second factor")
        require(owner.login(owner_email, owner_password) == "1", "owner password-only sign-in reached ACR 2")
        backup = owner.enroll_second_factor()
        with self.open_console(attach, owner, portals=PORTALS[:2], check_fresh=True) as console:
            subject, account, project = self.admin_context_identity(console)
            grants = self.command(console, "give only the installed Iori reader and controller project visibility",
                                  "project", "grant", "--project", project, "--confirm", project)["grants"]
            require(len(grants) == 2 and {(row["subjectId"], row["roleId"]) for row in grants} ==
                    {(REGISTRATION_READER, PROJECT_VIEWER), (KIND_CONTROLLER, PROJECT_VIEWER)},
                    "project grants differed from the two installed Iori subjects")
            self.use_admin_context(console, account, project)
            self.phase("confirm the scoped default application list agrees with the explicit project")
            self.wait_team_read(console, ("get", "apps"), {"applications": []}, None, TARGET_NOT_FOUND)
            self.verify_team_applications(console, project, [])

        self.register_user(attach, other)
        with self.open_console(attach, other, portals=PORTALS[:2], check_fresh=True) as console:
            other_subject, other_account, other_project = self.admin_context_identity(console)
            require(other_subject != subject and other_account != account and other_project != project,
                    "the two private consoles did not authenticate distinct users and scopes")
            other_context = self.use_admin_context(console, other_account, other_project)
            self.phase("reject the owner's project and leave the second user's selection intact")
            console.command("context", "use", "--account", "account/" + account, "--project", "project/" + project)
            require(console.reply_body(timeout=55) ==
                    b"the selected project is unavailable in that scope. Check iori get projects -o wide\n",
                    "the second user selected the owner's project")
            require(self.team_read(console, ("get", "apps", "--project", "project/" + project),
                                   missing=TARGET_NOT_FOUND) is None
                    and self.team_read(console, ("context", "current")) == other_context,
                    "cross-user read changed visibility or the verified local context")

        self.phase("sign in again with the original password and a one-time Kaname backup code")
        owner.sign_in_with_backup_code(owner_email, owner_password, backup)
        with self.open_console(attach, owner, portals=PORTALS[:2], check_fresh=True) as console:
            require(self.admin_context_identity(console) == (subject, account, project),
                    "repeat browser sign-in did not restore the original authorized scope")
            self.use_admin_context(console, account, project)
            require(self.team_read(console, ("get", "apps")) == {"applications": []},
                    "reopened console could not read the newly selected project")
            console.command("context", "clear", "-o", "json")
            require(console.reply(notices=None) == {"profile": "default"}, "context clear returned an unexpected receipt")
            console.command("get", "apps", "-o", "json")
            require(console.reply_body(timeout=15) == ADMIN_CONTEXT_MISSING, "context clear left a default application project")
            self.verify_team_applications(console, project, [])

    def deploy_as_fresh_user(self, attach, browser):
        self.register_user(attach, browser)
        with self.open_console(attach, browser) as console:
            projects = self.command(console, "read the personal default project", "project", "list")["projects"]
            defaults = [project for project in projects if project["name"] == "default"]
            require(len(defaults) == 1, "expected one personal default project")
            project = defaults[0]
            if self.scenario == "worker":
                project = self.create_worker_project(console, project)
            if self.scenario == "catalog":
                reservation, _ = self.reserve_application(console, project)
            else:
                result = self.deploy(console, project)
        if self.scenario == "catalog":
            self.phase("reconnect after reserving the application and before registering it")
            with self.open_console(attach, browser) as fresh:
                return self.deploy(fresh, project, reservation=reservation)
        if self.scenario != "worker":
            return result
        require(isinstance(result, ScaledWorker), "missing scaled worker receipt")
        self.phase("reconnect as the original user without any files from the first admin session")
        with self.open_console(attach, browser) as console:
            result = self.cycle_worker(console, result)
            self.recover_worker(console, result)
            self.verify_audit(console, result.address, result.first)

    def create_worker_project(self, console, default):
        status = self.command(console, "verify the three browser sessions", "auth", "status", "-o", "json",
                              notices=None)
        require(set(status) == {"profile", "verification", "iori", "registration", "vault"}
                and status["profile"] == "default" and status["verification"] == "local",
                "auth status did not report the default local browser profile")
        primary = status["iori"]
        subject = primary.get("subjectId") if isinstance(primary, dict) else None
        require(catalog_id(subject, r"user:usr[0-9a-hjkmnp-tv-z]{17}"),
                "auth status did not identify a Kaname user")
        account, default_id, account_name = default.get("accountId"), default.get("projectId"), default.get("accountName")
        require(catalog_id(account, r"acc[0-9a-hjkmnp-tv-z]{17}")
                and catalog_id(default_id, r"prj[0-9a-hjkmnp-tv-z]{17}")
                and isinstance(account_name, str) and account_name, "invalid personal default project")
        # A verified personal session may carry an active Account. The CLI
        # reports all three sessions as verified only when their scopes agree.
        active = {"accountId": account} if "accountId" in primary else {}
        for portal, field in (("primary", "iori"), ("registration", "registration"), ("vault", "vault")):
            session = status[field]
            expiry = datetime.fromtimestamp(self.login_expiries[portal], timezone.utc)
            require(isinstance(session, dict) and session.get("acr") in ("2", "3") and session == {
                "source": "browser", "state": "verified", "subjectId": subject,
                "expiresAt": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"), "acr": session["acr"], **active,
            }, "auth status did not verify the same user and current MFA browser sessions")

        accounts = self.command(console, "discover the personal account", "get", "accounts", "-o", "json", notices=None)
        require(accounts == {"accounts": [{"accountId": account, "name": account_name}]},
                "account catalog did not identify the personal account for the default project")
        catalog_command = ("get", "projects", "--account", account, "-o", "json")
        before = self.command(console, "discover the personal default project", *catalog_command, notices=None)
        require(before == {"projects": [default]}, "project catalog did not start with the personal default project")

        create = ("project", "create", "--account", account, "--name", WORKER_PROJECT_NAME,
                  "--intent-file", WORKER_PROJECT_INTENT, "-o", "json")
        self.phase("create a separate project for the worker")
        self.ensure_sign_in(console, self.session_portals)
        console.command(*create)
        created = console.project_create_reply()
        identity = confirmed_worker_project(created, account, default_id)
        operation = self.command(console, "read the same Kaname project operation by ID", "project", "status",
                                 "--operation", created["operationId"], "-o", "json", notices=None)
        require(operation == created, "project status changed the creation receipt")

        self.phase("repeat project creation with the original intent")
        self.ensure_sign_in(console, self.session_portals)
        console.command(*create)
        require(console.project_create_reply() == created, "project creation replay changed the receipt")

        project = {**identity, "accountName": account_name}
        after = self.command(console, "confirm the one new project in the personal catalog", *catalog_command,
                             notices=None)
        projects = after.get("projects")
        require(set(after) == {"projects"} and isinstance(projects, list) and len(projects) == 2
                and default in projects and project in projects, "project catalog differs after creation and replay")
        return project

    def sign_in(self, console, name, origin, *, deadline=None):
        def bounded(timeout):
            return timeout if deadline is None else min(timeout, seconds_left(deadline, "timed out renewing console sign-in"))

        options = () if name == "primary" else ("--" + name,)
        console.command("auth", "login", "--acr", "2", *options, timeout=bounded(15))
        prompt = LOGIN_PROMPT.search(console.expect(LOGIN_PROMPT, timeout=bounded(25)))
        self.browser.approve(prompt[1].decode(), prompt[2].decode(), origin, deadline=deadline)
        receipt = console.reply(timeout=bounded(55))
        expires = receipt.get("expiresAt")
        require(receipt.get("profile") == "default" and isinstance(expires, str)
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", expires),
                "invalid console sign-in receipt")
        try:
            expiry = datetime.fromisoformat(expires[:-1] + "+00:00").timestamp()
        except ValueError:
            raise AcceptanceFailure("invalid console sign-in expiry") from None
        require(expiry > time.time(), "console sign-in was already expired")
        self.login_expiries[name] = expiry

    def ensure_sign_in(self, console, portals, *, deadline=None):
        # The portal discards refresh tokens. Renew via the same MFA browser session
        # before sending a command, so credential rollover never replays a mutation.
        for name, origin in portals:
            if self.login_expiries.get(name, 0) <= time.time() + LOGIN_RENEWAL_WINDOW:
                print("CHECK renew OAuth and PKCE sign-in for the " + name + " portal", flush=True)
                self.sign_in(console, name, origin, deadline=deadline)

    def reserve_application(self, console, project, *, name="alpine-smoke"):
        project_id, account = project["projectId"], project["accountId"]
        require(re.fullmatch(r"prj[a-z0-9]{17}", project_id) and re.fullmatch(r"acc[a-z0-9]{17}", account),
                "unexpected project or account ID")
        grant = ("project", "grant", "--project", project_id, "--confirm", project_id)
        grants = self.command(console, "grant project view to the reader and controller", *grant)["grants"]
        require(len(grants) == 2 and all(g["projectId"] == project_id and g["bindingId"] for g in grants)
                and {g["subjectId"] for g in grants} == {REGISTRATION_READER, KIND_CONTROLLER},
                "project grants differ from the installed Kind profile")
        if self.scenario == "worker":
            self.verify_project_readers(console, project_id, grants)
        operation = self.command(
            console, "reserve the application and environment", "app", "create", "--project", project_id,
            "--name", name, "--env-name", "staging", "--reserve-only", "--intent-file", "first.intent.json",
        )["operation"]
        created = operation["response"]
        app, env = created["application"]["applicationId"], created["initialEnvironment"]["environmentId"]
        require(re.fullmatch(r"iap-[a-z0-9]{17}", app) and re.fullmatch(r"ien-[a-z0-9]{17}", env),
                "invalid application or environment ID")
        require(all(item["accountId"] == account and item["projectId"] == project_id and item["applicationId"] == app
                    for item in (created["application"], created["initialEnvironment"])), "reservation changed scope")
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", operation["id"]), "invalid reservation ID")
        grants = self.command(console, "grant the reserved application scope", *grant,
                              "--reservation", operation["id"])["grants"]
        require(len(grants) == 4 and all(g["bindingId"] for g in grants)
                and {g["roleId"] for g in grants} == APPLICATION_ROLES, "application grants are incomplete")
        return operation, grants

    def deploy(self, console, project, *, reservation=None):
        if self.scenario == JOB_SCENARIO:
            return self.job_trial(console, project)
        if self.scenario == NOTES_SCENARIO:
            return self.notes_trial(console, project)
        project_id, account = project["projectId"], project["accountId"]
        if reservation is None:
            operation, grants = self.reserve_application(console, project)
            registration = self.register_reservation(console, operation["response"]["initialEnvironment"], "first.intent.json")
        else:
            require(self.scenario == "catalog", "unexpected registration recovery in another scenario")
            operation, grants = reservation, ()
            registration = self.recover_reservation(console, reservation)
        created = operation["response"]
        app, env = created["application"]["applicationId"], created["initialEnvironment"]["environmentId"]
        destination = None
        if self.scenario == "promote":
            destination = self.create_destination(console, account, project_id, app, env)
        if self.scenario == "worker":
            self.verify_worker_assignment(console, account, project_id, app, env, active=False)
        assignment = self.assign_initial_environment(console, account, project_id, app, env)
        if self.scenario == "account-replay":
            self.verify_undeclared(console, assignment["operation"]["response"]["address"])
        if self.scenario == "web-update":
            self.phase("verify the completed registration and assignment intents")
            repeated = self.register_reservation(console, created["initialEnvironment"], "first.intent.json")
            require(registration == repeated, "completed registration changed its receipt")
            replay = self.command(console, "resume the completed assignment", "resume", "--intent-file", ASSIGNMENT_INTENT)
            require(assignment == replay, "completed assignment changed its receipt")
        if self.scenario == "catalog":
            self.catalog_trial(console, created["initialEnvironment"])
            return
        image = self.import_alpine(console, account, app)

        self.phase("stage the application in the private console")
        web = self.scenario in ("web", "web-update", "account-replay")
        observation = self.scenario == "web"
        if self.scenario == DATABASE_SCENARIO:
            initial_spec = database_probe_spec(image)
        else:
            initial_spec = web_spec(image, observation=observation) if web else worker_spec(image)
        console.put("spec.yaml", initial_spec)
        spec = ("--env", env, "--spec", "spec.yaml")
        valid = self.validate_spec(console, "validate the application specification and image", *spec)
        require(valid["valid"] is True, "invalid application specification")
        deployment_receipt = self.write_revision(console, "deploy the first revision", "deploy", *spec,
                                                 intent=DEPLOY_INTENT, timeout=100)
        revision = deployment_receipt["revision"]
        self.observe(console, env, revision)
        if self.scenario == "worker":
            self.verify_worker_assignment(console, account, project_id, app, env, active=True)
            self.verify_worker_catalog(console, account, project_id, app, env, revision)

        self.phase("verify the Deployment, workload identity, and available replica")
        deployment = self.read_kube("-n", account, "get", "deployment", env)
        template = deployment["spec"]["template"]["spec"]
        require(deployment["status"].get("availableReplicas") == 1 and template["serviceAccountName"] == app
                and any(container["image"] == image for container in template["containers"]),
                "Deployment read-back differs from the accepted application")
        if web:
            if observation:
                address = created["initialEnvironment"]
                owner = self.verify_replace_receipt(deployment_receipt, address, revision, "saved")["principalId"]
                operator, = (entry for entry in grants if PROJECT_GRANT_ROLES[entry["roleId"]] == "iori.operator")
                require(operator.get("projectId") == project_id and operator.get("subjectId") == owner
                        and operator.get("targets") == [{"type": "iori.application", "id": app},
                                                       {"type": "iori.environment", "id": env}],
                        "web deployment owner did not receive the scoped operator grant")
                session = self.command(console, "confirm the browser user who will read ingress logs and metrics",
                                       "auth", "status", "-o", "json", notices=None)
                primary = session.get("iori")
                require(session.get("vault") == {"source": "browser", "state": "not-signed-in"},
                        "plain web deployment unexpectedly acquired a Vault session")
                require(session.get("profile") == "default" and session.get("verification") == "local"
                        and isinstance(primary, dict) and primary.get("subjectId") == "user:" + owner
                        and primary.get("source") == "browser" and primary.get("state") == "verified"
                        and primary.get("acr") in ("2", "3"), "observability console is not signed in as the web owner")
            pod = self.verify_web(account, app, env, revision, image)
            self.verify_managed_https(console, created["initialEnvironment"], revision, b"iori-ready", pod)
        elif destination is not None:
            self.promote(console, account, app, env, destination, image, revision)
        elif self.scenario == DATABASE_SCENARIO:
            self.database_trial(console, created["initialEnvironment"], image, revision)
            return
        elif self.scenario == "revocation":
            self.revocation_trial(console, created["initialEnvironment"], image, revision)
        else:
            return self.bindings_trial(console, created["initialEnvironment"], image, revision)
        self.verify_audit(console, created["initialEnvironment"], revision)
        if self.scenario == "account-replay":
            return self.verify_deployment_replay(console, created["initialEnvironment"], deployment_receipt)
        if self.scenario == "web-update":
            self.web_update(console, created["initialEnvironment"], image, revision)

    def import_alpine(self, console, account, app):
        source = f"{self.registry}/iori/imports/alpine@{ALPINE_DIGEST}"
        image = self.command(console, "import and publish the signed OCI manifest", "image", "import",
                             "--app", app, "--source", source, timeout=265)["image"]
        require(image == f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{ALPINE_DIGEST}",
                "published image address or digest differs")
        return image

    def job_trial(self, console, project):
        subject, account, project_id = self.admin_context_identity(console)
        require((project.get("accountId"), project.get("projectId")) == (account, project_id),
                "the Job must use the fresh user's personal project")
        self.use_admin_context(console, account, project_id)
        reservation, _ = self.reserve_application(console, project, name=JOB_APPLICATION)
        initial = reservation["response"]["initialEnvironment"]
        app = initial["applicationId"]
        registration = self.register_reservation(console, initial, "first.intent.json")
        require("user:" + registration["operation"]["principalId"] == subject,
                "the Job application registration belongs to a different user")
        image = self.import_alpine(console, account, app)
        run_key = "job-" + secrets.token_hex(16)
        marker = "iori-" + run_key
        declaration = {"schemaVersion": "1", "components": [{
            "componentId": "job", "kind": "job", "image": image, "runKey": run_key,
            "command": {"values": ["/bin/busybox"]}, "args": {"values": ["echo", marker]},
        }]}
        self.phase("stage the single ordinary Job declaration in the private console")
        console.put(JOB_MANIFEST, {"apiVersion": "iori.kacho.cloud/v1", "kind": "EnvironmentDeployment",
                                   "metadata": {"application": JOB_APPLICATION, "name": JOB_ENVIRONMENT},
                                   "spec": declaration})
        apply = ("apply", "-f", JOB_MANIFEST)
        plan = self.command(console, "preview the first Job and its exact environment grants",
                            *apply, "--plan", "-o", "json", notices=None)
        confirmation = plan.get("confirmGrant")
        operator = subject.removeprefix("user:")
        scope = {"accountId": account, "projectId": project_id, "applicationId": app}
        require(catalog_id(confirmation, r"[a-f0-9]{64}") and plan == {
            **scope, "newEnvironment": JOB_ENVIRONMENT, "environmentOperatorUserId": operator,
            "environmentControllerServiceAccountId": KIND_CONTROLLER,
            "components": [{"name": "job", "kind": "job"}], "confirmGrant": confirmation,
        }, "the Job plan changed the target, controller, operator or component")
        confirmed = (*apply, "--confirm-grant", confirmation, "--timeout", f"{JOB_APPLY_TIMEOUT}s", "-o", "json")
        original = self.confirm_first_job(console, confirmed, confirmation, replay=False)
        env = original["environmentId"]
        require(env != initial["environmentId"], "the Job apply reused the application's initial environment")
        address = {**scope, "environmentId": env}
        operation = self.command(console, "read the exact saved revision 1 operation",
                                 "operation", "get", "--id", original["operationId"], "-o", "json", notices=None)
        receipt = self.verify_replace_receipt({**operation, "revision": "1"}, address, "1", "saved")
        require(receipt["id"] == original["operationId"] and receipt["principalId"] == operator,
                "the Job revision belongs to a different operation or user")
        committed_at = verified_instant(receipt["response"]["committedAt"])
        first = self.verify_first_job_revision(console, address, declaration, committed_at)
        repeated = self.confirm_first_job(console, confirmed, confirmation, replay=True)
        require(repeated == original, "the repeated Job apply changed the environment, operation or revision")
        final = self.verify_first_job_revision(console, address, declaration, committed_at)
        require(final[:2] == first[:2], "the repeated Job apply changed the saved declaration or completion")
        self.verify_first_job_audit(console, address, receipt, committed_at)
        self.verify_first_job_logs(console, env, marker, committed_at, final[2])

    def confirm_first_job(self, console, args, confirmation, *, replay):
        phase = "repeat the confirmed first Job in the same console" if replay else "confirm and wait for the first Job"
        self.phase(phase)
        self.ensure_sign_in(console, self.session_portals)
        console.command(*args)
        return first_job_apply_reply(console.reply_body(timeout=JOB_APPLY_TIMEOUT + 15), confirmation, replay=replay)

    def verify_first_job_revision(self, console, address, declaration, committed_at):
        env = address["environmentId"]
        snapshot = self.command(console, "read back the saved Job declaration", "spec", "show", "--env", env,
                                "--revision", "1")
        digest = snapshot.get("specDigest")
        require(snapshot.get("revision") == "1" and snapshot.get("spec") == declaration
                and catalog_id(digest, r"sha256:[0-9a-f]{64}"), "saved Job differs from the confirmed declaration")
        history = self.replay_history(console, env)
        require(len(history) == 1 and isinstance(history[0], dict)
                and history[0].get("revision") == "1" and history[0].get("specDigest") == digest
                and verified_instant(history[0].get("createdAt")) == committed_at, "the Job did not retain exactly revision 1")

        status = self.command(console, "verify Ready and the successful Job outcome", "status", "--env", env,
                              "--revision", "1", notices=None)
        require(status.get("address") == address and status.get("revision") == status.get("desiredRevision") == "1"
                and status.get("currentAssignmentGeneration") == "1"
                and status.get("state") == status.get("result") == "ready", "the Job status did not confirm Ready on revision 1")
        run_key = declaration["components"][0]["runKey"]
        completion = None
        for field in ("lastObservation", "lastVerified"):
            evidence = status.get(field)
            require(isinstance(evidence, dict) and evidence.get("assignmentGeneration") == "1"
                    and evidence.get("specRevision") == "1" and evidence.get("readyComponents") == ["job"],
                    "the Job status evidence belongs to a different revision, assignment or component")
            components = evidence.get("components")
            require(isinstance(components, list) and len(components) == 1 and isinstance(components[0], dict),
                    "the Job status did not report exactly one component")
            component = components[0]
            images = component.get("observedImages")
            require(component.get("componentId") == component.get("kind") == "job"
                    and component.get("state") == "succeeded" and component.get("runKey") == run_key
                    and component.get("expectedImageDigest") == ALPINE_DIGEST
                    and isinstance(images, list) and len(images) == 1 and isinstance(images[0], dict)
                    and images[0].get("imageDigest") == ALPINE_DIGEST
                    and catalog_id(images[0].get("runtimeImageDigest"), r"sha256:[0-9a-f]{64}"),
                    "the status did not prove that the exact Job run and image succeeded")
            observed_at = verified_instant(evidence.get("observedAt"))
            completed_at = verified_instant(component.get("jobCompletedAt"))
            # The Kubernetes Job completion timestamp is only precise to the second.
            require(committed_at.replace(microsecond=0) <= completed_at <= observed_at
                    and completion in (None, completed_at),
                    "the Job status changed the completion time or reported it outside the run")
            completion = completed_at
        return digest, completion, observed_at

    def verify_first_job_audit(self, console, address, operation, committed_at):
        audit = self.command(console, "verify the Job revision was recorded before its only controller assignment",
                             "audit", "list", "--env", address["environmentId"], "--page-size", "100", notices=None)
        events = audit.get("auditEvents")
        require(set(audit) == {"auditEvents"} and isinstance(events, list)
                and all(isinstance(event, dict) and event.get("address") == address for event in events),
                "the Job audit history is incomplete or changed scope")
        writes = [event for event in events if event.get("action") == "ReplaceSpec"]
        assignments = [event for event in events if event.get("action") == "AssignController"]
        require(len(writes) == len(assignments) == 1, "the Job must have one revision write and one controller assignment")
        written, assigned = writes[0], assignments[0]
        require(written.get("operationId") == operation["id"] and written.get("revision") == "1"
                and written.get("outcome") == "saved" and verified_instant(written.get("eventAt")) == committed_at
                and assigned.get("outcome") == "requested" and assigned.get("assignmentGeneration") == "1"
                and written.get("subjectId") == assigned.get("subjectId") == operation["principalId"]
                and committed_at < verified_instant(assigned.get("eventAt")),
                "the Job audit does not confirm the exact revision and initial assignment in order")

    def verify_first_job_logs(self, console, env, marker, committed_at, observed_at):
        start, end, limit = int(committed_at.timestamp()), int(observed_at.timestamp()) + 1, 20
        require(0 < start < end <= start + 900, "invalid first Job application log window")
        args = ("logs", "env/" + env, "--source", "app", "--start", str(start), "--end", str(end),
                "--limit", str(limit), "-o", "json")
        deadline = time.monotonic() + 210
        message = "timed out waiting for the first Job stdout marker through Iori"
        while (remaining := end - time.time()) > 0:
            time.sleep(min(remaining, seconds_left(deadline, message)))
        while True:
            page = self.command(console, "read the first Job stdout through Iori", *args, notices=None,
                                timeout=min(45, seconds_left(deadline, message)))
            events = page.get("events")
            require(set(page) == {"start", "end", "limit", "events"}
                    and (page["start"], page["end"], page["limit"]) == (start, end, limit)
                    and all(type(page[key]) is int for key in ("start", "end", "limit"))
                    and isinstance(events, list) and len(events) <= 1, "unexpected first Job application log page")
            if events:
                event = events[0]
                require(isinstance(event, dict) and set(event) == {"podName", "container", "stream", "timestamp", "message"}
                        and catalog_id(event["podName"], r"iori-job-[a-z0-9]+(?:-[a-z0-9]+)?")
                        and event["container"] == "app" and event["stream"] == "stdout" and event["message"] == marker
                        and committed_at <= verified_instant(event["timestamp"]) <= observed_at,
                        "the first Job log did not contain the exact stdout marker in its run window")
                return
            time.sleep(min(5, seconds_left(deadline, message)))

    def verify_project_readers(self, console, project, grants):
        # A binding is a grant record. The follow-up app registration and
        # deployment exercise the effective permissions separately.
        confirmed = []
        for grant in grants:
            binding = grant["bindingId"]
            target = [{"type": "iam.project", "id": project}]
            role = "rol7ad445624b1d0e9a1"
            require(catalog_id(binding, r"acb[0-9a-hjkmnp-tv-z]{17}") and grant.get("roleId") == role
                    and grant.get("targets") == target, "unexpected Iori reader grant receipt")
            details = self.command(console, "read the exact project viewer grant", "get", "grant", binding,
                                   "--project", project, "-o", "json", notices=None)
            require(details == {"bindingId": binding, "projectId": project, "roleId": role,
                                "subjectType": "service_account", "subjectId": grant["subjectId"],
                                "targetType": "resources", "targets": target, "status": "ACTIVE"},
                    "project viewer grant did not match the verified receipt")
            confirmed.append(details)
        # This is a new project. No application grants have been issued yet.
        listing = self.command(console, "find both Iori reader grants in the new project",
                               "get", "grants", "--project", project, "-o", "json", notices=None)
        rows = listing.get("grants")
        require(set(listing) == {"grants"} and isinstance(rows, list) and len(rows) == len(confirmed)
                and len({item["bindingId"] for item in confirmed}) == len(confirmed)
                and all(item in rows for item in confirmed),
                "visible project grants differed from the confirmed Iori reader bindings")

        self.phase("verify read-only project grant recovery before the first reservation")
        self.ensure_sign_in(console, self.session_portals)
        console.command("project", "grant", "--project", project, "--plan")
        plan = console.reply_body(timeout=75).splitlines()
        expected = {("iam.project.view/" + row["subjectId"], "ACTIVE", row["bindingId"], row["roleId"],
                     "service_account/" + row["subjectId"], "iam.project/" + project) for row in confirmed}
        require(len(plan) == 4 and plan[0].split() == b"STEP STATE BINDING ID ROLE ID SUBJECT TARGETS".split()
                and {tuple(line.decode("ascii", "replace").split()) for line in plan[1:-1]} == expected
                and plan[-1] == f"Check visible bindings with get grants --project {project} -o wide.".encode(),
                "read-only project grant plan differed from the two confirmed grants")

    def verify_worker_assignment(self, console, account, project, app, env, *, active):
        assignment = self.command(console, "read the controller assignment for the worker",
                                  "get", "assignment", "--env", env, "-o", "json", notices=None)
        address = {"accountId": account, "projectId": project, "applicationId": app, "environmentId": env}
        if not active:
            require(assignment == {"address": address, "state": "not_requested", "lastGeneration": "0"},
                    "new worker environment already has an assignment")
            return
        accepted = assignment.get("active")
        require(assignment.get("address") == address and assignment.get("state") == "active"
                and assignment.get("lastGeneration") == "1" and "pending" not in assignment
                and isinstance(accepted, dict) and accepted.get("generation") == "1"
                and accepted.get("controllerSubjectId") == KIND_CONTROLLER and accepted.get("activatedAt"),
                "ready worker did not use its original controller assignment")

    def worker_catalog_references(self, console, account, project, app, env):
        # Start with the fresh user's one account and two known projects.
        # Never pass a line from the terminal back as an argument before
        # checking its type and the exact ID returned by the earlier receipt.
        def names(*args):
            self.phase("read " + args[0] + " as reusable resource names")
            self.ensure_sign_in(console, self.session_portals)
            console.command("get", *args, "-o", "name")
            raw = console.reply_body(timeout=75)
            require(raw.endswith(b"\n") and raw.isascii() and b"\r" not in raw, "malformed resource name response")
            return raw[:-1].decode("ascii").split("\n")

        accounts = names("accounts")
        require(accounts == ["account/" + account], "unexpected personal account name")
        projects = names("projects", "--account", accounts[0])
        selected = next((row for row in projects if row == "project/" + project), None)
        require(len(projects) == len(set(projects)) == 2 and selected is not None
                and all(re.fullmatch(r"project/prj[0-9a-hjkmnp-tv-z]{17}", row) for row in projects),
                "unexpected project names in the personal account")
        apps = names("apps", "--project", selected)
        require(apps == ["app/" + app], "unexpected application name in the worker project")
        envs = names("envs", "--app", apps[0])
        require(envs == ["env/" + env], "unexpected environment name for the worker")
        return selected, apps[0], envs[0]

    def verify_worker_catalog(self, console, account, project, app, env, revision):
        project_ref, app_ref, env_ref = self.worker_catalog_references(console, account, project, app, env)
        scope = {"accountId": account, "projectId": project, "registration": "confirmed"}
        application = {**scope, "id": app, "name": "alpine-smoke"}
        environment = {**scope, "id": env, "name": "staging", "applicationId": app}
        for collection, parent, parent_id, expected in (
            ("applications", "project", project_ref, application), ("environments", "app", app_ref, environment),
        ):
            resource = "apps" if collection == "applications" else "envs"
            receipt = self.command(console, "discover the worker " + collection, "get", resource,
                                   "--" + parent, parent_id, "-o", "json", notices=None)
            rows = receipt.get(collection)
            require(set(receipt) <= {collection, "nextPageToken"} and receipt.get("nextPageToken", "") == ""
                    and isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
                    and all(rows[0].get(key) == value for key, value in expected.items()),
                    "worker catalog did not identify the exact confirmed " + collection)

        description = self.command(console, "describe the worker environment at the Ready revision",
                                   "describe", env_ref, "-o", "json", notices=None)
        selected = description.get("environment")
        require(isinstance(selected, dict) and all(selected.get(key) == value for key, value in environment.items()),
                "environment description did not identify the exact confirmed worker environment")
        require(description.get("specState") == "present" and description.get("revision") == revision
                and description.get("desiredRevision") == revision and description.get("state") == "ready"
                and description.get("result") == "ready" and description.get("nextAction") == "none"
                and description.get("components") == [{"id": "app", "kind": "worker", "state": "ready"}],
                "environment description did not confirm the Ready worker revision")

        history = self.command(console, "list the worker revision metadata", "get", "revisions",
                               "--env", env_ref, "-o", "json", notices=None)
        entry = self.command(console, "read the exact worker revision metadata", "get", "revision/" + revision,
                             "--env", env_ref, "-o", "json", notices=None)
        require(set(entry) == {"environmentId", "revision", "createdAt", "specDigest"}
                and entry["environmentId"] == env and entry["revision"] == revision
                and isinstance(entry["createdAt"], str)
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",
                                 entry["createdAt"])
                and isinstance(entry["specDigest"], str) and re.fullmatch(r"sha256:[0-9a-f]{64}", entry["specDigest"])
                and history == {"revisions": [entry]},
                "worker revision catalog differed from the exact first revision")
        overview = self.command(console, "describe the worker application", "describe", app_ref, "-o", "json", notices=None)
        visible = overview.get("environments")
        require(set(overview) == {"application", "environments"} and isinstance(overview.get("application"), dict)
                and all(overview["application"].get(key) == value for key, value in application.items())
                and isinstance(visible, list) and len(visible) == 1 and isinstance(visible[0], dict)
                and all(visible[0].get(key) == value for key, value in environment.items()),
                "application description does not match the registered environment")

    def account_replay(self, attach, browser_settings):
        first_browser = Browser(*browser_settings)
        second_browser = Browser(*browser_settings)
        self.phase("exercise the first independent account")
        first = self.deploy_as_fresh_user(attach, first_browser)
        self.phase("exercise the second independent account")
        second = self.deploy_as_fresh_user(attach, second_browser)

        self.phase("verify distinct users and deployment addresses")
        require(first.principal != second.principal, "fixture user collision")
        require(all(first.address[key] and second.address[key] and first.address[key] != second.address[key]
                    for key in ADDRESS_KEYS), "fixture deployment address collision")
        for browser, owner, foreign in ((first_browser, first, second), (second_browser, second, first)):
            with self.open_console(attach, browser) as console:
                self.verify_replay_ready(console, owner.address, owner.revision, "read own current status")
                self.verify_audit(console, owner.address, owner.revision)
                for args in (("status",), ("audit", "list")):
                    self.phase("check cross-account " + args[0] + " denial")
                    self.ensure_sign_in(console, PORTALS[:1])
                    console.command(*args, "--env", foreign.address["environmentId"])
                    console.expect_target_not_found()
                    self.phase("verified cross-account " + args[0] + " returned only HTTP 404 TARGET_NOT_FOUND")
                self.verify_replay_ready(console, owner.address, owner.revision, "read own status after both denials")
        self.phase("verified two ready private web deployments, identical resumes, separate already-current operations "
                   "and four cross-account denials")
        self.verify_team_access(attach, first_browser, second_browser, first, second)

    def team_read(self, console, args, *, missing=None, deadline=None, settling=None):
        if deadline is None:
            deadline = time.monotonic() + TEAM_READ_BUDGET
        message = "timed out reading the exact team resource"
        self.ensure_sign_in(console, PORTALS[:2], deadline=deadline)
        console.command(*args, "-o", "json", timeout=min(15, seconds_left(deadline, message)))
        lines = team_reply_lines(console.reply_body(timeout=seconds_left(deadline, message)))
        outcome = lines[0]
        if outcome in (missing, settling):
            if args[0] == "top" and outcome == TARGET_NOT_FOUND:
                require(lines[-1] == TEAM_TOP_HIDDEN_HINT, "unexpected guidance after a team metrics denial")
                lines.pop()
            require(len(lines) == 1 or (outcome in (TARGET_NOT_FOUND, TEAM_ACTION_FORBIDDEN) and len(lines) == 2
                                       and REQUEST_ID_NOTICE.fullmatch(lines[1])),
                    "unexpected output alongside a team access denial")
            return settling if outcome == settling else None
        receipt = team_json(lines)
        return ordered_team_grant(receipt) if args[0] == "get" and args[1].startswith("grant/") else receipt

    def wait_team_read(self, console, args, expected, stale, missing, *, pending=None, deadline=None, settling=None):
        if deadline is None:
            deadline = time.monotonic() + TEAM_READ_BUDGET
        while True:
            actual = self.team_read(console, args, missing=missing, deadline=deadline, settling=settling)
            if actual == expected:
                return
            require(actual == stale or (pending is not None and actual == pending)
                    or (settling is not None and actual == settling), "team resource returned unexpected state")
            time.sleep(min(1, seconds_left(deadline, "team resource visibility did not converge")))

    def team_operation(self, console, kind, args, identity):
        self.ensure_sign_in(console, PORTALS[:2])
        console.command(kind, *args, "-o", "json")
        lines = team_reply_lines(console.reply_body(timeout=75))
        operation = None
        if len(lines) > 1:
            notice = TEAM_OPERATION_NOTICE.fullmatch(lines[0])
            require(len(lines) == 2 and notice is not None and notice[1].decode("ascii") == kind,
                    "team operation did not return a trusted recovery reference")
            operation = notice[2].decode("ascii")
            lines = lines[1:]
        if operation is None or lines[0] not in TEAM_RECOVERABLE_READ:
            receipt = team_json(lines)
            require(operation is None or receipt.get("operationId") == operation,
                    "team receipt changed the announced operation ID")
        else:
            deadline = time.monotonic() + TEAM_READ_BUDGET
            while True:
                receipt = self.team_read(console, (kind, "status", "--operation", operation), deadline=deadline)
                require(receipt.get("operationId") == operation, "team operation recovery changed the operation ID")
                if receipt.get("status") != "pending":
                    break
                require(receipt == {**identity, "operationId": operation, "status": "pending"},
                        "pending team operation did not match the request")
                time.sleep(min(1, seconds_left(deadline, "team operation did not complete")))
        op, result = receipt.get("operationId"), receipt.get("result")
        require(catalog_id(op, TEAM_OPERATION_ID) and isinstance(result, dict)
                and receipt == {**identity, "operationId": op, "status": "succeeded", "result": result},
                "team operation did not confirm the request")
        return result

    def team_grant_change(self, console, args, project, user, *, binding=None, role=TEAM_VIEWER_ROLE, targets=None,
                          different_from=None, operator_address=None):
        revoking = binding is not None
        self.ensure_sign_in(console, PORTALS[:2])
        console.command("grant", *args, "-o", "json")
        lines = team_reply_lines(console.reply_body(timeout=75))
        notice = TEAM_GRANT_NOTICE.fullmatch(lines[0])
        require(len(lines) == 2 and notice is not None and notice[3].decode("ascii") == project,
                "team grant did not return a trusted recovery reference")
        observed_binding = notice[2].decode("ascii")
        recoverable = TEAM_RECOVERABLE_READ if revoking else TEAM_RECOVERABLE_READ | {TEAM_GRANT_HIDDEN}
        details = None
        if lines[1] not in recoverable:
            receipt = team_json(lines[1:])
            details = receipt.get("grant")
            fields = {"operationId", "grant"}
            if role == TEAM_OPERATOR_ROLE and not revoking:
                require(operator_address is not None, "team operator creation has no verified address")
                revoke = team_revoke_args(observed_binding, project, operator_address)
                require(receipt.get("revokeCommand") == " ".join(("iori", "grant", *revoke)),
                        "team operator revoke command did not match the binding and address")
                fields.add("revokeCommand")
            require(receipt.get("operationId") == notice[1].decode("ascii") and isinstance(details, dict)
                    and set(receipt) == fields and details.get("bindingId") == observed_binding,
                    "invalid team grant mutation receipt")
            details = ordered_team_grant(details)
        require(catalog_id(observed_binding, r"acb[0-9a-hjkmnp-tv-z]{17}")
                and observed_binding != different_from and (not revoking or observed_binding == binding),
                "invalid team grant binding ID")
        active = {"bindingId": observed_binding, "projectId": project, "roleId": role,
                  "subjectType": "user", "subjectId": user, "targetType": "resources",
                  "targets": [{"type": "iam.project", "id": project}] if targets is None else targets,
                  "status": "ACTIVE"}
        expected = {**active, "status": "REVOKED"} if revoking else active
        pending = {**active, "status": "PENDING"} if not revoking and role in (TEAM_OBSERVER_ROLE, TEAM_OPERATOR_ROLE) else None
        if details is None or details == pending:
            self.wait_team_read(console, ("get", "grant/" + observed_binding, "--project", project),
                                expected, active if revoking else None, TEAM_GRANT_HIDDEN if not revoking else None,
                                pending=pending)
        else:
            require(details == expected, "team grant receipt did not match the exact subject, target and state")
        return expected

    def revoke_team_grant(self, console, grant, intent, *, operator_address=None):
        binding, project = grant["bindingId"], grant["projectId"]
        read = ("get", "grant/" + binding, "--project", project)
        self.wait_team_read(console, read, grant, None, TEAM_GRANT_HIDDEN)
        args = team_revoke_args(binding, project, operator_address)
        revoked = self.team_grant_change(console, (*args, "--intent-file", intent),
                                         project, grant["subjectId"], binding=binding,
                                         role=grant["roleId"], targets=grant["targets"])
        self.wait_team_read(console, read, revoked, grant, None)

    def create_team_observer_environment(self, console, account, project, owner):
        grant = ("project", "grant", "--project", project, "--confirm", project)
        readers = self.command(console, "grant the registration reader and controller project access", *grant)["grants"]
        require(len(readers) == 2 and {row["subjectId"] for row in readers} == {REGISTRATION_READER, KIND_CONTROLLER}
                and all(row["roleId"] == TEAM_VIEWER_ROLE and row["projectId"] == project
                        and row["targets"] == [{"type": "iam.project", "id": project}] for row in readers),
                "project grants did not match the registration reader and controller")
        app_name, env_name = "observer-smoke", "staging"
        reserved = self.command(console, "reserve the team application and environment", "app", "create",
                                "--project", project, "--name", app_name, "--env-name", env_name,
                                "--reserve-only", "--intent-file", TEAM_APP_INTENT).get("operation") or {}
        response = reserved.get("response") or {}
        app_address, address = response.get("application") or {}, response.get("initialEnvironment") or {}
        app, env, reservation = app_address.get("applicationId"), address.get("environmentId"), reserved.get("id")
        app_scope = {"accountId": account, "projectId": project, "applicationId": app}
        require(reserved.get("done") is True and catalog_id(reservation, r"ior[0-9a-hjkmnp-tv-z]{17}")
                and catalog_id(app, r"iap-[0-9a-hjkmnp-tv-z]{17}") and catalog_id(env, r"ien-[0-9a-hjkmnp-tv-z]{17}")
                and app_address == app_scope and address == {**app_scope, "environmentId": env},
                "reservation did not confirm the exact team application and environment")
        grants = self.command(console, "grant the owner and controller their reserved team scope", *grant,
                              "--reservation", reservation).get("grants", [])
        app_target = {"type": "iori.application", "id": app}
        env_target = {"type": "iori.environment", "id": env}
        expected_scopes = {
            "iori.operator": (owner, [app_target, env_target]),
            "iori.controller": (KIND_CONTROLLER, [env_target]),
            "iori.image_user": (owner, [app_target]),
            "iori.image_publisher": (owner, [app_target]),
        }
        require(len(grants) == 4 and {row["roleId"] for row in grants} == APPLICATION_ROLES
                and all(row["projectId"] == project and
                        (row["subjectId"], row["targets"]) == expected_scopes[PROJECT_GRANT_ROLES[row["roleId"]]]
                        for row in grants),
                "registration grants did not match the exact team scope")
        registration = self.register_reservation(console, address, TEAM_APP_INTENT)
        require(registration["operation"]["principalId"] == owner,
                "team registration did not belong to the owner")

        self.phase("confirm the team application and environment have no deployed revision")
        application = self.team_read(console, ("get", "app/" + app))
        summary = self.team_read(console, ("get", "env/" + env))
        environment = summary.get("environment")
        require(isinstance(environment, dict) and summary == {"environment": environment, "specState": "absent"},
                "owner environment view did not confirm an absent declaration")
        timestamp = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
        app_metadata = {"id": app, "accountId": account, "projectId": project, "name": app_name,
                        "registration": "confirmed", "createdAt": application.get("createdAt")}
        require(application == app_metadata and catalog_id(application.get("createdAt"), timestamp)
                and environment == {**app_metadata, "id": env, "applicationId": app, "name": env_name,
                                    "createdAt": environment.get("createdAt")}
                and catalog_id(environment.get("createdAt"), timestamp),
                "team application or environment read-back differed from the confirmed registration")
        status = self.team_read(console, ("status", "--env", env))
        require(status.get("address") == address and (status.get("revision"), status.get("desiredRevision")) == ("0", "0")
                and (status.get("state"), status.get("result"), status.get("nextAction")) == ("spec_absent", "wait", "wait"),
                "team status did not confirm a current absent declaration")
        return application, environment

    def create_team_operator_neighbor(self, console, environment, owner):
        account, project, app = (environment[key] for key in ("accountId", "projectId", "applicationId"))
        intent = "second.intent.json"
        reserved = self.command(console, "reserve a neighboring environment in the same team application", "env", "create",
                                "--app", app, "--name", "neighbor", "--reserve-only", "--intent-file", intent)["operation"]
        address = (reserved.get("response") or {}).get("environment") or {}
        neighbor, op = address.get("environmentId"), reserved.get("id")
        require(reserved.get("done") is True and catalog_id(op, r"ior[0-9a-hjkmnp-tv-z]{17}")
                and reserved.get("principalType") == "user" and reserved.get("principalId") == reserved.get("createdBy") == owner
                and catalog_id(neighbor, r"ien-[0-9a-hjkmnp-tv-z]{17}") and neighbor != environment["id"]
                and address == {"accountId": account, "projectId": project, "applicationId": app, "environmentId": neighbor},
                "neighbor reservation did not confirm a distinct environment of the same application")
        grants = self.command(console, "grant the owner and controller the exact neighboring environment", "project", "grant",
                              "--project", project, "--confirm", project, "--reservation", op, "--app", app)["grants"]
        require(len(grants) == 2 and {(row["roleId"], row["subjectId"]) for row in grants} == {
                    (TEAM_OPERATOR_ROLE, owner), ("rol862867c9af78ae1ff", KIND_CONTROLLER)}
                and all(row["projectId"] == project and row["targets"] == [{"type": "iori.environment", "id": neighbor}]
                        for row in grants), "neighbor reservation grants did not match the owner and controller")
        registration = self.register_reservation(console, address, intent)
        require(registration["operation"]["principalId"] == owner, "neighbor registration did not belong to the owner")

        self.phase("verify the owner can read declaration history on both confirmed team environments")
        deadline = time.monotonic() + TEAM_READ_BUDGET
        for env in (environment["id"], neighbor):
            self.wait_team_read(console, ("spec", "history", "--env", env), {"specRevisions": []}, None, TARGET_NOT_FOUND,
                                deadline=deadline, settling=TEAM_ACTION_FORBIDDEN)
        return neighbor

    def team_observer_reads(self, application, environment):
        target = "env/" + environment["id"]
        restricted = {"environment": environment, "specState": "restricted"}
        stamp = environment["createdAt"]
        # Describe formats the protobuf timestamp with Go's RFC3339Nano layout.
        described = {**environment, "createdAt": stamp[:-1].rstrip("0").rstrip(".") + "Z" if "." in stamp else stamp}
        description = {**restricted, "environment": described, "state": "spec_absent", "result": "wait", "nextAction": "wait",
                       "hint": "No revision has been deployed. Ask the environment owner to deploy the application."}
        end = int(time.time()) - 2
        start = end - 60
        window = ("--start", str(start), "--end", str(end))
        metrics = {"environmentId": environment["id"], "series": [
            {"metric": metric, "start": start, "end": end, "step": 15, "samples": []}
            for metric in ("request-rate", "http-5xx-rate")
        ]}
        ingress = {"start": start, "end": end, "limit": 1, "events": []}
        return (
            (("get", target), restricted),
            (("describe", target), description),
            (("get", "app/" + application["id"]), application),
            (("get", "envs", "--app", application["id"], "--page-size", "2"), {"environments": [environment]}),
            (("top", target, *window, "--step", "15s"), metrics),
            (("logs", target, "--source", "ingress", *window, "--limit", "1"), ingress),
        )

    def verify_team_applications(self, console, project, expected, *, deadline=None):
        # A viewer can query a registered project. Each Application is filtered
        # separately. Neither hidden rows nor a continuation token may leak.
        listing = self.team_read(console, ("get", "apps", "--project", project, "--page-size", "1"), deadline=deadline)
        require(listing == {"applications": expected}, "team application catalog exposed or omitted a row or cursor")

    def verify_team_observer(self, attach, owner_browser, recipient_browser, shared, sibling, viewer, reads, env,
                             foreign_env, application):
        portals = PORTALS[:2]
        account, project, user = shared["accountId"], shared["projectId"], viewer["subjectId"]
        app, env_id = env["applicationId"], env["id"]
        targets = [{"type": "iori.application", "id": app}, {"type": "iori.environment", "id": env_id}]
        observer = None

        def revoke(_failed):
            if observer is not None:
                with self.open_console(attach, owner_browser, portals=portals) as console:
                    self.phase("read and revoke only the confirmed observer binding")
                    self.revoke_team_grant(console, observer, "observe-revoke.json")

        with self.checked_cleanup(revoke):
            with self.open_console(attach, owner_browser, portals=portals) as console:
                self.phase("grant the recipient observer access to the exact team application and environment")
                observer = self.team_grant_change(console, ("create", "--account", account, "--project", project,
                                                 "--user", user, "--role", "iori.observer", "--app", app, "--env", env_id,
                                                 "--intent-file", "observe.json"), project, user, role=TEAM_OBSERVER_ROLE,
                                                 targets=targets, different_from=viewer["bindingId"])
                self.wait_team_read(console, ("get", "grant/" + observer["bindingId"], "--project", project),
                                    observer, None, TEAM_GRANT_HIDDEN, pending={**observer, "status": "PENDING"})
            with self.open_console(attach, recipient_browser, portals=portals) as console:
                for args, expected in reads:
                    self.phase("confirm observer access with " + " ".join(args[:2]))
                    self.wait_team_read(console, args, expected, None, TARGET_NOT_FOUND)
                image = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{ALPINE_DIGEST}"
                console.put("observer-probe.json", worker_spec(image))
                for args in (("spec", "history", "--env", env_id), ("get", "secrets", "--env", env_id),
                             ("get", "configs", "--env", env_id), ("get", "env/" + foreign_env),
                             ("spec", "validate", "--env", env_id, "--spec", "observer-probe.json")):
                    self.phase("confirm observer restrictions with " + " ".join(args[:2]))
                    require(self.team_read(console, args, missing=TARGET_NOT_FOUND) is None,
                            "observer accessed restricted or out-of-scope data")
                self.phase("confirm only the authorized application is visible after denied observer operations")
                self.verify_team_applications(console, project, [application])
        with self.open_console(attach, recipient_browser, portals=portals) as console:
            for args, active in reads:
                self.phase("confirm observer revocation with " + " ".join(args[:2]))
                self.wait_team_read(console, args, None, active, TARGET_NOT_FOUND)
            self.phase("confirm the application is hidden again after observer revocation")
            self.verify_team_applications(console, project, [])
            self.phase("confirm history is hidden before the operator grant")
            require(self.team_read(console, ("spec", "history", "--env", env_id), missing=TARGET_NOT_FOUND) is None,
                    "history was visible without an operator grant")
            # Exit preserves the last command status. Finish on the authorized
            # catalog read after confirming both history and sibling denial.
            self.verify_team_projects(console, account, shared, sibling, visible=True, converging=False)

    def verify_team_operator(self, attach, owner_browser, recipient_browser, shared, user, environment, neighbor,
                             *, viewer_binding=None):
        portals = PORTALS[:2]
        account, project = shared["accountId"], shared["projectId"]
        app, env = environment["applicationId"], environment["id"]
        address = {"accountId": account, "projectId": project, "applicationId": app, "environmentId": env}
        targets = [{"type": "iori.environment", "id": env}]
        history = ("spec", "history", "--env", env)
        neighbor_history = ("spec", "history", "--env", neighbor)
        full_view = {"environment": environment, "specState": "absent"}
        empty_history = {"specRevisions": []}
        operator = None

        def revoke(_failed):
            if operator is not None:
                with self.open_console(attach, owner_browser, portals=portals) as console:
                    self.phase("read and revoke only the exact team environment operator binding")
                    self.revoke_team_grant(console, operator, "operator-revoke.json", operator_address=address)

        with self.checked_cleanup(revoke):
            with self.open_console(attach, owner_browser, portals=portals) as console:
                self.phase("grant the recipient operator access to one existing team environment")
                operator = self.team_grant_change(console, ("create", "--account", account, "--project", project,
                                                 "--user", user, "--role", "iori.operator", "--app", app, "--env", env,
                                                 "--intent-file", "operator.json"), project, user, role=TEAM_OPERATOR_ROLE,
                                                 targets=targets, different_from=viewer_binding, operator_address=address)
                self.wait_team_read(console, ("get", "grant/" + operator["bindingId"], "--project", project),
                                    operator, None, TEAM_GRANT_HIDDEN, pending={**operator, "status": "PENDING"})
            with self.open_console(attach, recipient_browser, portals=portals) as console:
                deadline = time.monotonic() + TEAM_READ_BUDGET
                self.phase("confirm the operator can read declaration history directly by environment ID")
                # ValidateSpec with the managed application image would also require image_user on App.
                # A successful history read distinguishes the operator from the observer without publishing an image.
                self.wait_team_read(console, history, empty_history, None, TARGET_NOT_FOUND,
                                    deadline=deadline, settling=TEAM_ACTION_FORBIDDEN)
                self.wait_team_read(console, ("get", "env/" + env), full_view, None, TARGET_NOT_FOUND, deadline=deadline)
                self.phase("confirm operator scope excludes the parent application and the neighboring environment")
                for args in (("get", "app/" + app), ("get", "envs", "--app", app),
                             ("get", "env/" + neighbor), neighbor_history):
                    require(self.team_read(console, args, missing=TARGET_NOT_FOUND, deadline=deadline) is None,
                            "operator accessed resources outside the exact environment")
                if viewer_binding is None:
                    self.phase("check the explicit environment handoff without project or application visibility")
                    require(self.team_read(console, ("get", "apps", "--project", project), missing=TARGET_NOT_FOUND,
                                           deadline=deadline) is None,
                            "environment operator discovered an application catalog without project visibility")
                    description = self.team_read(console, ("describe", "env/" + env), deadline=deadline)
                    metadata = description.get("environment", {})
                    status = self.team_read(console, ("status", "env/" + env), deadline=deadline)
                    require(description.get("specState") == "absent" and description.get("nextAction") == "deploy"
                            and metadata.get("id") == env
                            and metadata.get("applicationId") == app and status.get("address") == address
                            and status.get("state") == "spec_absent" and status.get("revision") == "0",
                            "operator could not describe and inspect status by exact environment ID")
                else:
                    self.verify_team_applications(console, project, [], deadline=deadline)
        with self.open_console(attach, recipient_browser, portals=portals) as console:
            deadline = time.monotonic() + TEAM_READ_BUDGET
            self.phase("confirm operator revocation hides the environment and its declaration history again")
            self.wait_team_read(console, ("get", "env/" + env), None, full_view, TARGET_NOT_FOUND, deadline=deadline)
            self.wait_team_read(console, history, None, empty_history, TARGET_NOT_FOUND,
                                deadline=deadline, settling=TEAM_ACTION_FORBIDDEN)
            require(self.team_read(console, neighbor_history, missing=TARGET_NOT_FOUND, deadline=deadline) is None,
                    "neighboring environment history changed visibility after operator revocation")
            if viewer_binding is None:
                require(self.team_read(console, ("get", "project", project), missing=TEAM_PROJECT_HIDDEN,
                                       deadline=deadline) is None,
                        "operator revocation changed the recipient's project visibility")
                require(self.team_read(console, ("get", "account", account), deadline=deadline) ==
                        {"accountId": account, "name": shared["accountName"]},
                        "operator revocation changed the recipient's account membership")
            else:
                require(self.team_read(console, ("get", "project", project), deadline=deadline) == shared,
                        "operator revocation changed the recipient's project visibility")

    def verify_team_projects(self, console, account, shared, sibling, *, visible, converging):
        self.phase("confirm the recipient's team project visibility")
        target = ("get", "project", shared["projectId"])
        expected = shared if visible else None
        if converging:
            self.wait_team_read(console, target, expected, None if visible else shared, TEAM_PROJECT_HIDDEN)
        else:
            require(self.team_read(console, target, missing=TEAM_PROJECT_HIDDEN) == expected,
                    "observer revocation changed project visibility" if visible else
                    "team membership exposed the project before the explicit grant")
        require(self.team_read(console, ("get", "project", sibling), missing=TEAM_PROJECT_HIDDEN) is None,
                "recipient gained access to the neighboring project")
        catalog = self.team_read(console, ("get", "projects", "--account", account))
        require(catalog == {"projects": [shared] if visible else []},
                "recipient team catalog did not match the exact intended projects")

    def create_team_project_for_member(self, attach, owner_browser, recipient_browser, user, personal_accounts, personal_projects):
        portals = PORTALS[:2]
        name = "iori-accept-team-" + secrets.token_hex(8)
        with self.open_console(attach, owner_browser, portals=portals) as console:
            self.phase("create a separate team account as the first user")
            result = self.team_operation(console, "account", ("create", "--name", name,
                                         "--intent-file", "team-account.intent.json"), {"name": name})
            account, sibling = result.get("accountId"), result.get("defaultProjectId")
            require(set(result) == {"accountId", "defaultProjectId"}
                    and catalog_id(account, r"acc[0-9a-hjkmnp-tv-z]{17}") and catalog_id(sibling, r"prj[0-9a-hjkmnp-tv-z]{17}")
                    and account not in personal_accounts and sibling not in personal_projects,
                    "team account receipt did not confirm a new account and default project")
            team = {"accountId": account, "name": name}
            self.wait_team_read(console, ("get", "account", account), team, None, TEAM_ACCOUNT_HIDDEN)

            self.phase("create a second project in the team account")
            self.ensure_sign_in(console, portals)
            console.command("project", "create", "--account", account, "--name", TEAM_PROJECT_NAME,
                            "--intent-file", TEAM_PROJECT_INTENT, "-o", "json")
            created = console.project_create_reply(intent=TEAM_PROJECT_INTENT)
            project, operation = created.get("projectId"), created.get("operationId")
            project_identity = {"accountId": account, "projectId": project, "name": TEAM_PROJECT_NAME}
            require(catalog_id(project, r"prj[0-9a-hjkmnp-tv-z]{17}")
                    and project != sibling and project not in personal_projects
                    and catalog_id(operation, TEAM_OPERATION_ID)
                    and created == {**project_identity, "operationId": operation, "status": "succeeded",
                                    "result": {**project_identity, "accountName": ""}},
                    "team project receipt did not confirm a new project in the team account")
            shared = {**project_identity, "accountName": name}
            self.wait_team_read(console, ("get", "project", project), shared, None, TEAM_PROJECT_HIDDEN)
            self.wait_team_read(console, ("get", "project", sibling),
                                {**shared, "projectId": sibling, "name": "default"}, None, TEAM_PROJECT_HIDDEN)

            self.phase("invite the already verified second user through a private input file")
            console.put_invitee(recipient_browser.verified_email)
            member = self.team_operation(console, "member", ("invite", "--account", account, "--email-file",
                                         "team-invite-address", "--intent-file", "team-invite.intent.json"),
                                         {"accountId": account})
            membership = member.get("membershipId")
            require(catalog_id(membership, r"mbr-[0-9a-hjkmnp-tv-z]{17}")
                    and member == {"membershipId": membership, "accountId": account, "userId": user,
                                   "state": "ACTIVE"}, "existing recipient did not receive the exact active membership")
            self.phase("confirm the current team membership independently of the invite receipt")
            self.wait_team_read(console, ("get", "member/" + user, "--account", account),
                                member, None, TEAM_MEMBER_MISSING)
        return team, shared, sibling

    def env_grant(self, attach, browser_settings):
        owner, recipient = Browser(*browser_settings), Browser(*browser_settings)
        portals = PORTALS[:2]
        identities = []
        for browser in (owner, recipient):
            self.register_user(attach, browser)
            with self.open_console(attach, browser, portals=portals) as console:
                subject, account, project = self.admin_context_identity(console)
                identities.append((subject.removeprefix("user:"), account, project))
        require(all(left != right for left, right in zip(*identities)),
                "environment grant participants must have distinct identities and personal scopes")
        (author, author_account, author_project), (user, user_account, user_project) = identities
        team, shared, sibling = self.create_team_project_for_member(
            attach, owner, recipient, user, (author_account, user_account), (author_project, user_project))
        account, project = team["accountId"], shared["projectId"]
        with self.open_console(attach, recipient, portals=portals) as console:
            self.verify_team_projects(console, account, shared, sibling, visible=False, converging=False)
        with self.open_console(attach, owner, portals=portals) as console:
            _, environment = self.create_team_observer_environment(console, account, project, author)
            neighbor = self.create_team_operator_neighbor(console, environment, author)
        self.verify_team_operator(attach, owner, recipient, shared, user, environment, neighbor)

    def verify_team_access(self, attach, owner_browser, recipient_browser, first, second):
        require(catalog_id(first.principal, r"usr[0-9a-hjkmnp-tv-z]{17}")
                and catalog_id(second.principal, r"usr[0-9a-hjkmnp-tv-z]{17}"), "invalid team fixture subjects")
        portals = PORTALS[:2]
        team, shared, sibling = self.create_team_project_for_member(
            attach, owner_browser, recipient_browser, second.principal,
            (first.address["accountId"], second.address["accountId"]),
            (first.address["projectId"], second.address["projectId"]))
        account, project = team["accountId"], shared["projectId"]

        with self.open_console(attach, recipient_browser, portals=portals) as console:
            self.phase("confirm the second user can see the team account before project access")
            self.wait_team_read(console, ("get", "account", account), team, None, TEAM_ACCOUNT_HIDDEN)
            self.verify_team_projects(console, account, shared, sibling, visible=False, converging=False)

        grant = None

        def revoke(_failed):
            if grant is not None:
                with self.open_console(attach, owner_browser, portals=portals) as console:
                    self.phase("read and revoke only the confirmed project viewer binding")
                    self.revoke_team_grant(console, grant, "team-revoke.intent.json")

        with self.checked_cleanup(revoke):
            with self.open_console(attach, owner_browser) as console:
                application, environment = self.create_team_observer_environment(console, account, project, first.principal)
                neighbor = self.create_team_operator_neighbor(console, environment, first.principal)
                self.phase("grant the second user one project viewer binding")
                grant = self.team_grant_change(console, ("create", "--account", account, "--project", project,
                                               "--user", second.principal, "--role", "iam.project.view",
                                               "--intent-file", "team-view.intent.json"), project, second.principal)
            with self.open_console(attach, recipient_browser, portals=portals) as console:
                self.verify_team_projects(console, account, shared, sibling, visible=True, converging=True)
                self.phase("confirm the registered application is hidden from the project viewer")
                self.verify_team_applications(console, project, [])
                reads = self.team_observer_reads(application, environment)
                for args, _ in reads:
                    self.phase("confirm viewer-only denial with " + " ".join(args[:2]))
                    require(self.team_read(console, args, missing=TARGET_NOT_FOUND) is None,
                            "project viewer received observer access before the grant")
                self.phase("confirm project visibility after the viewer-only denials")
                require(self.team_read(console, ("get", "project", project)) == shared,
                        "access denials changed the recipient's project visibility")
            self.verify_team_observer(attach, owner_browser, recipient_browser, shared, sibling, grant, reads,
                                      environment, first.address["environmentId"], application)
            self.verify_team_operator(attach, owner_browser, recipient_browser, shared, second.principal,
                                      environment, neighbor, viewer_binding=grant["bindingId"])

        with self.open_console(attach, recipient_browser, portals=portals) as console:
            self.verify_team_projects(console, account, shared, sibling, visible=False, converging=True)
            self.phase("confirm project revocation preserved team account membership")
            require(self.team_read(console, ("get", "account", account)) == team,
                    "team account membership changed after project grant revocation")
        self.phase("verified team navigation, scoped observer diagnostics, exact operator history access and their revocations")

    def replay_history(self, console, env):
        page = self.command(console, "read the complete declaration history", "spec", "history", "--env", env,
                            "--page-size", "2")
        require(page.keys() == {"specRevisions"} and isinstance(page["specRevisions"], list),
                "declaration history was incomplete or malformed")
        return page["specRevisions"]

    def verify_undeclared(self, console, address):
        env = address["environmentId"]
        status = self.command(console, "check for an absent declaration after assignment", "status", "--env", env)
        require(status.get("address") == address and status.get("currentAssignmentGeneration") == "1"
                and (status.get("revision"), status.get("desiredRevision")) == ("0", "0")
                and (status.get("result"), status.get("state")) == ("wait", "spec_absent"),
                "newly assigned environment did not report an absent declaration")
        require(self.replay_history(console, env) == [], "newly assigned environment already has history")

    def verify_replay_ready(self, console, address, revision, phase):
        status = self.command(console, phase, "status", "--env", address["environmentId"])
        if not (isinstance(status, dict) and status.get("address") == address and status.get("currentAssignmentGeneration") == "1"
                and (status.get("revision"), status.get("desiredRevision")) == (revision, revision)
                and (status.get("result"), status.get("state")) == ("ready", "ready")):
            details = replay_status_diagnostic(status, address, revision)
            raise AcceptanceFailure(f"the environment does not have the original ready revision and assignment ({details})")

    def verify_replace_receipt(self, result, address, revision, outcome):
        require(isinstance(result, dict) and result.keys() == {"operation", "revision"}
                and result["revision"] == revision,
                "unexpected deploy response or revision")
        operation = result["operation"]
        require(isinstance(operation, dict) and operation.get("done") is True and "error" not in operation
                and isinstance(operation.get("id"), str) and re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", operation["id"])
                and operation.get("principalType") == "user" and isinstance(operation.get("principalId"), str)
                and operation["principalId"] and operation["principalId"] == operation.get("createdBy"),
                "invalid deploy operation identity")
        receipt = operation.get("response")
        require(isinstance(receipt, dict) and receipt.get("@type") == REPLACE_RECEIPT
                and receipt.get("address") == address and receipt.get("revision") == revision
                and receipt.get("result") == outcome and isinstance(receipt.get("committedAt"), str)
                and receipt["committedAt"], "unexpected deploy receipt address, revision, or result")
        return operation

    def verify_deployment_replay(self, console, address, original_reply):
        env = address["environmentId"]
        revision = original_reply["revision"]
        require(revision == "1", "first deploy did not create revision 1")
        original = self.verify_replace_receipt(original_reply, address, revision, "saved")
        before = self.replay_history(console, env)
        require(len(before) == 1 and isinstance(before[0], dict) and before[0].get("revision") == revision
                and isinstance(before[0].get("specDigest"), str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", before[0]["specDigest"])
                and before[0].get("createdAt") == original["response"]["committedAt"],
                "history did not contain exactly the original declaration")
        self.verify_replay_ready(console, address, revision, "verify the original ready state before replay")

        replay = self.command(console, "resume the original deployment intent", "resume", "--intent-file", DEPLOY_INTENT,
                              notices=None)
        require(replay == original_reply, "resume changed the original operation or revision")
        require(self.replay_history(console, env) == before, "resume changed declaration history")
        self.verify_replay_ready(console, address, revision, "verify the original ready state after resume")

        current_reply = self.write_revision(console, "deploy the same declaration with a separate intent", "deploy",
                                            "--env", env, "--spec", "spec.yaml", intent="deploy-current.intent.json",
                                            timeout=100)
        current = self.verify_replace_receipt(current_reply, address, revision, "already_current")
        require(current["id"] != original["id"] and current["principalId"] == original["principalId"],
                "the already-current deploy did not have a separate operation for the same user")
        stored = self.command(console, "read back the already-current operation", "operation", "get", "--id", current["id"])
        require(stored == {"operation": current}, "the already-current receipt differs from its read-back")
        require(self.replay_history(console, env) == before, "the already-current deploy changed declaration history")
        self.verify_replay_ready(console, address, revision, "verify the original ready state after the already-current deploy")
        return ReplayDeployment(address, revision, original["principalId"])

    def verify_audit(self, console, address, revision):
        env = address["environmentId"]
        common = ("audit", "list", "--env", env, "--page-size", "10")
        seen, cursors, actions = set(), set(), set()
        args = common
        for _ in range(10):
            page = self.command(console, "check audit events in the exact environment", *args)
            events = page["auditEvents"]
            require(0 < len(events) <= 10, "invalid audit page size")
            for event in events:
                require(event["address"] == address and event["eventId"] not in seen,
                        "audit event scope or identity changed")
                seen.add(event["eventId"])
                if event["action"] in ("ReplaceSpec", "ReportStatus") and event.get("revision") != revision:
                    continue
                actions.add(event["action"])
            if {"ConfirmEnvironmentRegistration", "AssignController", "ReplaceSpec", "ReportStatus"} <= actions:
                return
            token = page.get("nextPageToken")
            require(token and token not in cursors, "missing audit history or repeated cursor")
            cursors.add(token)
            args = (*common, "--page-token", token)
        raise AcceptanceFailure("required audit events were not found within 100 records")

    def web_update(self, console, address, image, first):
        env = address["environmentId"]
        require(first == "1", "the new environment must start at revision 1")
        initial = self.history_digest(console, env, first, image)
        initial_uids = self.managed_https_backend_uids(address, 8080)
        console.put("web-next.yaml", web_spec(image, updated=True))
        spec = ("--env", env, "--spec", "web-next.yaml")
        valid = self.validate_spec(console, "validate the changed web port and response", *spec)
        require(valid.get("valid") is True, "updated web spec is invalid")
        digests = [initial]
        steps = (
            ("2", "publish the changed web port and response", ("deploy", *spec), "web-next.intent.json", b"iori-next2", 8081),
            ("3", "restore the first web port and response", ("rollback", "--env", env, "--to", first),
             "restore.intent.json", b"iori-ready", 8080),
        )
        for revision, phase, command, intent, marker, port in steps:
            saved = self.write_revision(console, phase, *command, intent=intent, timeout=110)["revision"]
            require(saved == revision, "web update or rollback committed the wrong revision")
            self.observe(console, env, revision)
            pod = self.verify_web(address["accountId"], address["applicationId"], env, revision, image, marker, app_port=port)
            self.verify_managed_https(console, address, revision, marker, pod, backend_uids=initial_uids)
            old = str(int(revision) - 1)
            status = self.command(console, "verify the superseded revision", "status", "--env", env, "--revision", old)
            require(status.get("address") == address and status.get("revision") == old
                    and status.get("desiredRevision") == revision
                    and status.get("result") == status.get("state") == "superseded",
                    "historical web status did not identify the superseding revision")
            self.verify_audit(console, address, revision)
            digests.append(self.history_digest(console, env, revision, image))
        require(digests[0] == digests[2] != digests[1], "the rollback did not restore the first web digest")
        page = self.command(console, "verify the three web revisions", "spec", "history", "--env", env, "--page-size", "4")
        require(not page.get("nextPageToken") and
                [(row["revision"], row["specDigest"]) for row in page["specRevisions"]]
                == [("3", digests[2]), ("2", digests[1]), ("1", digests[0])], "web history changed or has gaps")

    def managed_https_backend_uids(self, address, port):
        scope = "/".join(address[key] for key in ADDRESS_KEYS)
        confirmed = self.confirmed_managed_https_routes.get(scope, "")
        route = confirmed.removesuffix(MANAGED_HTTPS_ENVOY_DNS)
        require(re.fullmatch(r"iori-web-[0-9a-f]{32}", route) and confirmed == route + MANAGED_HTTPS_ENVOY_DNS,
                "expected a confirmed managed HTTPS name before checking its backend port")
        account = address["accountId"]
        service_name = route + "-upstream"
        uids, specs = [], []
        for resource, suffix, kind, api_version in MANAGED_HTTPS_BACKENDS:
            name = route + suffix
            obj = self.read_kube("-n", account, "get", resource, name)
            meta = managed_https_backend_metadata(obj, api_version, kind, account, name)
            uids.append(meta["uid"])
            specs.append(obj["spec"])
        require(managed_https_port_matches(*specs, service_name, port),
                "managed HTTPS resources did not adopt the current backend port")
        return tuple(uids)

    def current_web_target(self, account, app, env, revision, image, app_port):
        pods = self.read_kube("-n", account, "get", "pods")["items"]
        ready = [pod for pod in pods if current_web_pod(pod, account, app, env, revision, image, app_port)]
        require(len(ready) == 1, "expected a unique ready web Pod")
        meta = ready[0]["metadata"]
        return ReadyWebPod(account, meta["name"], meta["uid"], image, app_port)

    def verify_web(self, account, app, env, revision, image, marker=b"iori-ready", *, app_port=8080):
        self.phase("verify the private web response")
        pod = self.current_web_target(account, app, env, revision, image, app_port)
        with port_forward(self.kubectl, account, "pod/" + pod.name, app_port) as port:
            # Open two independent connections before reading either response.
            # A single-use socket can pass a readiness probe and lose the next GET.
            with ExitStack() as close:
                clients = []
                try:
                    for _ in range(2):
                        client = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                        close.callback(client.close)
                        client.connect()
                        clients.append(client)
                    for client in clients:
                        client.request("GET", "/ready")
                    for client in clients:
                        response = client.getresponse()
                        require(response.status == 200 and response.read(64) == marker, "unexpected private web response")
                except (OSError, http.client.HTTPException) as exc:
                    raise AcceptanceFailure("private web transport failed: " + type(exc).__name__) from None
        self.phase("verified HTTP 200 on both connections to the private web Pod")
        return pod

    def wait_managed_https(self, address, revision, pod, *, deadline, backend_uids=None):
        message = "managed HTTPS certificate and current Envoy backend did not become ready before the deadline"

        def remaining(stage):
            return seconds_left(deadline, f"{message} (stage={stage})")

        def read(*args, pending=False, stage="scope"):
            options = ("--ignore-not-found=true",) if pending else ()
            try:
                raw = output(*self.kubectl, "get", *args, *options, "-o", "json", timeout=min(10, remaining(stage)))
            except subprocess.TimeoutExpired:
                timeout_message = message if time.monotonic() >= deadline else "managed HTTPS Kubernetes read timed out"
                raise AcceptanceFailure(f"{timeout_message} (stage={stage})") from None
            if pending and not raw.strip():
                return None
            result = json.loads(raw)
            if pending and result.get("kind") == "List" and result.get("items") == []:
                return None
            return result

        expected = expected_managed_https_certificates(read, (address,))
        (account, route), = expected
        require(pod.namespace == account and managed_https_uid(pod.uid), "managed HTTPS Pod has a different account")
        dns = route + MANAGED_HTTPS_ENVOY_DNS
        require(self.confirmed_managed_https_routes.get(address, dns) == dns,
                "managed HTTPS hostname changed for the same address")
        root = read_bundle_ca(lambda *args: read(*args, stage="trust"), "prt-iori", "trust-openbao-root", "root.crt")
        requester = read("serviceaccount", "cert-manager", "-n", "prt-cert-manager", stage="certificate_requester")
        requester_meta = requester["metadata"]
        require(requester.get("kind") == "ServiceAccount" and requester_meta.get("namespace") == "prt-cert-manager"
                and requester_meta.get("name") == "cert-manager" and not requester_meta.get("deletionTimestamp")
                and managed_https_uid(requester_meta.get("uid")), "managed HTTPS requires the installed cert-manager requester")
        gateway_class = read("gatewayclasses.gateway.networking.k8s.io", "envoy", stage="gateway_class")
        name = route + "-tls"

        last_diagnostic = (None, 0, None)

        def diagnose(key, fallback, check):
            nonlocal last_diagnostic
            previous_key, refresh_at, result = last_diagnostic
            if key == previous_key and time.monotonic() < refresh_at:
                return result
            try:
                result = check()
            except (AcceptanceFailure, subprocess.CalledProcessError, json.JSONDecodeError):
                result = fallback
            last_diagnostic = (key, time.monotonic() + MANAGED_HTTPS_DIAGNOSTIC_INTERVAL, result)
            return result

        def missing_before_certificate():
            if not read("networkpolicy", route, "-n", account, pending=True, stage="network_policy_missing"):
                return "network_policy_missing"
            if not read("service", route + "-upstream", "-n", account, pending=True, stage="backend_service_missing"):
                return "backend_service_missing"
            return "certificate_missing"

        def certificate_pending(certificate):
            meta, status = certificate["metadata"], certificate.get("status", {})
            generation = meta.get("generation") or 0
            ready = managed_https_condition(certificate, "Ready", generation=generation)
            fallback = managed_https_condition_diagnostic("certificate_pending", ready)
            request_revision = managed_https_pending_request_revision(certificate, account, name)
            if request_revision is None:
                return fallback
            key_secret = status.get("nextPrivateKeySecretName")

            def inspect_request():
                issued = read("certificaterequests.cert-manager.io", f"{name}-{request_revision}", "-n", account,
                              pending=True, stage="certificate_request")
                if not issued or not managed_https_request_matches(certificate, issued, requester_meta["uid"], request_revision):
                    return fallback
                annotations = issued["metadata"].get("annotations", {})
                if key_secret and annotations.get("cert-manager.io/private-key-secret-name") != key_secret:
                    return fallback
                return managed_https_condition_diagnostic("certificate_request_pending", managed_https_condition(issued, "Ready"))

            return diagnose((meta["uid"], generation, request_revision, key_secret), fallback, inspect_request)

        def poll():
            issuer = read("issuers.cert-manager.io", "bao-" + route, "-n", account, pending=True, stage="issuer")
            if not issuer:
                return "issuer_missing", None
            if not managed_https_resource_ready(issuer):
                ready = managed_https_condition(issuer, "Ready", generation=issuer["metadata"].get("generation") or 0)
                return managed_https_condition_diagnostic("issuer_pending", ready), None
            certificate = read("certificates.cert-manager.io", name, "-n", account, pending=True, stage="certificate")
            if not certificate:
                return diagnose("certificate_missing", "certificate_missing", missing_before_certificate), None
            if not managed_https_resource_ready(certificate):
                return certificate_pending(certificate), None
            verify_managed_https_certificates((issuer, certificate), expected)
            issuance_revision = certificate["status"].get("revision")
            if type(issuance_revision) is not int or issuance_revision <= 0:
                return "certificate_pending", None
            service = read("service", route, "-n", MANAGED_HTTPS_ENVOY_NAMESPACE, pending=True, stage="envoy_service")
            if not service:
                return "envoy_service", None
            verify_managed_https_service(service, gateway_class, account, route)
            request = read("certificaterequests.cert-manager.io", f"{name}-{issuance_revision}", "-n", account,
                           pending=True, stage="certificate_request")
            leaf = verify_managed_https_issuance(certificate, request, requester_meta["uid"]) if request else None
            if not leaf:
                condition = managed_https_condition(request, "Ready") if request else {}
                stage = "certificate_request_pending" if request else "certificate_request"
                return managed_https_condition_diagnostic(stage, condition), None
            stage = self.managed_https_backend_pending(
                read, address, route, expected[account, route], revision, pod, backend_uids)
            return stage, leaf

        previous = None
        while True:
            if previous is not None:
                remaining(previous)
            stage, leaf = poll()
            if stage is None:
                remaining("workload_owner")
                return route, root, leaf
            delay = remaining(stage)
            if stage != previous:
                print("CHECK managed HTTPS waiting", f"stage={stage}", f"remaining_ms={int(delay * 1000)}", flush=True)
                previous = stage
            time.sleep(min(2, delay))

    def managed_https_backend_pending(self, read, address, route, scope, revision, pod, backend_uids):
        account, _, app, env = managed_https_address(address)
        ns_uid, deployment_uid, bound_app, bound_env, _ = scope
        require((app, env) == (bound_app, bound_env), "managed HTTPS backend has a different environment")
        route_annotations = {MANAGED_HTTPS_NAMESPACE_UID: ns_uid, MANAGED_HTTPS_APPLICATION: app,
                             "iori.pro-robotech.io/managed-route-id": route}
        resources = []
        definitions = (*MANAGED_HTTPS_BACKENDS, ("gateways.gateway.networking.k8s.io", "", "Gateway", MANAGED_HTTPS_GATEWAY_VERSION))
        stages = ("backend_service", "network_policy", "http_route", "gateway")
        for (resource, suffix, kind, api_version), stage in zip(definitions, stages, strict=True):
            name = route + suffix
            flags = ("--show-managed-fields=true",) if kind == "HTTPRoute" else ()
            obj = read(resource, name, "-n", account, *flags, pending=True, stage=stage)
            if obj is None:
                return stage
            meta = managed_https_backend_metadata(obj, api_version, kind, account, name)
            owner = managed_https_owner(meta, "apps/v1", "Deployment", controller=False)
            expected = dict(route_annotations)
            if kind in ("HTTPRoute", "Gateway"):
                expected[MANAGED_ACCESS_BINDING] = managed_access_binding(kind, meta, route, address, ns_uid, deployment_uid)
            require((owner["name"], owner["uid"]) == (env, deployment_uid),
                    f"managed HTTPS {kind} has a different workload owner or route binding")
            require(meta.get("annotations") == expected,
                    f"managed HTTPS {kind} has a different route or access log binding")
            resources.append(obj)
        service, policy, http_route, gateway = resources
        uids = tuple(obj["metadata"]["uid"] for obj in resources)
        require(len(set((*uids, ns_uid, deployment_uid, pod.uid))) == len(uids) + 3,
                "managed HTTPS resource UIDs overlap their workload")
        require(backend_uids is None or uids[:3] == backend_uids, "managed HTTPS resources were replaced during a port change")
        selector = {"iori.pro-robotech.io/environment-id": env}
        require(service["spec"].get("type") == "ClusterIP" and service["spec"].get("selector") == selector
                and not service["spec"].get("publishNotReadyAddresses") and not service["spec"].get("externalIPs"),
                "managed HTTPS upstream Service has a different workload selector")
        if not managed_https_port_matches(service["spec"], policy["spec"], http_route["spec"], route + "-upstream", pod.port):
            return "backend_port"
        gateway_stage = managed_https_gateway_pending(gateway, http_route, account, route)
        if gateway_stage is not None:
            return gateway_stage

        selected = read("pod", pod.name, "-n", account, pending=True, stage="ready_pod")
        require(selected is not None and selected["metadata"].get("uid") == pod.uid,
                "managed HTTPS Pod changed after the private probe")
        if not current_web_pod(selected, account, app, env, revision, pod.image, pod.port):
            return "ready_pod"
        owner = managed_https_owner(selected["metadata"], "apps/v1", "ReplicaSet", controller=True)
        replica_set = read("replicaset", owner["name"], "-n", account, pending=True, stage="replica_set")
        if replica_set is None:
            return "replica_set"
        meta = managed_https_backend_metadata(replica_set, "apps/v1", "ReplicaSet", account, owner["name"])
        deployment = managed_https_owner(meta, "apps/v1", "Deployment", controller=True)
        template = replica_set.get("spec", {}).get("template", {})
        annotations = template.get("metadata", {}).get("annotations", {})
        require(meta["uid"] == owner["uid"] and (deployment["name"], deployment["uid"]) == (env, deployment_uid)
                and template.get("spec", {}).get("serviceAccountName") == app
                and annotations.get("iori.pro-robotech.io/spec-revision") == revision
                and annotations.get("iori.pro-robotech.io/assignment-generation") == "1",
                "managed HTTPS Pod ReplicaSet has a different workload owner or revision")
        slices = read("endpointslices.discovery.k8s.io", "-n", account, "-l", "kubernetes.io/service-name=" + route + "-upstream",
                      stage="endpoint_slice")
        if not managed_https_endpoints_ready(slices, service, selected, pod.port):
            return "endpoint_slice"
        namespace = read("namespace", account, stage="workload_owner")
        deployment = read("deployment", env, "-n", account, stage="workload_owner")
        namespace_meta = managed_https_backend_metadata(namespace, "v1", "Namespace", "", account)
        deployment_meta = managed_https_backend_metadata(deployment, "apps/v1", "Deployment", account, env)
        require(namespace_meta["uid"] == ns_uid and namespace.get("status", {}).get("phase") == "Active"
                and deployment_meta["uid"] == deployment_uid,
                "managed HTTPS Namespace or Deployment changed while waiting for its backend")
        return None

    def verify_web_metrics_binding(self, address, route, revision):
        account, project, app, env = (address[key] for key in ADDRESS_KEYS)
        def current(resource, kind):
            obj = self.read_kube("get", resource + ".gateway.networking.k8s.io", route, "-n", account)
            return managed_https_backend_metadata(obj, MANAGED_HTTPS_GATEWAY_VERSION, kind, account, route)
        http_route, gateway = current("httproutes", "HTTPRoute"), current("gateways", "Gateway")
        require(all(type(m.get("generation")) is int and m["generation"] > 0 for m in (http_route, gateway)),
                "managed HTTPS metrics require current route and gateway generations")
        annotations = http_route.get("annotations", {})
        digest = annotations.get(MANAGED_ACCESS_BINDING, "")
        owner = managed_https_owner(http_route, "apps/v1", "Deployment", controller=False)
        require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest) and owner["name"] == env
                and managed_https_uid(annotations.get(MANAGED_HTTPS_NAMESPACE_UID))
                and len({http_route["uid"], gateway["uid"], owner["uid"], annotations[MANAGED_HTTPS_NAMESPACE_UID]}) == 4,
                "managed HTTPS route lost its observation binding")
        target = {
            "account_id": account, "project_id": project, "application_id": app, "environment_id": env,
            "component_id": "app", "installation_id": "iori-mvp", "cluster_id": "iori-kind",
            "deployment_uid": owner["uid"], "namespace_uid": annotations[MANAGED_HTTPS_NAMESPACE_UID],
            "gateway_uid": gateway["uid"], "gateway_name": route, "gateway_namespace": account,
            "route_uid": http_route["uid"], "route_name": route, "route_namespace": account,
            "gateway_generation": gateway["generation"], "route_generation": http_route["generation"],
        }
        verify_metrics_projection(self.read_kube, binding=(digest, target, revision))

    def verify_managed_https(self, console, address, revision, marker, pod, *, backend_uids=None,
                             path="/ready", component=None, previous_marker=None):
        scope = "/".join(address[key] for key in ADDRESS_KEYS)
        managed_https_address(scope)
        self.phase("wait for managed HTTPS issuance and the exact current Envoy backend")
        deadline = time.monotonic() + MANAGED_HTTPS_ISSUANCE_TIMEOUT
        route, root, leaf = self.wait_managed_https(scope, revision, pod, deadline=deadline, backend_uids=backend_uids)
        dns = route + MANAGED_HTTPS_ENVOY_DNS
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=root)
        wire = f"GET {path} HTTP/1.1\r\nHost: {dns}\r\nConnection: close\r\n\r\n".encode("ascii")
        def connect(stack, port, timeout):
            tcp = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=timeout))
            conn = stack.enter_context(context.wrap_socket(tcp, server_hostname=dns))
            require(conn.getpeercert(binary_form=True) == leaf
                    and conn.getpeercert().get("subjectAltName") == (("DNS", dns),),
                    "managed HTTPS did not serve the exact issued certificate and hostname")
            return conn

        self.phase("wait for the managed HTTPS response from the current Envoy configuration")
        try:
            with port_forward(self.kubectl, MANAGED_HTTPS_ENVOY_NAMESPACE, f"svc/{route}", 443) as port, ExitStack() as stack:
                previous = {"previous": previous_marker} if previous_marker is not None else {}
                wait_envoy_response(deadline, connect, port, wire, marker, revision, **previous)
                self.phase("verify the managed HTTPS response on two connections")
                connections = [connect(stack, port, 10) for _ in range(2)]
                for conn in connections:
                    conn.sendall(wire)
                for conn in connections:
                    with http.client.HTTPResponse(conn) as response:
                        response.begin()
                        require(response.status == 200 and response.read(len(marker) + 1) == marker,
                                "managed HTTPS response did not match this revision")
                if self.scenario == "web":
                    self.verify_web_metrics_binding(address, route, revision)
                    self.verify_web_observation(console, address["environmentId"], connect, port, dns)
        except (OSError, http.client.HTTPException) as error:
            raise AcceptanceFailure("managed HTTPS transport failed: " + type(error).__name__) from None
        component_args = ("--component", component) if component else ()
        checked = self.command(console, "check the live application URL from the private console",
                               "web", "check", "--env", address["environmentId"], *component_args)
        require(checked == {"url": "https://" + dns + path, "revision": revision, "httpStatus": 200},
                "admin web check did not report the current HTTPS address, revision and response")
        require(self.confirmed_managed_https_routes.get(scope, dns) == dns, "managed HTTPS hostname changed for the same address")
        if scope not in self.confirmed_managed_https_routes:
            self.confirmed_managed_https_routes[scope] = dns
            print("MANAGED_HTTPS_ROUTE", scope, dns, flush=True)
        return checked["url"]

    def web_observation_read(self, console, deadline, *args):
        message = "timed out reading the web observations from Iori"
        self.ensure_sign_in(console, PORTALS[:1], deadline=deadline)
        console.command(*args, "-o", "json", timeout=min(15, seconds_left(deadline, message)))
        body = console.reply_body(timeout=seconds_left(deadline, message))
        lines = body.split(b"\n")
        if lines[0] == TARGET_NOT_FOUND:
            raise AcceptanceFailure("web observation endpoint or environment was not found (HTTP 404, TARGET_NOT_FOUND)")
        if lines[0] == REVISION_DEPENDENCY_UNAVAILABLE:
            raise AcceptanceFailure("web observation dependency is unavailable (HTTP 503, DEPENDENCY_UNAVAILABLE)")
        if lines[0] in CONSOLE_FAILURES:
            raise AcceptanceFailure(CONSOLE_FAILURES[lines[0]])
        require(len(lines) == 2 and lines[1] == b"" and lines[0].startswith(b"{") and lines[0].endswith(b"}"),
                "expected one JSON web observation response from the console")
        return console_json_object(lines[0])

    def verify_web_observation(self, console, env, connect, port, dns):
        self.phase("match HTTPS traffic to scoped ingress logs and request rates")
        deadline = time.monotonic() + WEB_OBSERVATION_TIMEOUT
        message = "timed out waiting for the HTTPS ingress log and request rates"
        wire = f"GET {WEB_OBSERVATION_PATH} HTTP/1.1\r\nHost: {dns}\r\nConnection: close\r\n\r\n".encode("ascii")
        target = "env/" + env
        probes = []
        for attempt in range(1, WEB_OBSERVATION_ATTEMPTS + 1):
            with ExitStack() as stack:
                conn = connect(stack, port, min(10, seconds_left(deadline, message)))
                sent = time.time_ns()
                conn.sendall(wire)
                with http.client.HTTPResponse(conn) as response:
                    response.begin()
                    require(response.status == 200 and response.read(len(WEB_OBSERVATION_BODY) + 1) == WEB_OBSERVATION_BODY,
                            "HTTPS observation probe did not return its expected response")
                # Compare the Envoy request start with the actual round trip.
                # A later stdout/CRI batch flush cannot widen this window.
                probes.append((sent, time.time_ns() + 1))

            # Vector batches for 1s, the collector exports every 5s and the
            # first range point after the request is 15s from the start.
            time.sleep(min(WEB_OBSERVATION_STEP, seconds_left(deadline, message)))
            start, end = probes[0][0] // NANOSECONDS_PER_SECOND, int(time.time())
            window = ("--start", str(start), "--end", str(end))
            page = self.web_observation_read(console, deadline, "logs", target, "--source", "ingress", *window,
                                             "--limit", str(WEB_OBSERVATION_LOG_LIMIT))
            observed = web_probe_ingress_time(page, start, end, probes)
            receipt = self.web_observation_read(console, deadline, "top", target, *window,
                                                "--step", f"{WEB_OBSERVATION_STEP}s")
            rates = web_probe_metrics(receipt, env, start, end, observed if observed is not None else start)
            print("TIMING web_observation attempt", attempt, "events", len(page["events"]),
                  "matched", int(observed is not None), "samples", *(len(s["samples"]) for s in receipt["series"]),
                  "rates", int(rates), flush=True)
            if observed is not None and rates:
                self.phase("verified the HTTPS ingress event, positive request rate and measured zero HTTP 5xx rate")
                return
        require(observed is not None, "the bounded ingress log queries did not contain the HTTPS observation probe")
        raise AcceptanceFailure("no fresh top sample paired positive requests with a measured zero HTTP 5xx rate")

    def reserve_second_environment(self, console, account, project, app, source, *, name, intent):
        op = self.command(console, "reserve a second environment", "env", "create", "--app", app, "--name", name,
                          "--reserve-only", "--intent-file", intent)["operation"]
        address = op["response"]["environment"]
        env = address["environmentId"]
        require(re.fullmatch(r"ien-[0-9a-hjkmnp-tv-z]{17}", env) and env != source and op["done"] is True
                and address == {"accountId": account, "projectId": project, "applicationId": app, "environmentId": env},
                "unexpected destination reservation")
        read = self.command(console, "read back the destination reservation", "operation", "get", "--id", op["id"])
        require(read["operation"] == op, "destination reservation receipt changed")
        return op

    def register_second_environment(self, console, account, project, app, source, *, name, discarded=None):
        op = self.reserve_second_environment(console, account, project, app, source, name=name, intent="second.intent.json")
        address = op["response"]["environment"]
        env = address["environmentId"]
        if discarded is not None:
            require(env != discarded["environmentId"], "recreated environment reused a discarded ID")
        grants = self.command(console, "grant the exact destination scope", "project", "grant", "--project", project,
                              "--confirm", project, "--reservation", op["id"], "--app", app)["grants"]
        require(len(grants) == 2 and {g["roleId"] for g in grants} == {"role02c272c55c094e54", "rol862867c9af78ae1ff"}
                and all(g["bindingId"] and g["projectId"] == project and
                        g["targets"] == [{"type": "iori.environment", "id": env}] for g in grants),
                "unexpected destination grants")
        self.register_reservation(console, address, "second.intent.json")
        return address

    def discard_draft(self, console, address):
        resource = "env/" + address["environmentId"]
        operation = self.command(console, "delete the exact unused reservation", "delete", resource,
                                 "--app", "app/" + address["applicationId"], "--if-revision", "0",
                                 "--confirm", resource)["operation"]
        response = operation.get("response", {})
        require(operation.get("done") is True and re.fullmatch(r"ior[0-9a-hjkmnp-tv-z]{17}", operation.get("id", ""))
                and response.get("@type") == "type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt"
                and response.get("environment") == address and response.get("result") == "discarded",
                "unexpected draft deletion receipt")
        return operation

    def create_destination(self, console, account, project, app, source):
        # The name is reused deliberately. A replay by old ID must not discard
        # the new reservation, even before it receives a deployment.
        first = self.reserve_second_environment(console, account, project, app, source, name="production", intent=DRAFT_INTENT)
        draft = first["response"]["environment"]
        deleted = self.discard_draft(console, draft)
        require(first["id"] != deleted["id"], "delete reused the reservation operation")
        address = self.register_second_environment(console, account, project, app, source, name="production", discarded=draft)
        require(self.discard_draft(console, draft) == deleted, "draft deletion replay returned a different receipt")
        read = self.command(console, "verify the original deletion by its ID", "operation", "get", "--id", deleted["id"])
        require(read["operation"] == deleted, "draft deletion operation changed after name reuse")
        env = address["environmentId"]
        self.assign_initial_environment(console, account, project, app, env, intent=SECOND_ASSIGNMENT_INTENT)
        apps = self.command(console, "verify the application catalog", "app", "list", "--project", project)["applications"]
        require(any(row["id"] == app and row["registration"] == "confirmed" for row in apps), "missing application")
        envs = self.command(console, "verify the environment catalog", "env", "list", "--app", app)["environments"]
        require(len(envs) == 2 and {e["id"] for e in envs if e["registration"] == "confirmed" and
                                  e["applicationId"] == app} == {source, env}, "invalid environment catalog")
        return env

    def history_digest(self, console, env, revision, image):
        page = self.command(console, "read spec history", "spec", "history", "--env", env, "--page-size", "1")
        rows = page["specRevisions"]
        snap = self.command(console, "read the exact revision", "spec", "show", "--env", env, "--revision", revision)
        require(len(rows) == 1 and rows[0]["revision"] == snap["revision"] == revision
                and rows[0]["specDigest"] == snap["specDigest"] and len(snap["componentFingerprints"]) == 1
                and snap["spec"]["components"][0]["image"] == image, "historical revision does not match")
        return snap["specDigest"]

    def verify_database_controller(self, address, revision, grant, uid):
        self.phase("check the primary, scoped network access and TLS for this database")
        prefix = "iori.pro-robotech.io/"
        account, env = address["accountId"], address["environmentId"]
        policies = self.read_kube("-n", "prt-cnpg", "get", "networkpolicies", "-l",
                                  prefix + "cnpg-workload-ingress=true")["items"]
        candidates = [p for p in policies if p["metadata"]["annotations"].get(prefix + "database-network-account") == account
                      and p["metadata"]["annotations"].get(prefix + "database-network-environment") == env]
        require(len(candidates) == 1, "expected one scoped PostgreSQL ingress for the workload")
        cluster, cluster_uid, label = verified_database_network(candidates[0], address, revision, grant["databaseVersion"], grant, uid)
        live = self.read_kube("-n", "prt-cnpg", "get", "clusters.postgresql.cnpg.io", cluster)
        cert = self.read_kube("-n", "prt-cnpg", "get", "certificates.cert-manager.io", cluster + "-server-tls")
        verify_database_certificate(cluster, cluster_uid, live, cert)
        require(self.confirmed_databases.get(cluster, cluster_uid) == cluster_uid,
                "confirmed PostgreSQL cluster changed identity")
        self.confirmed_databases[cluster] = cluster_uid
        return label

    def verify_database_delivery(self, address, revision, image, grant, uid):
        label = self.verify_database_controller(address, revision, grant, uid)
        self.verify_delivery(address["accountId"], address["applicationId"], address["environmentId"],
                             revision, image, database_label=label)

    def verify_live_usage(self, console, address, revision):
        env = "env/" + address["environmentId"]
        deadline = time.monotonic() + 240
        message = "no fresh resource measurements for the current revision"
        while True:
            reply = self.command(console, "read CPU and working memory for the current worker",
                                 "top", env, "--resources", "-o", "json",
                                 timeout=min(45, seconds_left(deadline, message)), notices=None)
            if verify_usage_snapshot(reply, address, revision):
                return
            time.sleep(min(10, seconds_left(deadline, message)))

    def verify_live_database_metrics(self, console, address, revision):
        deadline = time.monotonic() + 240
        message = "no recent samples for all seven PostgreSQL metrics on the current primary"
        while True:
            reply = self.command(console, "read the ordered PostgreSQL database size and counters",
                                 "top", "database/" + database_source_id(address), "--env", "env/" + address["environmentId"],
                                 "--since", "5m", "-o", "json", timeout=min(45, seconds_left(deadline, message)), notices=None)
            if verify_database_metrics(reply, address, revision, int(time.time())):
                return
            time.sleep(min(10, seconds_left(deadline, message)))

    def verify_live_worker_logs(self, console, address, expected):
        items = self.read_kube("-n", address["accountId"], "get", "pods")["items"]
        pods = {pod["metadata"]["name"] for pod in items if pod["metadata"]["uid"] in expected}
        require(pods and len(pods) == len(expected), "the worker changed before the log check")
        deadline = time.monotonic() + 210
        message = "no startup marker for the verified worker in application logs"
        while True:
            reply = self.command(console, "read only the current worker startup marker through Iori",
                                 "logs", "env/" + address["environmentId"], "--source", "app",
                                 "--since", "15m", "--limit", "20", "-o", "json",
                                 timeout=min(45, seconds_left(deadline, message)), notices=None)
            if verify_worker_log_page(reply, pods, int(time.time())):
                return
            time.sleep(min(5, seconds_left(deadline, message)))

    def wait_database_order(self, console, address, revision):
        env = address["environmentId"]
        request, source = POSTGRES_ORDER["id"], database_source_id(address)
        catalog = self.command(console, "check the accepted database order", "get", "databases", "--env", "env/" + env,
                               "-o", "json", notices=None)
        require(catalog == {"databases": [{"requestId": request, "sourceId": source, "class": POSTGRES_ORDER["class"]}]},
                "unexpected database order or changed source ID")
        deadline = time.monotonic() + 900
        message = "database owner did not confirm the primary and its connection"
        previous = None
        while True:
            status = self.command(console, "read the owner-confirmed PostgreSQL status",
                                  "describe", "database/" + source, "--env", "env/" + env, "-o", "json",
                                  timeout=min(60, seconds_left(deadline, message)), notices=None)
            if verified_database_status(status, address, revision):
                return source
            if status["reason"] != previous:
                previous = status["reason"]
                self.phase("database provisioning " + previous)
            time.sleep(min(10, seconds_left(deadline, message)))
    def database_trial(self, console, address, image, first):
        env, app = address["environmentId"], address["applicationId"]
        source = self.wait_database_order(console, address, first)
        target = ("--app", "app/" + app, "--env", "env/" + env, "--database", "database/" + source)
        grant = self.command(console, "grant the federated application access to this database",
                             "workload", "grant", *target)
        version = grant.get("databaseVersion")
        require(isinstance(version, str) and re.fullmatch(r"initial-[1-9][0-9]{0,18}", version),
                "database registration version was not issued")
        check_catalog_grant({k: v for k, v in grant.items() if k != "databaseVersion"}, address, "database", source, "ACTIVE")
        checked = self.command(console, "recover the same Kaname database grant and registration version",
                               "workload", "grant", *target, "--binding", grant["bindingId"])
        require(checked == {k: v for k, v in grant.items() if k != "operationId"},
                "database grant readback changed identity or version")
        uid = self.service_account_uid(address["accountId"], app)
        console.put("bound.yaml", database_probe_spec(image, source, version))
        args = ("--env", env, "--spec", "bound.yaml")
        valid = self.validate_spec(console, "validate both connection references", *args)
        require(valid.get("valid") is True, "the registered database references were not accepted")
        revision = self.write_revision(console, "apply the database references", "apply", "env/" + env,
                                       "-f", "bound.yaml", "--if-revision", str(first),
                                       intent="bound.intent.json", timeout=110)["revision"]
        require(int(revision) == int(first) + 1, "unexpected database revision")
        self.observe(console, env, revision)
        require(self.service_account_uid(address["accountId"], app) == uid,
                "database access changed the workload service account")
        self.verify_database_delivery(address, revision, image, grant, uid)
        self.verify_live_usage(console, address, revision)
        self.verify_live_database_metrics(console, address, revision)
        self.import_notes(console, address)

    def notes_trial(self, console, project):
        subject, account, project_id = self.admin_context_identity(console, portals=PORTALS)
        require((project.get("accountId"), project.get("projectId")) == (account, project_id),
                "Notes must use the fresh user's personal project")
        context = self.use_admin_context(console, account, project_id)
        operation, _ = self.reserve_application(console, project, name="notes")
        address = operation["response"]["initialEnvironment"]
        app, env = address["applicationId"], address["environmentId"]
        env_ref = "env/" + env
        registration = self.register_reservation(console, address, "first.intent.json")
        require("user:" + registration["operation"]["principalId"] == subject,
                "the Notes registration belongs to a different user")
        context["applicationId"] = app
        require(self.command(console, "select the exact Notes application", "context", "use", "--app", "app/" + app,
                             "-o", "json", notices=None) == context
                and self.command(console, "read back the Notes context", "context", "current", "-o", "json",
                                 notices=None) == context, "selected Notes context differs from the registration")

        self.assign_initial_environment(console, account, project_id, app, env)
        controller = self.wait_notes_assignment(console, address)
        self.verify_undeclared(console, address)
        image = self.import_notes(console, address)
        order = self.render_notes(console, env_ref, "order", image=image, expected_apply="--if-empty")
        require(order == {"schemaVersion": "2", "databaseRequests": [POSTGRES_ORDER], "components": [
            {"componentId": "app", "kind": "worker", "image": image, "replicas": 1, "suspended": True}
        ]}, "rendered Notes order did not contain the single suspended component and PostgreSQL request")
        self.apply_notes(console, address, "order", "1", "--if-empty")
        source = self.wait_database_order(console, address, "1")
        database_grant = self.notes_grant(console, address, "database", source)
        database_version = database_grant["databaseVersion"]

        job = self.register_second_environment(console, account, project_id, app, env, name="migration")
        self.verify_worker_assignment(console, account, project_id, app, job["environmentId"], active=False)
        self.run_notes_migration(console, address, job, image, source, database_version, controller)

        token = secrets.token_hex(32)
        markers = ("notes-v1", "notes-v2")
        config_id = self.create_notes_item(console, address, "config", "notes-config", "marker", markers[0])
        secret_id = self.create_notes_item(console, address, "secret", "notes-writer", "write_token", token)
        config_grant = self.notes_grant(console, address, "config", config_id)
        secret_grant = self.notes_grant(console, address, "secret", secret_id)
        grants = (database_grant, config_grant, secret_grant)
        require(len({grant["serviceAccountId"] for grant in grants}) == 1
                and len({grant["bindingId"] for grant in grants}) == 3,
                "Notes requires three distinct grants to one enrolled ServiceAccount")

        declaration = self.render_notes(
            console, env_ref, "application", "--config", "config/" + config_id,
            "--secret", "secret/" + secret_id, "--config-version", "1", "--secret-version", "1",
            image=image, expected_apply="--if-revision 1 --wait",
        )
        components = declaration.get("components")
        require(declaration.get("schemaVersion") == "2" and declaration.get("databaseRequests") == [POSTGRES_ORDER]
                and isinstance(components, list) and len(components) == 1, "unexpected Notes web declaration")
        component = components[0]
        bindings = component.get("bindings")
        expected_bindings = {
            "APP_MARKER": ("config", "marker", config_id, "1"),
            "APP_WRITE_TOKEN": ("secret", "write_token", secret_id, "1"),
            "DATABASE_URL": ("database", "dsn", source, database_version),
            "DATABASE_CA": ("database", "ca", source, database_version),
        }
        require(component.get("image") == image and component.get("kind") == "web"
                and component.get("componentId") == "app" and component.get("replicas") == 1
                and component.get("containerPort") == 8080 and component.get("readinessProbe") == {"port": 8080, "path": "/readyz"}
                and isinstance(bindings, list) and len(bindings) == len(expected_bindings)
                and {entry["envName"]: (entry["kind"], entry["key"], entry["ref"]["id"], entry["ref"]["version"])
                     for entry in bindings} == expected_bindings, "Notes renderer changed its image, route or versioned bindings")
        self.apply_notes(console, address, "application", "2", "--if-revision", "1")
        initial_url = self.verify_notes_route(console, address, "2", image, markers[0])
        uid = self.service_account_uid(account, app)
        self.verify_database_controller(address, "2", database_grant, uid)

        console.put_notes_token(token)
        del token
        note_ref = self.check_notes_record(console, env, "2", initial_url, "--notes-token-file", "notes-token", marker=markers[0])
        self.check_notes_record(console, env, "2", initial_url, "--note-ref", note_ref, marker=markers[0])
        initial_digest = self.history_digest(console, env, "2", image)
        backend_uids = self.managed_https_backend_uids(address, 8080)

        self.update_notes_marker(console, address, config_id, markers[1])
        self.phase("export the complete current Notes declaration")
        self.ensure_sign_in(console, self.session_portals)
        console.command("spec", "export", env_ref)
        export = console.reply_body(timeout=75)
        guidance = (f"Iori declaration {env_ref} revision 2.\n"
                    "Use --if-revision 2 when applying edits to this declaration.\n").encode()
        require(export.endswith(guidance), "Notes export did not confirm revision 2")
        edited = console_json_object(export.removesuffix(guidance))
        require(edited == declaration, "exported Notes declaration differs from the applied application stage")
        marker_binding, = (entry for entry in edited["components"][0]["bindings"] if entry["envName"] == "APP_MARKER")
        marker_binding["ref"]["version"] = "2"
        console.put("notes-update.json", edited)
        self.apply_notes(console, address, "update", "3", "--if-revision", "2")
        updated_url = self.verify_notes_route(console, address, "3", image, markers[1],
                                              previous=markers[0], backend_uids=backend_uids)
        self.check_notes_record(console, env, "3", updated_url, "--note-ref", note_ref, marker=markers[1])
        updated_digest = self.history_digest(console, env, "3", image)
        require(updated_digest != initial_digest, "updating the Notes marker left the declaration digest unchanged")

        rolled_back = self.write_revision(console, "restore the first Notes application declaration",
                                          "rollback", "--env", env, "--to", "2",
                                          intent="notes-rollback.intent.json", timeout=110)
        self.verify_replace_receipt(rolled_back, address, "4", "saved")
        restored_url = self.verify_notes_route(console, address, "4", image, markers[0],
                                               previous=markers[1], backend_uids=backend_uids)
        self.check_notes_record(console, env, "4", restored_url, "--note-ref", note_ref, marker=markers[0])
        require(self.history_digest(console, env, "4", image) == initial_digest,
                "Notes rollback did not restore the first application digest")
        require(self.service_account_uid(account, app) == uid, "Notes changed the enrolled workload ServiceAccount")
        self.verify_database_controller(address, "4", database_grant, uid)
        self.verify_notes_observation(console, address, "4")

    def render_notes(self, console, env_ref, stage, *options, image, expected_apply):
        self.phase("render the Notes " + stage + " declaration")
        self.ensure_sign_in(console, self.session_portals)
        image_flags = ("--image", image) if self.notes_source else ()
        console.command("spec", "render", "notes", env_ref, "--stage", stage, *image_flags, *options, "-o", "json")
        raw, separator, guidance = console.reply_body(timeout=75).rpartition(b"\n}\n")
        filename = f"notes-{stage}.json"
        hint = f"apply {env_ref} -f FILE {expected_apply}".encode()
        pending_apply = [line for line in guidance.splitlines() if re.match(rb"\s*(?:iori\s+)?apply(?:\s|$)", line)]
        require(separator and pending_apply == [hint],
                "Notes renderer did not report the expected target and apply precondition")
        declaration = console_json_object(raw + b"\n}")
        console.put(filename, declaration)
        return declaration

    def apply_notes(self, console, address, stage, revision, *conditions):
        applied = self.write_revision(console, "apply the Notes " + stage + " declaration",
                                      "apply", "env/" + address["environmentId"], "-f", f"notes-{stage}.json",
                                      *conditions, intent=f"notes-{stage}.intent.json", timeout=110)
        self.verify_replace_receipt(applied, address, revision, "saved")

    def wait_notes_assignment(self, console, address):
        deadline = time.monotonic() + 180
        message = "the initial Notes controller assignment did not become active"
        while True:
            assignment = self.command(
                console, "check the exact Notes controller assignment", "get", "assignment",
                "--env", "env/" + address["environmentId"], "-o", "json", notices=None,
                timeout=min(45, seconds_left(deadline, message)),
            )
            state = assignment.get("state")
            require(assignment.get("address") == address and assignment.get("lastGeneration") == "1"
                    and assignment.get("planState") == "usable" and state in {"active", "pending_barrier"},
                    "Notes controller assignment changed its target, generation or plan")
            current, other = ("active", "pending") if state == "active" else ("pending", "active")
            entry = assignment.get(current)
            require(assignment.get(other) is None and isinstance(entry, dict)
                    and entry.get("controllerSubjectId") == KIND_CONTROLLER
                    and entry.get("generation") == "1", "Notes was assigned to an unexpected controller")
            if state == "active":
                require(verified_instant(entry.get("requestedAt")) <= verified_instant(entry.get("activatedAt")),
                        "invalid Notes assignment activation time")
                return entry["controllerSubjectId"]
            time.sleep(min(3, seconds_left(deadline, message)))

    def notes_grant(self, console, address, kind, item_id):
        selector = POSTGRES_ORDER["id"] if kind == "database" else f"{kind}/{item_id}"
        target = ("--app", "app/" + address["applicationId"], "--env", "env/" + address["environmentId"],
                  "--" + kind, selector)
        grant = self.command(console, "grant the Notes workload access to " + kind, "workload", "grant", *target)
        identity = {key: value for key, value in grant.items() if key != "databaseVersion"}
        check_catalog_grant(identity, address, kind, item_id, "ACTIVE")
        require(catalog_id(grant.get("operationId"), TEAM_OPERATION_ID), "invalid Notes workload grant operation")
        if kind == "database":
            require(catalog_id(grant.get("databaseVersion"), r"initial-[1-9][0-9]{0,18}"),
                    "the Notes database registration version was not issued")
        checked = self.command(console, "read back the exact Notes " + kind + " binding", "workload", "get", *target)
        require(checked == {key: value for key, value in grant.items() if key != "operationId"},
                "Notes workload binding identity or registration version changed")
        return grant

    def run_notes_migration(self, console, address, job, image, source, version, controller):
        job_env, db_env = job["environmentId"], address["environmentId"]
        require(job_env != db_env, "the Notes migration must use a separate environment")
        job_ref = "env/" + job_env
        run_key = "notes-schema-001"
        declaration = self.render_notes(console, job_ref, "migration", "--database-env", "env/" + db_env,
                                        image=image, expected_apply="--if-empty")
        require(declaration == {"schemaVersion": "1", "components": [{
            "componentId": "migrate", "kind": "job", "image": image, "runKey": run_key,
            "args": {"values": ["migrate"]},
            "databaseMigration": {"environmentId": db_env, "requestId": POSTGRES_ORDER["id"], "registeredVersion": version},
        }]}, "rendered migration does not target the exact Notes image and database registration")
        self.apply_notes(console, job, "migration", "1", "--if-empty")
        account, project, app = (address[key] for key in ("accountId", "projectId", "applicationId"))
        self.assign_initial_environment(console, account, project, app, job_env, intent=SECOND_ASSIGNMENT_INTENT,
                                        expected_revision="1")
        require(self.wait_notes_assignment(console, job) == controller, "Notes source and Job use different controllers")
        snapshot = self.command(console, "read the exact saved migration declaration",
                                "spec", "show", "--env", job_env, "--revision", "1")
        digest = snapshot.get("specDigest")
        require(snapshot.get("revision") == "1" and snapshot.get("spec") == declaration
                and catalog_id(digest, r"sha256:[0-9a-f]{64}"), "saved Notes migration differs from the rendered declaration")

        preview = self.command(console, "review the authorized Notes database migration",
                               "database", "migration", "preview", "--env", job_ref, "-o", "json", notices=None)
        target = preview.get("targetDigest")
        image_digest = image.rsplit("@", 1)[1]
        require(catalog_id(target, r"sha256:[0-9a-f]{64}") and preview == {
            "environmentId": job_env, "componentId": "migrate", "runKey": run_key, "revision": "1",
            "specDigest": digest, "imageDigest": image_digest, "databaseEnvironmentId": db_env,
            "requestId": POSTGRES_ORDER["id"], "sourceId": source, "registeredVersion": version, "targetDigest": target,
        }, "migration preview changed the Job revision, image or registered database target")

        decision = str(uuid4())
        notice = re.compile(re.escape(f"Migration decision ID {decision} for {job_ref} and target {target}".encode()))
        approval = self.command(console, "approve the exact Notes migration target as its owner",
                                "database", "migration", "approve", "--env", job_ref, "--target-digest", target,
                                "--decision-id", decision, "-o", "json", timeout=135, notices=notice)
        require(set(approval) == {"environmentId", "targetDigest", "decisionId", "issuedAt", "expiresAt"}
                and approval["environmentId"] == job_env and approval["targetDigest"] == target
                and approval["decisionId"] == decision, "migration approval receipt changed the decision or target")
        issued = verified_instant(approval["issuedAt"])
        require(issued <= datetime.now(timezone.utc) < verified_instant(approval["expiresAt"]),
                "Notes migration approval was not current")

        status = self.observe(console, job_env, "1")
        require(status.get("address") == job, "migration status changed the Job environment")
        for field in ("lastObservation", "lastVerified"):
            evidence = status.get(field, {})
            components = evidence.get("components")
            require(evidence.get("assignmentGeneration") == "1" and evidence.get("specRevision") == "1"
                    and evidence.get("readyComponents") == ["migrate"] and isinstance(components, list)
                    and len(components) == 1, "migration status did not confirm the exact Job revision")
            component = components[0]
            images = component.get("observedImages")
            require(component.get("componentId") == "migrate" and component.get("kind") == "job"
                    and component.get("state") == "succeeded" and component.get("runKey") == run_key
                    and component.get("expectedImageDigest") == image_digest
                    and isinstance(images, list) and len(images) == 1 and isinstance(images[0], dict)
                    and images[0].get("imageDigest") == image_digest
                    and catalog_id(images[0].get("runtimeImageDigest"), r"sha256:[0-9a-f]{64}")
                    and issued <= verified_instant(component.get("jobCompletedAt")) <= verified_instant(evidence.get("observedAt")),
                    "migration status did not prove the Notes Job succeeded after approval")

        self.verify_notes_migration_logs(console, job_env, db_env, issued,
                                         verified_instant(status["lastVerified"]["observedAt"]))

    def verify_notes_migration_logs(self, console, job_env, db_env, issued, observed):
        start, end, limit = int(issued.timestamp()), int(observed.timestamp()) + 1, 100
        require(0 < start < end <= start + 900, "invalid Notes migration log window")
        window = ("--start", str(start), "--end", str(end), "--limit", str(limit), "-o", "json")
        deadline = time.monotonic() + 210
        message = "timed out checking the Notes migration application logs"

        def read(env):
            self.ensure_sign_in(console, self.session_portals, deadline=deadline)
            console.command("logs", "env/" + env, "--source", "app", *window,
                            timeout=min(15, seconds_left(deadline, message)))
            reply = console.reply(timeout=min(45, seconds_left(deadline, message)), notices=None)
            require(isinstance(reply, dict) and set(reply) == {"start", "end", "limit", "events"}
                    and all(type(reply[key]) is int for key in ("start", "end", "limit"))
                    and (reply["start"], reply["end"], reply["limit"]) == (start, end, limit)
                    and isinstance(reply["events"], list) and len(reply["events"]) <= limit,
                    "invalid Notes application log page")
            for event in reply["events"]:
                require(isinstance(event, dict) and set(event) == {"podName", "container", "stream", "timestamp", "message"}
                        and isinstance(event["podName"], str) and event["podName"]
                        and event["container"] == "app" and event["stream"] in ("stdout", "stderr")
                        and isinstance(event["message"], str), "invalid Notes application log event")
                require(start <= verified_instant(event["timestamp"]).timestamp() < end,
                        "Notes application log outside the requested window")
            return reply["events"]

        self.phase("read the Notes migration commit marker through Iori application logs")
        # The CLI and API reject an exclusive end in the future. Include the
        # second of the terminal observation even when status returned at once.
        while (remaining := end - time.time()) > 0:
            time.sleep(min(remaining, seconds_left(deadline, message)))
        while not any(event["podName"].startswith("iori-job-") and event["stream"] == "stderr"
                      and verified_instant(event["timestamp"]) >= issued and NOTES_MIGRATION_LOG.fullmatch(event["message"])
                      for event in read(job_env)):
            time.sleep(min(5, seconds_left(deadline, message)))

        self.phase("verify application log isolation between the Notes and migration environments")
        other = read(db_env)
        require(all(NOTES_MIGRATION_MARKER not in event["message"] for event in other),
                "the Notes migration marker appeared in the application environment")
        require(len(other) < limit, "the Notes application log page reached its limit before isolation could be verified")

    def create_notes_item(self, console, address, kind, name, key, value):
        filename = name + "-v1.json"
        console.put(filename, {key: value})
        creation = self.command(console, "create private version 1 of the Notes " + kind,
                                kind, "create", "--env", address["environmentId"], "--name", name,
                                "--values-file", filename, "--intent-file", name + "-v1.intent.json",
                                timeout=VAULT_MUTATION_TIMEOUT, notices=VAULT_MUTATION_NOTICE)
        operation = catalog_operation(creation, "VaultItemMutationReceipt")
        receipt = operation["response"]
        item = receipt.get("item", {})
        item_id = item.get("id")
        require(catalog_id(item_id, ("icf-" if kind == "config" else "ise-") + r"[0-9a-hjkmnp-tv-z]{17}")
                and receipt.get("result") == "created", "Notes catalog item creation was not confirmed")
        check_catalog_item(item, address, kind, key, item_id, "1", "pending", name=name)
        confirmed = self.retry_catalog_command(console, "confirm registration of the Notes " + kind,
                                               kind, "confirm-registration", "--operation", operation["id"])
        registered = catalog_operation(confirmed, "VaultItemRegistrationReceipt")["response"]
        require(registered.get("address") == address and registered.get("kind") == kind
                and registered.get("itemId") == item_id and registered.get("createOperationId") == operation["id"],
                "Notes catalog confirmation changed the resource scope or operation")
        return item_id

    def update_notes_marker(self, console, address, config_id, marker):
        console.put("notes-config-v2.json", {"marker": marker})
        updated = self.command(console, "save version 2 of the Notes Config marker",
                               "config", "update", "--config", config_id, "--expected-version", "1",
                               "--values-file", "notes-config-v2.json", "--intent-file", "notes-config-v2.intent.json",
                               timeout=VAULT_MUTATION_TIMEOUT, notices=VAULT_MUTATION_NOTICE)
        receipt = catalog_operation(updated, "VaultItemMutationReceipt")["response"]
        require(receipt.get("result") == "updated", "Notes Config update was not committed")
        check_catalog_item(receipt.get("item"), address, "config", "marker", config_id, "2", "registered",
                           name="notes-config")

    def verify_notes_route(self, console, address, revision, image, marker, *, previous=None, backend_uids=None):
        status = self.observe(console, address["environmentId"], revision)
        require(status.get("address") == address, "Notes web status changed its environment")
        pod = self.current_web_target(address["accountId"], address["applicationId"], address["environmentId"],
                                      revision, image, 8080)
        # The HTTPS readiness body proves the mounted Config value. The CLI
        # reports only the validated URL and status, so read this body without any bearer.
        def ready_body(value):
            return (json.dumps({"marker": value, "status": "ready"}, separators=(",", ":")) + "\n").encode()
        return self.verify_managed_https(console, address, revision, ready_body(marker), pod,
                                         backend_uids=backend_uids, path="/readyz", component="app",
                                         previous_marker=ready_body(previous) if previous else b"")

    def check_notes_record(self, console, env, revision, url, flag, value, *, marker):
        require(marker in ("notes-v1", "notes-v2"), "unexpected public Notes marker")
        require((flag, value) == ("--notes-token-file", "notes-token") or
                (flag == "--note-ref" and catalog_id(value, r"[A-Z2-7]{26,80}@sha256:[0-9a-f]{64}")),
                "invalid Notes check, expected a private token file or an exact note reference")
        checked = self.command(console, "confirm a Notes record through the ready HTTPS route",
                               "web", "check", "--env", env, "--component", "app", "--expect-marker", marker, flag, value)
        reference, note_id = checked.get("noteRef"), checked.get("noteId")
        require(catalog_id(note_id, r"[A-Z2-7]{26,80}")
                and catalog_id(reference, re.escape(note_id) + r"@sha256:[0-9a-f]{64}")
                and (flag != "--note-ref" or reference == value)
                and checked.get("markerMatched") is True
                and checked == {"url": url, "revision": revision, "httpStatus": 200, "markerMatched": True,
                                "noteId": note_id, "noteRef": reference},
                "Notes record identity, digest or serving revision changed")
        return reference

    def verify_notes_observation(self, console, address, revision):
        env = address["environmentId"]
        observed = self.command(console, "describe the current Notes observability",
                                "describe", "env/" + env, "--observability", "--since", "5m", "-o", "json",
                                timeout=100, notices=None)
        environment = observed.get("environment", {})
        report = observed.get("observability", {})
        require(environment.get("id") == env and environment.get("registration") == "confirmed"
                and all(environment.get(key) == address[key] for key in ("accountId", "projectId", "applicationId"))
                and (observed.get("revision"), observed.get("desiredRevision"), observed.get("state"),
                     observed.get("result")) == (revision, revision, "ready", "ready")
                and report.get("state") == "collected", "Notes observability changed the authorized scope or revision")
        sources = {item["source"]: item["state"] for item in report["sources"]}
        require(sources.get("ingress logs") in {"available", "empty", "limit_reached"}
                and all(sources.get(source) in {"available", "empty"} for source in ("request-rate", "http-5xx-rate")),
                "an installed Notes observation source is unavailable")
        db_logs = self.command(console, "read the ordered Notes PostgreSQL logs",
                               "logs", "env/" + env, "--source", "db", "--database", POSTGRES_ORDER["id"],
                               "--since", "5m", "--limit", "20", "-o", "json", notices=None)
        require(set(db_logs) == {"start", "end", "limit", "events"} and type(db_logs["start"]) is int
                and type(db_logs["end"]) is int and db_logs["end"] - db_logs["start"] == 300
                and db_logs["limit"] == 20 and isinstance(db_logs["events"], list) and len(db_logs["events"]) <= 20,
                "Notes PostgreSQL logs did not report the requested scoped window")
        self.verify_live_database_metrics(console, address, revision)

    def import_notes(self, console, address):
        app = address["applicationId"]
        account = address["accountId"]
        if self.notes_source:
            source = ("--source", self.notes_source)
            digest = self.notes_source.rsplit("@", 1)[-1]
            phase = "publish an independently built Notes image through the user import API"
        else:
            source = ("--example", "notes")
            digest = self.notes_digest
            phase = "publish the packaged Notes example through the user import API"
        imported = self.command(console, phase, "image", "import", "--app", "app/" + app, *source, timeout=265)
        expected = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{digest}"
        require(imported.get("image") == expected, "published Notes image differs from the source or application")
        return expected

    def promote(self, console, account, app, source, destination, image, revision):
        digest = self.history_digest(console, source, revision, image)
        status = self.command(console, "verify ready status with watch", "status", "--env", source,
                              "--revision", revision, "--watch", "--timeout", "90s", timeout=105,
                              notices=re.compile(rb"Revision [0-9]+ is [a-z_]+"))
        require(status["result"] == "ready" and status["revision"] == revision and
                status["address"]["environmentId"] == source, "watch did not report the source revision")
        console.put("target.yaml", worker_spec(image))
        target = self.write_revision(console, "promote the ready worker", "promote", "--from-env", source,
                                     "--revision", revision, "--env", destination, "--spec", "target.yaml",
                                     intent="promote.intent.json", timeout=160)["revision"]
        self.observe(console, destination, target)
        require(self.history_digest(console, destination, target, image) == digest, "promoted content differs")
        self.observe(console, source, revision)
        for name in (source, destination):
            deployment = self.read_kube("-n", account, "get", "deployment", name)
            spec = deployment["spec"]["template"]["spec"]
            require(deployment["status"].get("availableReplicas") == 1 and spec["serviceAccountName"] == app
                    and any(c["image"] == image for c in spec["containers"]), "promoted workload is unavailable")
        self.phase("verified two ready deployments with matching content and unchanged source")

    def observe(self, console, env, revision, *, target="ready"):
        require(target in ("ready", "suspended"), "invalid worker status target")
        self.phase("observe the desired worker revision")
        started = time.monotonic()
        deadline = started + 8 * 60
        message = f"worker revision did not become {target} within eight minutes"

        def record(state):
            # Only validated states and local elapsed time. Never log response bodies or identities.
            print("TIMING revision_status", state, "elapsed_ms", int((time.monotonic() - started) * 1000), flush=True)

        unavailable = 0
        previous_state = None
        while True:
            self.ensure_sign_in(console, PORTALS[:1], deadline=deadline)
            console.command("status", "--env", env, "--revision", revision,
                            timeout=min(15, seconds_left(deadline, message)))
            try:
                status = console.reply(timeout=min(30, seconds_left(deadline, message)), status_read=True)
            except StatusUnavailable:
                unavailable += 1
                require(unavailable <= 5, "worker status read remained unavailable after five retries")
                if unavailable == 1:
                    print("CHECK retry a temporarily unavailable worker status read", flush=True)
            else:
                unavailable = 0
                address = status.get("address")
                require(isinstance(address, dict) and address.get("environmentId") == env
                        and status.get("revision") == revision and "error" not in status and "operation" not in status,
                        "worker status refers to a different revision or has an invalid response shape")
                result, state = status.get("result"), status.get("state")
                require(isinstance(result, str) and isinstance(state, str), "invalid worker revision status")
                if result == "attempt_failed" and state in {"stale", "needs_intervention"}:
                    raise AcceptanceFailure("worker revision reported a terminal failure")
                if result == "superseded" and state == "superseded":
                    raise AcceptanceFailure("worker revision was superseded")
                require(status.get("desiredRevision") == revision, "worker status refers to a different desired revision")
                if (result, state) == (target, target):
                    require(status.get("currentAssignmentGeneration") == "1",
                            "confirmed status refers to a different revision or assignment")
                    seconds_left(deadline, message)
                    record(target)
                    return status
                require(result == "wait" and state in WAITING_STATES, "unexpected worker revision status")
                if state != previous_state:
                    print("CHECK worker revision state", state, flush=True)
                    record(state)
                    previous_state = state
            time.sleep(min(5, seconds_left(deadline, message)))

    def item(self, console, env, kind, key, old_size, new_size, *, catalog_address=None):
        self.phase("stage private " + kind + " input")
        console.put(kind + "-v1.json", {key: secrets.token_hex(old_size // 2)})
        creation = self.command(
            console, "create the " + kind + " in OpenBao", kind, "create", "--env", env, "--name", "smoke-" + kind,
            "--values-file", kind + "-v1.json", "--intent-file", kind + "-v1.intent.json",
            timeout=VAULT_MUTATION_TIMEOUT, notices=VAULT_MUTATION_NOTICE,
        )
        created = (catalog_operation(creation, "VaultItemMutationReceipt")
                   if catalog_address is not None else creation["operation"])
        item = created["response"].get("item")
        require(isinstance(item, dict), "unexpected creation receipt")
        item_id = item.get("id")
        prefix = "ise-" if kind == "secret" else "icf-"
        require(catalog_id(item_id, prefix + r"[a-z0-9]{17}"), "unexpected catalog item identity")
        if catalog_address is not None:
            check_catalog_item(item, catalog_address, kind, key, item_id, "1", "pending")
            require(created["response"].get("result") == "created", "catalog creation was not committed")
        else:
            require(item["kind"] == kind and item["version"] == "1" and item["keys"] == [key]
                    and item["registration"] == "pending" and "values" not in item, "unexpected creation receipt")
        confirm = self.retry_catalog_command if catalog_address is not None else self.command
        confirmation = confirm(console, "register the " + kind + " in Kaname", kind, "confirm-registration",
                               "--operation", created["id"])
        registered = (catalog_operation(confirmation, "VaultItemRegistrationReceipt")["response"]
                      if catalog_address is not None else confirmation["operation"]["response"])
        require(registered.get("itemId") == item_id and registered.get("createOperationId") == created["id"]
                and registered.get("kind") == kind, "unexpected registration receipt")
        if catalog_address is not None:
            require(registered.get("address") == catalog_address, "catalog registration changed scope")
        # The catalog user has already closed the original reservation
        # workspace. Verify the current enrollment by immutable App ID.
        selector = (("--app", catalog_address["applicationId"]) if catalog_address is not None
                    else ("--app-intent", "first.intent.json"))
        target = (*selector, "--env", env, "--" + kind, item_id)
        grant = self.command(console, "grant the " + kind + " to the enrolled workload", "workload", "grant", *target)
        if catalog_address is not None:
            check_catalog_grant(grant, catalog_address, kind, item_id, "ACTIVE")
        else:
            require(grant["environmentId"] == env and grant["roleId"] == WORKLOAD_USE_ROLE and grant["status"] == "ACTIVE"
                    and grant["target"]["id"] == item_id, "unexpected workload grant")
        checked = self.command(console, "verify the exact " + kind + " grant", "workload", "grant", *target,
                               "--binding", grant["bindingId"])
        if catalog_address is not None:
            check_catalog_grant(checked, catalog_address, kind, item_id, "ACTIVE")
        require(checked["bindingId"] == grant["bindingId"] and checked["serviceAccountId"] == grant["serviceAccountId"],
                "workload grant read-back differs")
        self.phase("stage version 2 of the " + kind)
        console.put(kind + "-v2.json", {key: secrets.token_hex(new_size // 2)})
        update = self.command(
            console, "advance the " + kind + " to version 2", kind, "update", "--" + kind, item_id,
            "--expected-version", "1", "--values-file", kind + "-v2.json", "--intent-file", kind + "-v2.intent.json",
            timeout=VAULT_MUTATION_TIMEOUT, notices=VAULT_MUTATION_NOTICE,
        )
        updated = (catalog_operation(update, "VaultItemMutationReceipt")
                   if catalog_address is not None else update["operation"])
        updated_item = updated["response"].get("item")
        if catalog_address is not None:
            check_catalog_item(updated_item, catalog_address, kind, key, item_id, "2", "registered")
            require(updated["response"].get("result") == "updated", "catalog update was not committed")
        else:
            require(isinstance(updated_item, dict) and updated_item["id"] == item_id and updated_item["version"] == "2"
                    and updated_item["registration"] == "registered" and updated_item["keys"] == [key]
                    and "values" not in updated_item, "unexpected item update receipt")
        binding = {"kind": kind, "envName": "SMOKE_" + kind.upper(), "ref": {"id": item_id, "version": "1"}, "key": key}
        return binding, target, grant, (created["id"], updated.get("id"))

    def catalog_trial(self, console, address):
        env = address["environmentId"]
        expected_audit = set()
        grants = []
        for kind, key, old_size, new_size in (("secret", "token", 32, 48), ("config", "marker", 8, 12)):
            binding, target, grant, (created, updated) = self.item(
                console, env, kind, key, old_size, new_size, catalog_address=address,
            )
            grants.append(grant)
            item_id = binding["ref"]["id"]
            scope, collection = ("--" + kind, item_id), kind + "s"
            page = self.read_catalog_metadata(console, "list the registered " + kind, kind, "list", "--env", env)
            rows = page.get(collection)
            require(set(page) == {collection} and isinstance(rows, list) and len(rows) == 1,
                    "unexpected catalog list page")
            check_catalog_item(rows[0], address, kind, key, item_id, "2", "registered")
            metadata = self.read_catalog_metadata(console, "get " + kind + " metadata", kind, "get", *scope)
            if kind == "config":
                require(set(metadata) == {"config"}, "invalid catalog metadata reply")
                metadata = metadata["config"]
            check_catalog_item(metadata, address, kind, key, item_id, "2", "registered")
            require(rows[0] == metadata, "catalog list and metadata differ")
            if kind == "secret":
                read_args = (kind, "read", *scope, "--version", "1")
                read_version, read_action = "1", "ReadSecretValue"
            else:
                read_args = (kind, "get", *scope, "--include-values")
                read_version, read_action = "2", "ReadConfigValues"
            # The attached CLI reports metadata only after saving a protected file.
            read = self.retry_catalog_command(console, "read the " + kind + " into a private session file",
                                              *read_args, "--out-file", kind + "-private.json")
            require(set(read) == {kind}, "invalid catalog values-read reply")
            check_catalog_item(read[kind], address, kind, key, item_id, read_version, "registered")
            revoked = self.command(console, "revoke the exact " + kind + " grant", "workload", "revoke",
                                   *target, "--binding", grant["bindingId"])
            check_catalog_grant(revoked, address, kind, item_id, "REVOKED")
            require(revoked["bindingId"] == grant["bindingId"] and revoked["serviceAccountId"] == grant["serviceAccountId"],
                    "catalog revocation did not match the active grant")
            intent = kind + "-delete.intent.json"
            deleted = catalog_operation(self.retry_catalog_command(
                console, "delete the synthetic " + kind, kind, "delete", *scope, "--expected-version", "2",
                "--intent-file", intent, delete_intent=intent,
            ), "VaultItemMutationReceipt")
            receipt = deleted["response"]
            require(receipt.get("result") == "deleted", "catalog deletion was not committed")
            check_catalog_item(receipt.get("item"), address, kind, key, item_id, "2", "registered", deleted=True)
            empty = self.read_catalog_metadata(console, "verify the empty " + kind + " catalog", kind, "list", "--env", env)
            require(empty == {collection: []}, "catalog contains entries or a cursor after deletion")
            expected_audit.update({
                ("Create" + kind.title(), "created", created), ("Update" + kind.title(), "updated", updated),
                (read_action, "read", None), ("Delete" + kind.title(), "deleted", deleted["id"]),
            })
        require(grants[0]["serviceAccountId"] == grants[1]["serviceAccountId"]
                and grants[0]["bindingId"] != grants[1]["bindingId"], "expected two grants for one enrolled workload")
        self.verify_catalog_audit(console, address, expected_audit)

    def verify_catalog_audit(self, console, address, expected):
        page = self.command(console, "check the catalog audit events", "audit", "list", "--env",
                            address["environmentId"], "--page-size", "100")
        events = page.get("auditEvents")
        require(set(page) == {"auditEvents"} and isinstance(events, list) and 0 < len(events) <= 100,
                "invalid catalog audit page")
        seen, actual = set(), set()
        for event in events:
            require(isinstance(event, dict) and set(event) <= CATALOG_AUDIT_FIELDS and event.get("address") == address,
                    "invalid catalog audit event or scope")
            event_id, action, outcome = (event.get(field) for field in ("eventId", "action", "outcome"))
            operation = event.get("operationId")
            require(all(isinstance(value, str) and value for value in (event_id, action, outcome))
                    and event_id not in seen and ("operationId" not in event or catalog_id(operation, CATALOG_OPERATION_ID))
                    and action not in {"ReplaceSpec", "ReportStatus"} and "revision" not in event,
                    "invalid catalog audit event")
            seen.add(event_id)
            actual.add((action, outcome, operation))
        require(expected <= actual, "catalog audit did not record the exact mutations and values reads")
        self.phase("verified catalog mutations and values reads in the audit trail")

    def revocation_trial(self, console, address, image, first):
        account, app, env = (address[key] for key in ("accountId", "applicationId", "environmentId"))
        self.verify_delivery(account, app, env, first, image, bound=False)
        self.phase("pin the active Kubernetes ServiceAccount")
        uid = self.service_account_uid(account, app)
        self.verify_replay_ready(console, address, first, "verify the exact ready baseline and assignment")
        bindings, grants = [], {}
        for kind, key, old_size, new_size in (("secret", "token", 32, 48), ("config", "marker", 8, 12)):
            binding, target, grant, _ = self.item(console, env, kind, key, old_size, new_size)
            check_catalog_grant(grant, address, kind, binding["ref"]["id"], "ACTIVE")
            require(binding["ref"]["version"] == "1", "the baseline did not pin version 1")
            bindings.append(binding)
            grants[kind] = target, grant
        secret_grant, config_grant = grants["secret"][1], grants["config"][1]
        require(secret_grant["serviceAccountId"] == config_grant["serviceAccountId"]
                and secret_grant["bindingId"] != config_grant["bindingId"],
                "expected two distinct grants for one enrolled workload ServiceAccount")

        revision = first

        def rollback(failed):
            result = self.write_revision(console, "roll back the synthetic worker to the unbound declaration", "rollback",
                                         "--env", env, "--to", first, intent="revocation-clean.intent.json", timeout=105)
            clean = result["revision"]
            already_unbound = failed and revision == clean == first
            if already_unbound:
                self.verify_replace_receipt(result, address, first, "already_current")
                self.verify_replay_ready(console, address, first, "confirm the original unbound revision is still ready")
            else:
                require(int(clean) > int(revision), "the unbound rollback did not create a new revision")
                self.verify_replace_receipt(result, address, clean, "saved")
                self.observe(console, env, clean)
            self.verify_delivery(account, app, env, clean, image, bound=False)
            require(self.service_account_uid(account, app) == uid, "the clean rollback replaced the ServiceAccount")
            if already_unbound:
                print("RECOVERY original unbound revision still ready on the original ServiceAccount", flush=True)
            else:
                print("RECOVERY unbound rollback ready on the original ServiceAccount", flush=True)

        with self.checked_cleanup(rollback):
            baseline = worker_spec(image, bindings=bindings)
            revision = self.commit_revocation_spec(console, address, baseline, first, "revocation-baseline")
            self.read_revocation_spec(console, address, revision, baseline)
            self.observe(console, env, revision)
            pods = self.verify_delivery(account, app, env, revision, image)
            require(self.service_account_uid(account, app) == uid, "bound baseline replaced the ServiceAccount")
            for kind, other, replicas in (("secret", "config", 2), ("config", "secret", 1)):
                spec = worker_spec(image, bindings=bindings, replicas=replicas)
                revision, pods = self.revoke_workload_and_recover(
                    console, address, spec, grants, kind, other, revision, pods, uid)

    @contextmanager
    def checked_cleanup(self, recover):
        failed = False
        try:
            yield
        except BaseException:
            failed = True
            raise
        finally:
            previous_stage = self.stage
            try:
                recover(failed)
            except Exception as error:
                if not failed:
                    raise
                reason = str(error) if isinstance(error, AcceptanceFailure) else type(error).__name__
                print("RECOVERY FAILED", self.stage, reason, file=sys.stderr, flush=True)
            self.stage = previous_stage

    def commit_revocation_spec(self, console, address, spec, previous, name):
        self.phase("stage the worker declaration for " + name)
        path = name + ".yaml"
        console.put(path, spec)
        result = self.write_revision(console, "commit the worker declaration for " + name, "deploy", "--env",
                                     address["environmentId"], "--spec", path, intent=name + ".intent.json", timeout=110)
        revision = result["revision"]
        require(int(revision) == int(previous) + 1, "worker deployment did not commit the next revision")
        self.verify_replace_receipt(result, address, revision, "saved")
        return revision

    def read_revocation_spec(self, console, address, revision, spec):
        snap = self.command(console, "read the committed declaration and pinned references", "spec", "show",
                            "--env", address["environmentId"], "--revision", revision)
        components = snap["spec"]["components"]
        digest = snap.get("specDigest")
        expected, = spec["components"]
        require(snap.get("revision") == revision and isinstance(digest, str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and len(components) == 1,
                "the committed declaration has an unexpected revision, digest or component count")
        actual, = components
        require(all(actual.get(key) == expected[key] for key in ("componentId", "kind", "image", "replicas"))
                and sorted(actual["bindings"], key=lambda binding: binding["kind"])
                == sorted(expected["bindings"], key=lambda binding: binding["kind"]),
                "the saved worker declaration differs from the candidate or its pinned references")
        return digest

    def revoke_workload_and_recover(self, console, address, spec, grants, kind, other, previous, previous_pods, uid):
        account, app, env = (address[key] for key in ("accountId", "applicationId", "environmentId"))
        component, = spec["components"]
        reference, = (binding["ref"] for binding in component["bindings"] if binding["kind"] == kind)
        target, original = grants[kind]
        self.verify_existing_grant(console, kind, target, original)
        self.verify_existing_grant(console, other, *grants[other])
        revoked = False

        def confirm_revocation(phase):
            receipt = self.command(console, phase, "workload", "revoke", *target, "--binding", original["bindingId"])
            check_catalog_grant(receipt, address, kind, reference["id"], "REVOKED")
            require(all(receipt.get(field) == original[field] for field in WORKLOAD_GRANT_IDENTITY_FIELDS),
                    "revocation did not confirm the exact grant")

        def restore(_failed):
            if not revoked:
                try:
                    self.verify_existing_grant(console, kind, target, original,
                                               phase="read the exact " + kind + " grant after the unconfirmed revocation")
                except WorkloadGrantRevoked:
                    # The exact binding is already revoked. The same command now only reads it and clears the saved ticket.
                    confirm_revocation("complete the confirmed " + kind + " revocation in this console")
                else:
                    return
            restored = self.command(console, "restore the exact " + kind + " use grant on the enrolled identity",
                                    "workload", "grant", *target)
            check_catalog_grant(restored, address, kind, reference["id"], "ACTIVE")
            require(all(restored[field] == original[field] for field in WORKLOAD_GRANT_IDENTITY_FIELDS
                        if field != "bindingId"), "restoration changed the grant subject, target, or scope")
            require(restored["bindingId"] != original["bindingId"], "restoration reused the revoked grant ID")
            grants[kind] = target, restored
            self.verify_existing_grant(console, kind, target, restored)
            self.verify_existing_grant(console, other, *grants[other])
            self.verify_revoked_grant(console, kind, target, original)

        with self.checked_cleanup(restore):
            confirm_revocation("revoke only the " + kind + " grant")
            revoked = True
            self.verify_revoked_grant(console, kind, target, original)
            self.verify_existing_grant(console, other, *grants[other])
            require(self.service_account_uid(account, app) == uid, "revocation replaced the ServiceAccount")
            started = datetime.now(timezone.utc)
            revision = self.commit_revocation_spec(console, address, spec, previous, "revoked-" + kind)
            digest = self.read_revocation_spec(console, address, revision, spec)
            decision_ref = workload_use_denial_ref(address, revision, uid, "service_account:" + original["serviceAccountId"],
                                                   kind, reference)
            seen = self.observe_revoked_revision(console, address, revision, previous_pods, decision_ref, started)
            self.verify_revoked_grant(console, kind, target, original)
            self.verify_existing_grant(console, other, *grants[other])
            self.phase("recheck the candidate Pods and original ServiceAccount before restoring the " + kind + " grant")
            require(self.service_account_uid(account, app) == uid, "the ServiceAccount changed before restoration")
            seen.update(self.revoked_candidate_pods(address, revision, previous_pods))
            if "launcher failed" in seen:
                evidence = "candidate launcher exited unsuccessfully"
            elif "candidate Pod" in seen:
                evidence = "candidate Pod did not complete launch"
            else:
                evidence = "no candidate Pod observed"
            print("OBSERVATION", kind, "exact Kaname workload use denial.", evidence, flush=True)

        self.observe(console, env, revision)
        self.verify_replay_ready(console, address, revision, "verify the same desired revision recovered after restoring the grant")
        require(self.read_revocation_spec(console, address, revision, spec) == digest,
                "the worker declaration changed during grant restoration")
        pods = self.verify_delivery(account, app, env, revision, component["image"], replicas=component["replicas"])
        require(previous_pods.isdisjoint(pods) and self.service_account_uid(account, app) == uid,
                "the recovered revision lacks new Pods on the original ServiceAccount")
        print("RECOVERY", kind, "same desired revision ready with the restored grant and fresh Pods", flush=True)
        return revision, pods

    def observe_revoked_revision(self, console, address, revision, previous_pods, decision_ref, started):
        self.phase("seek the exact Kaname denial while the candidate is the desired revision")
        deadline = time.monotonic() + REVOCATION_OBSERVATION_SECONDS
        message = "no exact Kaname workload use denial confirmed within eight minutes"
        env = address["environmentId"]
        seen, unavailable = set(), 0
        while True:
            confirmed = False
            self.ensure_sign_in(console, PORTALS[:1], deadline=deadline)
            console.command("status", "--env", env, "--revision", revision,
                            timeout=min(15, seconds_left(deadline, message)))
            try:
                status = console.reply(timeout=min(30, seconds_left(deadline, message)), status_read=True)
            except StatusUnavailable:
                unavailable += 1
                require(unavailable <= 5, "revoked revision status remained unavailable after five retries")
            else:
                unavailable = 0
                require(status.get("address") == address and status.get("revision") == revision
                        and status.get("desiredRevision") == revision and status.get("currentAssignmentGeneration") == "1"
                        and "error" not in status and "operation" not in status,
                        "status did not confirm the exact desired revision and assignment")
                result, state = status.get("result"), status.get("state")
                require((result, state) != ("ready", "ready"), "the revision became ready while its grant was revoked")
                require((result == "wait" and state in WAITING_STATES)
                        or (result == "attempt_failed" and state in {"stale", "needs_intervention"}),
                        "unexpected revision status while its grant was revoked")
                confirmed = self.read_workload_use_denial(decision_ref, started, deadline, message)
            seen.update(self.revoked_candidate_pods(address, revision, previous_pods))
            if confirmed:
                seconds_left(deadline, message)
                return seen
            time.sleep(min(5, seconds_left(deadline, message)))

    def read_workload_use_denial(self, decision_ref, started, deadline, message):
        pods = self.read_kube("-n", "prt-iori", "get", "pods", "-l", IORI_API_LABELS)["items"]
        require(len(pods) == 2, "expected two iori-api Pods for the confirmation window")
        names = set()
        for pod in pods:
            metadata = pod["metadata"]
            name = metadata.get("name", "")
            require(metadata.get("namespace") == "prt-iori" and not metadata.get("deletionTimestamp")
                    and re.fullmatch(r"iori-api-[a-z0-9]+-[a-z0-9]+", name) and name not in names
                    and all(metadata.get("labels", {}).get(key) == "iori-api"
                            for key in ("app.kubernetes.io/name", "app.kubernetes.io/instance"))
                    and sum(c["name"] == "iori-api" for c in pod["spec"]["containers"]) == 1,
                    "unexpected iori-api Pod identity")
            names.add(name)
        since = started.isoformat().replace("+00:00", "Z")
        found = False
        for name in sorted(names):
            logs = output(*self.kubectl, "logs", "-n", "prt-iori", name, "-c", "iori-api", "--timestamps=true",
                          "--since-time=" + since, "--limit-bytes=1048576", timeout=min(20, seconds_left(deadline, message)))
            found |= workload_use_denial_logged(logs, decision_ref, started, datetime.now(timezone.utc))
        return found

    def revoked_candidate_pods(self, address, revision, previous_pods):
        account, app, env = (address[key] for key in ("accountId", "applicationId", "environmentId"))
        pods = self.read_kube("-n", account, "get", "pods", "-l", f"{WORKLOAD_ENVIRONMENT_LABEL}={env}")["items"]
        seen = set()
        for pod in pods:
            metadata, spec, status = pod["metadata"], pod["spec"], pod.get("status", {})
            annotations = metadata.get("annotations", {})
            if annotations.get(WORKLOAD_REVISION_ANNOTATION) != revision:
                continue
            require(metadata.get("namespace") == account and metadata.get("labels", {}).get(WORKLOAD_ENVIRONMENT_LABEL) == env
                    and metadata.get("uid") and metadata["uid"] not in previous_pods
                    and spec.get("serviceAccountName") == app
                    and annotations.get("iori.pro-robotech.io/assignment-generation") == "1"
                    and annotations.get("iori.pro-robotech.io/vault-delivery") == "kaname-jwt",
                    "candidate Pod lacks the expected federated identity or revision")
            launchers = spec.get("initContainers", [])
            digest = annotations.get("iori.pro-robotech.io/delivery-material-digest", "")
            require(len(launchers) == 1 and launchers[0].get("name") == "iori-launch-init"
                    and launchers[0].get("image") == self.carrier and launchers[0].get("command") == ["/iori-launch"]
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                    and launchers[0].get("args") == ["--install", "--prepare-values", "/run/iori/delivery/delivery.json", digest],
                    "candidate Pod lacks the expected packaged launcher")
            seen.add("candidate Pod")
            require(not any(c.get("type") in {"Ready", "Initialized"} and c.get("status") == "True"
                            for c in status.get("conditions", [])),
                    "candidate Pod initialized or became ready while its grant was revoked")
            for container in status.get("containerStatuses", []):
                require(not (container.get("ready") or container.get("started") or container.get("restartCount"))
                        and not any(container.get(key, {}).get(state) for key in ("state", "lastState")
                                    for state in ("running", "terminated")),
                        "application container started while its grant was revoked")
            for launcher in status.get("initContainerStatuses", []):
                require(launcher.get("name") == "iori-launch-init", "candidate init status has the wrong name")
                for field in ("state", "lastState"):
                    exit_status = launcher.get(field, {}).get("terminated")
                    if exit_status is not None:
                        code = exit_status.get("exitCode")
                        require(type(code) is int and code != 0, "candidate launcher succeeded or its exit was unconfirmed")
                        seen.add("launcher failed")
        return seen

    def bindings_trial(self, console, address, image, first):
        account, app, env = address["accountId"], address["applicationId"], address["environmentId"]
        self.verify_delivery(account, app, env, first, image, bound=False)
        secret, secret_target, secret_grant, _ = self.item(console, env, "secret", "token", 32, 48)
        config, config_target, config_grant, _ = self.item(console, env, "config", "marker", 8, 12)
        require(secret_grant["serviceAccountId"] == config_grant["serviceAccountId"]
                and secret_grant["bindingId"] != config_grant["bindingId"], "expected two grants for one workload")
        self.phase("read the enrolled Kubernetes ServiceAccount")
        account_uid = self.service_account_uid(account, app)
        self.phase("stage the worker with version 1 bindings")
        console.put("bindings.yaml", worker_spec(image, bindings=[secret, config]))
        spec = ("--env", env, "--spec", "bindings.yaml")
        valid = self.validate_spec(console, "validate the pinned bindings", *spec)
        require(valid["valid"] is True, "invalid worker bindings")
        revision = self.write_revision(console, "deploy the revision with pinned bindings", "deploy", *spec,
                                       intent="bound.intent.json", timeout=110)["revision"]
        require(int(revision) == int(first) + 1, "the bound revision was not committed")
        self.observe(console, env, revision)
        original = self.verify_delivery(account, app, env, revision, image)
        self.verify_live_worker_logs(console, address, original)
        require(self.service_account_uid(account, app) == account_uid, "bound revision replaced the ServiceAccount")

        self.phase("scale the same worker with its existing grants")
        console.put("scaled.yaml", worker_spec(image, bindings=[secret, config], replicas=2))
        spec = ("--env", env, "--spec", "scaled.yaml")
        valid = self.validate_spec(console, "validate the two worker replicas", *spec)
        require(valid["valid"] is True, "invalid scaled specification")
        scaled = self.write_revision(console, "deploy two replicas with the original grants", "apply",
                                     "env/" + env, "-f", "scaled.yaml", "--if-revision", revision,
                                     intent="scaled.intent.json", timeout=110)["revision"]
        require(int(scaled) == int(revision) + 1, "scaling did not create a new revision")
        self.observe(console, env, scaled)
        current = self.verify_delivery(account, app, env, scaled, image, replicas=2)
        require(original.isdisjoint(current) and self.service_account_uid(account, app) == account_uid,
                "expected replacement Pods under the original ServiceAccount")
        grants = (("secret", secret_target, secret_grant), ("config", config_target, config_grant))
        for kind, target, grant in grants:
            self.verify_existing_grant(console, kind, target, grant)
        self.phase("verified two replacement Pods using the same ServiceAccount and both original grants")
        # Only public identifiers and grant receipts cross the session boundary.
        return ScaledWorker(address, image, first, scaled, account_uid,
                            (("secret", secret["ref"]["id"], secret_grant), ("config", config["ref"]["id"], config_grant)))

    def worker_scale(self, worker, revision, replicas, expected_uid=None):
        """Read the actual Deployment and, on stop, include even terminating Pods."""
        address = worker.address
        account, app, env = (address[key] for key in ("accountId", "applicationId", "environmentId"))
        label = "iori.pro-robotech.io/environment-id"
        deployment = self.read_kube("-n", account, "get", "deployment", env)
        meta, spec = deployment["metadata"], deployment["spec"]
        status = deployment.get("status", {})
        template = spec["template"]
        annotations = template["metadata"]["annotations"]
        require(meta.get("namespace") == account and meta.get("name") == env and meta.get("uid")
                and (expected_uid is None or meta["uid"] == expected_uid) and not meta.get("deletionTimestamp")
                and meta.get("labels", {}).get(label) == template["metadata"].get("labels", {}).get(label) == env
                and annotations.get("iori.pro-robotech.io/spec-revision") == revision
                and annotations.get("iori.pro-robotech.io/assignment-generation") == "1"
                and template["spec"].get("serviceAccountName") == app
                and meta.get("generation") and status.get("observedGeneration") == meta["generation"]
                and spec.get("replicas") == replicas and status.get("readyReplicas", 0) == replicas,
                "the Deployment did not converge on the original workload and revision")
        if replicas == 0:
            require(all(status.get(field, 0) == 0 for field in (
                "replicas", "updatedReplicas", "availableReplicas", "terminatingReplicas", "unavailableReplicas")),
                "suspension still has active or terminating replicas")
            pods = self.read_kube("-n", account, "get", "pods", "-l", label + "=" + env)
            require(pods.get("items") == [], "a Pod remains after confirmed suspension")
        require(self.service_account_uid(account, app) == worker.service_account_uid,
                "the stop or start changed the enrolled ServiceAccount")
        return meta["uid"]

    def cycle_worker(self, console, worker):
        address = worker.address
        account, app, env = (address[key] for key in ("accountId", "applicationId", "environmentId"))
        base = worker.scaled
        uid = self.worker_scale(worker, base, 2)
        before = self.verify_delivery(account, app, env, base, worker.image, replicas=2)

        def snapshot(revision):
            result = self.command(console, "read the exact worker declaration for the stop and start checks",
                                  "spec", "show", "--env", env, "--revision", revision)
            require(result.get("revision") == revision and isinstance(result.get("spec"), dict)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", result.get("specDigest", "")),
                    "invalid worker snapshot")
            return result["spec"], result["specDigest"]

        original, digest = snapshot(base)
        component, = original["components"]
        require(component.get("kind") == "worker" and component.get("image") == worker.image
                and component.get("replicas") == 2 and not component.get("suspended")
                and len(component.get("bindings", [])) == 2,
                "expected the running two-replica worker with both bindings")
        stopped = {**original, "components": [{**component, "suspended": True}]}
        previous = base
        for action, target in (("stop", "suspended"), ("start", "ready")):
            intent = action + ".intent.json"
            receipt = self.write_revision(console, action + " the worker at its exact base revision", action,
                                          "env/" + env, "--revision", previous, "--wait=false",
                                          intent=intent, timeout=110)
            revision = str(int(previous) + 1)
            self.verify_replace_receipt(receipt, address, revision, "saved")
            replay = self.command(console, "resume the same " + action + " journal without a duplicate", "resume",
                                  "--intent-file", intent, notices=None)
            require(replay == receipt, "replaying the workload operation changed its receipt")
            state = self.observe(console, env, revision, target=target)
            require(state.get("address") == address, "workload lifecycle status changed address")
            spec, actual = snapshot(revision)
            if action == "stop":
                require(spec == stopped and actual != digest, "stopping changed more than the suspension flag")
                self.worker_scale(worker, revision, 0, uid)
                self.phase("refuse a restart based on the obsolete revision")
                self.ensure_sign_in(console, self.session_portals)
                console.command("start", "env/" + env, "--revision", base, "--wait=false",
                                "--intent-file", "stale-start.intent.json")
                expected = f"Iori workload revision changed (current revision is {revision}, expected {base})\n"
                require(console.reply_body(timeout=75) == expected.encode(),
                        "stale restart did not refuse the exact obsolete revision")
                self.worker_scale(worker, revision, 0, uid)
            else:
                require(spec == original and actual == digest, "starting did not restore the original declaration")
                self.worker_scale(worker, revision, 2, uid)
                after = self.verify_delivery(account, app, env, revision, worker.image, replicas=2)
                require(before.isdisjoint(after), "starting did not replace both stopped Pods")
            previous = revision
        self.phase("verified stop and restart of two replicas on the same Deployment and ServiceAccount")
        return replace(worker, scaled=previous)

    def recover_worker(self, console, worker):
        address = worker.address
        account, app, env = address["accountId"], address["applicationId"], address["environmentId"]
        account_uid, first, scaled, image = worker.service_account_uid, worker.first, worker.scaled, worker.image
        require(self.service_account_uid(account, app) == account_uid, "reconnection replaced the ServiceAccount")
        grants = [(kind, ("--app", app, "--env", env, "--" + kind, item), grant)
                  for kind, item, grant in worker.grants]
        for kind, target, grant in grants:
            self.verify_existing_grant(console, kind, target, grant, phase="recover the same " + kind + " grant by Application ID")
        for kind, target, grant in grants:
            receipt = self.command(console, "revoke the exact " + kind + " grant", "workload", "revoke",
                                   *target, "--binding", grant["bindingId"])
            require(receipt.get("status") == "REVOKED" and
                    all(receipt.get(field) == grant[field] for field in WORKLOAD_GRANT_IDENTITY_FIELDS),
                    "unexpected revocation receipt")
        for kind, target, grant in grants:
            self.verify_revoked_grant(console, kind, target, grant)
        rollback = self.write_revision(console, "roll back to the worker without bindings", "rollback", "--env", env,
                                       "--to", first, intent="revert.intent.json", timeout=105)["revision"]
        require(int(rollback) == int(scaled) + 1, "rollback did not create a new revision")
        self.observe(console, env, rollback)
        self.verify_delivery(account, app, env, rollback, image, bound=False)
        require(self.service_account_uid(account, app) == account_uid, "rollback replaced the ServiceAccount")

    def service_account_uid(self, account, app):
        metadata = self.read_kube("-n", account, "get", "serviceaccount", app)["metadata"]
        require(metadata.get("name") == app and metadata.get("namespace") == account
                and metadata.get("uid") and not metadata.get("deletionTimestamp"), "missing active ServiceAccount")
        return metadata["uid"]

    def verify_existing_grant(self, console, kind, target, grant, *, phase=None):
        current = self.command(console, phase or "verify the original " + kind + " grant after scaling",
                               "workload", "grant", *target, "--binding", grant["bindingId"])
        require(current.get("status") == "ACTIVE" and
                all(current.get(field) == grant[field] for field in WORKLOAD_GRANT_IDENTITY_FIELDS),
                "the workload grant changed during scaling")

    def verify_revoked_grant(self, console, kind, target, grant):
        # With --binding the CLI checks the original grant without creating one.
        try:
            self.command(console, "verify the exact " + kind + " grant GET refuses confirmation after revocation",
                         "workload", "grant", *target, "--binding", grant["bindingId"])
        except WorkloadGrantRevoked:
            return
        raise AcceptanceFailure("exact workload grant GET unexpectedly succeeded after revocation")

    def verify_delivery(self, account, app, env, revision, image, *, replicas=1, bound=True, database_label=None):
        if database_label is not None:
            self.phase("verify the enrolled database workload and its single launcher")
        else:
            self.phase("verify federated delivery with version 1 bindings" if bound else
                       "verify federated launch without bindings")
        pods = self.read_kube("-n", account, "get", "pods")["items"]
        delivered, materials = set(), set()
        for pod in pods:
            metadata, spec = pod["metadata"], pod["spec"]
            if metadata.get("deletionTimestamp") or spec.get("serviceAccountName") != app:
                continue
            annotations = metadata.get("annotations", {})
            status = pod.get("status", {})
            if (metadata.get("labels", {}).get("iori.pro-robotech.io/environment-id") != env
                    or annotations.get("iori.pro-robotech.io/spec-revision") != str(revision)
                    or annotations.get("iori.pro-robotech.io/assignment-generation") != "1"
                    or status.get("phase") != "Running"
                    or not any(c.get("type") == "Ready" and c.get("status") == "True"
                               for c in status.get("conditions", []))):
                continue
            require(annotations.get("iori.pro-robotech.io/vault-delivery") == "kaname-jwt"
                    and spec.get("automountServiceAccountToken") is False
                    and not any("secret" in v for v in spec.get("volumes", [])), "unexpected delivery route")
            digest = annotations.get("iori.pro-robotech.io/delivery-material-digest", "")
            config = annotations.get("iori.pro-robotech.io/delivery-config-map")
            require(config and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "missing delivery material identity")
            init = spec.get("initContainers", [])
            completed = status.get("initContainerStatuses", [])
            require(len(init) == len(completed) == 1
                    and init[0].get("name") == completed[0].get("name") == "iori-launch-init"
                    and init[0].get("image") == self.carrier and init[0].get("command") == ["/iori-launch"]
                    and init[0].get("args") == ["--install", "--prepare-values",
                                               "/run/iori/delivery/delivery.json", digest]
                    and completed[0].get("imageID", "").removeprefix("docker-pullable://") == self.carrier
                    and completed[0].get("state", {}).get("terminated", {}).get("exitCode") == 0,
                    "the single launcher init did not run the packaged carrier successfully")
            materials.add((config, digest))
            profile = annotations.get("iori.pro-robotech.io/delivery-token-audience")
            federation = annotations.get("iori.pro-robotech.io/delivery-federation-token-audience")
            volumes = spec.get("volumes", [])
            require(len(volumes) == 3 and {"name": "launcher-bin", "emptyDir": {}} in volumes
                    and {"name": "vault-secrets", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}} in volumes,
                    "the launcher and values must use separate emptyDirs with a bounded tmpfs for values")
            sources = [
                {"configMap": {"name": config, "items": [{"key": key, "path": key}
                                                         for key in ("delivery.json", "delivery-owner-ca.pem")]}},
                {"downwardAPI": {"items": [{"path": "pod." + key, "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata." + key}}
                                           for key in ("uid", "name")]}},
                {"serviceAccountToken": {"path": "token", "audience": profile, "expirationSeconds": 600}},
                {"serviceAccountToken": {"path": "federation-token", "audience": KANAME, "expirationSeconds": 600}},
            ]
            require(profile and profile != federation and federation == KANAME and
                    {"name": "iori-delivery-input", "projected": {"defaultMode": 0o440, "sources": sources}} in volumes,
                    "unexpected delivery material or ServiceAccount projections")
            workers = [c for c in spec["containers"] if c["image"] == image]
            require(len(workers) == len(spec["containers"]) == 1 and not spec.get("ephemeralContainers"),
                    "expected just the worker container in the delivered Pod")
            worker = workers[0]
            def mounts(container):
                return sorted((m.get("name"), m.get("mountPath"), m.get("readOnly", False))
                              for m in container.get("volumeMounts", []))
            require(mounts(init[0]) == [("iori-delivery-input", "/run/iori/delivery", True),
                                        ("launcher-bin", "/out", False), ("vault-secrets", "/vault/secrets", False)]
                    and mounts(worker) == [("launcher-bin", "/opt/iori-launch-bin", True),
                                           ("vault-secrets", "/vault/secrets", True)]
                    and worker.get("command") == ["/opt/iori-launch-bin/iori-launch"]
                    and (("--value-file" in worker.get("args", [])) == bound),
                    "the launcher must isolate the token projections and wrap the approved application")
            require(all(e["name"] not in ("SMOKE_SECRET", "SMOKE_CONFIG", "DATABASE_CA", "DATABASE_URL") for e in worker.get("env", [])),
                    "a binding surfaced in the Pod specification")
            if database_label is not None:
                require(bound and metadata["labels"].get("iori.pro-robotech.io/database-network") == database_label,
                        "PostgreSQL ingress does not match the active Pod")
            elif bound:
                logs = output(*self.kubectl, "logs", "-n", account, metadata["name"], "-c", worker["name"], "--tail=8")
                require(b"iori-bindings-ok" in logs.splitlines(), "worker did not verify version 1 of both bindings")
            uid = metadata.get("uid")
            require(uid and uid not in delivered, "missing or duplicate Pod UID")
            delivered.add(uid)
        require(delivered, "no Pod successfully delivered the pinned bindings")
        require(len(delivered) == replicas and len(materials) == 1,
                "replica count or shared delivery material differs")
        return frozenset(delivered)


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes malformed arguments, which may include private data.
        raise AcceptanceFailure("specify --context, --package and --registry. See --help.")


def arguments():
    parser = ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--context", required=True, help="current context of the isolated kind cluster")
    parser.add_argument("--package", type=Path, required=True, help="unpacked installation package containing bin/iori")
    parser.add_argument("--registry", required=True, help="bootstrap registry IPv4:port hosting the pinned Alpine image")
    parser.add_argument("--notes-source", metavar="IMAGE",
                        help="test a pinned Notes image with notes, or append it after the packaged Notes trial in all")
    parser.add_argument("--scenario", choices=(*ACCEPTANCE_SCENARIOS, ADMIN_AUTH_CONTEXT_SCENARIO, ENV_GRANT_SCENARIO,
                                              "platform-images", "all"), default="worker",
                        help="platform-images before Helm tests, one user trial, or all standard trials")
    parser.add_argument("--managed-https-route", action="append", default=[],
                        metavar="ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT",
                        help="explicitly expected existing Kind managed HTTPS route, repeatable")
    args = parser.parse_args()
    require(re.fullmatch(r"kind-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", args.context),
            "--context must name an isolated kind cluster")
    address, _, port = args.registry.partition(":")
    registry_error = "--registry must be a reachable IPv4:port authority"
    try:
        ip = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        raise AcceptanceFailure(registry_error) from None
    require(re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535
            and ip.packed[0] != 0 and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved),
            registry_error)
    package = args.package.resolve()
    client = package / "bin" / "iori"
    require((package / "SHA256SUMS").is_file() and client.is_file() and client.resolve() == client
            and os.access(client, os.X_OK), "--package must contain its executable bin/iori and SHA256SUMS")
    require(args.scenario != "platform-images" or not args.managed_https_route,
            "platform-images requires a new installation before customer routes")
    for route in args.managed_https_route:
        managed_https_address(route)
    if args.notes_source is not None:
        require(args.scenario in (NOTES_SCENARIO, "all"), "--notes-source requires --scenario notes or all")
        match = re.fullmatch(re.escape(args.registry) + r"/iori/imports/([a-z0-9]+(?:[._-][a-z0-9]+)*)@sha256:[0-9a-f]{64}",
                             args.notes_source) if len(args.notes_source) <= 512 else None
        require(match and match[1] != "notes", "--notes-source requires a separate digest-pinned import in --registry")
    return args.context, client, args.registry, args.scenario, tuple(args.managed_https_route), args.notes_source


def main():
    acceptance = Acceptance()
    try:
        acceptance.run(*arguments())
        return 0
    except AcceptanceFailure as error:
        reason = str(error)
    except subprocess.TimeoutExpired:
        reason = "timed out waiting for a local command to exit"
    except subprocess.CalledProcessError:
        reason = "a local read command failed"
    except ssl.SSLCertVerificationError:
        reason = "public TLS certificate verification failed"
    except TimeoutError:
        reason = "local I/O timed out"
    except KeyboardInterrupt:
        print("STOP", acceptance.stage, file=sys.stderr)
        return 130
    except Exception as error:
        # Exception text can contain commands, private JSON, URLs and credentials.
        reason = "unexpected " + type(error).__name__
    print("FAIL", acceptance.stage, reason, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
