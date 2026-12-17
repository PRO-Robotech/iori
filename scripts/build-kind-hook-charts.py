#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Build the two offline Kind copies. Only the three Helm test Pods may differ."""

import argparse
import copy
import gzip
import hashlib
import io
from pathlib import Path
import tarfile


HELM = Path(__file__).resolve().parents[1] / "deploy/kind-mvp/prerequisites/helm"
SOURCES = {
    "openbao-0.30.8.tgz": (
        "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b",
        {"openbao/templates/tests/server-test.yaml": ("openbao-server-test", "openbao")},
    ),
    "zot-0.1.124.tgz": (
        "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965",
        {
            "zot/templates/tests/test-connection-fails.yaml": ("zot-test-connection-fails", "zot-anonymous"),
            "zot/templates/tests/test-connection.yaml": ("zot-test-connection", "zot-reader"),
        },
    ),
}

POD = r"""{{- $image := required "ioriAdapterImage is required" .Values.ioriAdapterImage -}}
{{- if not (regexMatch `^[^@[:space:]]+/iori-adapter@sha256:[a-f0-9]{64}$` $image) -}}
  {{- fail "the Kind test adapter must be pinned by digest" -}}
{{- end -}}
{{- if or (ne .Release.Name "@SERVICE@") (ne .Release.Namespace "prt-@SERVICE@") -}}
  {{- fail "the Kind checks require the pinned service and namespace" -}}
{{- end -}}
@INPUT@apiVersion: v1
kind: Pod
metadata:
  name: @NAME@
  namespace: prt-@SERVICE@
  labels:
    app.kubernetes.io/name: @NAME@
    app.kubernetes.io/instance: @SERVICE@
  annotations:
    helm.sh/hook: test
    helm.sh/hook-delete-policy: before-hook-creation,hook-succeeded,hook-failed
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  restartPolicy: Never
  activeDeadlineSeconds: 90
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
@ACCOUNT@  containers:
    - name: check
      image: {{ $image | quote }}
      imagePullPolicy: IfNotPresent
      args:
        - kind-service-check
        - @MODE@
@ARG@      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources:
        requests: {cpu: 5m, memory: 16Mi}
        limits: {cpu: 200m, memory: 64Mi}
      volumeMounts:
        - {name: ca, mountPath: /trust, readOnly: true}
@MOUNT@  volumes:
    - name: ca
      configMap:
        name: @TRUST@
        items: [{key: @KEY@, path: ca.crt}]
@TOKEN@"""
CARRIER = r"""{{- $carrier := required "ioriCarrierImage is required" .Values.ioriCarrierImage -}}
{{- if not (regexMatch `^[^@[:space:]]+/iori-launch-init@sha256:[a-f0-9]{64}$` $carrier) -}}
  {{- fail "the Kind carrier must be pinned by digest" -}}
{{- end -}}
"""
TOKEN = """    - name: identity
      projected:
        defaultMode: 0440
        sources:
          - serviceAccountToken:
              audience: https://zot.prt-zot.svc.cluster.local:5000/acceptance
              expirationSeconds: 600
              path: token
"""


def test_pod(name, mode):
    reader = mode == "zot-reader"
    bao = mode == "openbao"
    variables = {
        "SERVICE": "openbao" if bao else "zot",
        "TRUST": "openbao-pki" if bao else "zot-ca",
        "KEY": "root.crt" if bao else "ca.crt",
        "MODE": mode,
        "NAME": name,
        "INPUT": CARRIER if reader else "",
        "ACCOUNT": "  serviceAccountName: zot-acceptance\n" if reader else "",
        "ARG": '        - {{ (last (splitList "@" $carrier)) | quote }}\n' if reader else "",
        "MOUNT": "        - {name: identity, mountPath: /identity, readOnly: true}\n" if reader else "",
        "TOKEN": TOKEN if reader else "",
    }
    body = POD
    for key, value in variables.items():
        body = body.replace(f"@{key}@", value)
    return body.encode()


def build(source, checksum, hooks):
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != checksum:
        raise ValueError(f"unexpected upstream archive {source.name}")
    pending = hooks.copy()
    payload = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as upstream, \
            gzip.GzipFile(filename="", mode="wb", fileobj=payload, mtime=0, compresslevel=9) as output, \
            tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as dest:
        for item in upstream:
            if not item.isfile() or "/../" in item.name or item.name.startswith("/"):
                raise ValueError("unexpected upstream member")
            member = copy.copy(item)
            data = upstream.extractfile(item).read()
            if item.name in pending:
                data = test_pod(*pending.pop(item.name))
                member.size = len(data)
            dest.addfile(member, io.BytesIO(data))
    if pending:
        raise ValueError("missing upstream tests")
    return payload.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="publish the verified archives in the source tree")
    args = parser.parse_args()
    for name, (checksum, hooks) in SOURCES.items():
        out = HELM / "acceptance" / name
        data = build(HELM / name, checksum, hooks)
        if args.write:
            out.parent.mkdir(exist_ok=True)
            out.write_bytes(data)
        if data != out.read_bytes():
            raise ValueError(f"stale chart {out}")
        print(hashlib.sha256(data).hexdigest(), out.name)


if __name__ == "__main__":
    main()
