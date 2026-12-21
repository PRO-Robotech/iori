# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Run direct VictoriaMetrics reader tests against an isolated pinned HTTPS server."""

from datetime import datetime, timedelta, timezone
from hashlib import file_digest
from http.client import HTTPSConnection
from ipaddress import IPv4Address
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def cert(directory, slug, parent=None, eku=None, san=None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    issuer_key, issuer = (key, name(slug)) if parent is None else (parent[0], parent[1].subject)
    builder = (x509.CertificateBuilder().subject_name(name(slug)).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=2))
               .not_valid_after(now + timedelta(hours=1))
               .add_extension(x509.BasicConstraints(ca=parent is None, path_length=0 if parent is None else None), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                            data_encipherment=False, key_agreement=False, key_cert_sign=parent is None,
                                            crl_sign=parent is None, encipher_only=False, decipher_only=False), True))
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), False)
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), False)
    leaf = builder.sign(issuer_key, hashes.SHA256())
    (directory / (slug + '.crt')).write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (directory / (slug + '.key')).write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                               serialization.PrivateFormat.PKCS8,
                                                               serialization.NoEncryption()))
    return key, leaf


if len(sys.argv) != 3:
    raise SystemExit('usage: test-direct-victoria-metrics.py VICTORIA_METRICS GO')
binary, go_binary = sys.argv[1:3]
with open(binary, 'rb') as artifact:
    if file_digest(artifact, 'sha256').hexdigest() != 'ce94a6dd962f074e037342f986e47e9ec27d5e2062f989007efe4098cf8953f3':
        raise RuntimeError('unexpected pinned VMSingle binary')
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix='iori-direct-victoria.', dir='/tmp') as scratch:
    directory = Path(scratch)
    authority = cert(directory, 'ca')
    cert(directory, 'server', authority, ExtendedKeyUsageOID.SERVER_AUTH, x509.IPAddress(IPv4Address('127.0.0.1')))
    cert(directory, 'client', authority, ExtendedKeyUsageOID.CLIENT_AUTH,
         x509.UniformResourceIdentifier('spiffe://iori-kind.local/ns/fixture/sa/iori-api'))
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    endpoint = f'127.0.0.1:{port}'
    fixture_env = {**os.environ, 'IORI_TEST_DIRECT_VICTORIA_ADDR': endpoint,
                   'IORI_TEST_DIRECT_VICTORIA_CA': str(directory / 'ca.crt'),
                   'IORI_TEST_DIRECT_VICTORIA_CLIENT_CERT': str(directory / 'client.crt'),
                   'IORI_TEST_DIRECT_VICTORIA_CLIENT_KEY': str(directory / 'client.key')}
    with (directory / 'victoria.log').open('wb') as log:
        proc = subprocess.Popen([binary, f'-httpListenAddr={endpoint}', '-tls=true', '-tlsMinVersion=TLS13', '-tlsCertFile=server.crt',
                                 '-tlsKeyFile=server.key', '-storageDataPath=store', '-retentionPeriod=7d',
                                 '-storage.minFreeDiskSpaceBytes=50MB', '-memory.allowedBytes=160MiB',
                                 '-search.latencyOffset=0s'], cwd=directory, stdout=log, stderr=log,
                                env={**os.environ, 'GOMAXPROCS': '2'})
        try:
            roots = ssl.create_default_context(cafile=fixture_env['IORI_TEST_DIRECT_VICTORIA_CA'])
            failure = 'no response'
            for _ in range(100):
                connection = HTTPSConnection('127.0.0.1', port, timeout=0.5, context=roots)
                try:
                    connection.request('GET', '/health')
                    status = connection.getresponse().status
                    if status == 200:
                        break
                    failure = f'HTTP {status}'
                except OSError as error:
                    failure = str(error)
                    if proc.poll() is not None:
                        raise RuntimeError((directory / 'victoria.log').read_text()[-3500:]) from error
                finally:
                    connection.close()
                time.sleep(0.1)
            else:
                raise RuntimeError(f'VictoriaMetrics HTTPS handshake or health failed: {failure}\n'
                                   + (directory / 'victoria.log').read_text()[-3500:])
            subprocess.run([go_binary, 'test', '-race', '-count=1', '-p=1', '-v', './internal/workloadusage',
                            './internal/cnpgmetrics', '-run', '^TestDirect'], env=fixture_env, check=True, timeout=140)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(5)
