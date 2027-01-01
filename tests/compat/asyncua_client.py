#!/usr/bin/env python3
"""OpenGDS compatibility check: a client of the Python package asyncua signs in
to opengdsd, which sends its CA certificate after its own in the
OpenSecureChannel answer (OPC 10000-6 §6.7.2.3). Not part of the build.

Usage: asyncua_client.py URL CERT_DER KEY_DER CA_DER CA_CRL APPLICATION_URI USER
       PASSWORD_FILE
Prints "connected" and exits 0, else the error and exits 1.

What is checked of the server: with a version of asyncua that has a certificate
validator and a trust store, the server's certificate (validity, use, and that
the CA in CA_DER issued it; revocation as far as that version reads CA_CRL).
The CA certificate that follows it in the OpenSecureChannel answer is not
taken from there. An older version checks nothing, and the script says so.
The host name of the URL is not compared with the certificate. The package's
rule about the server's ApplicationType is not applied to a DiscoveryServer
(see as_server below).

SPDX-License-Identifier: MPL-2.0
"""
import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

from asyncua import Client, ua
from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256

try:
    from asyncua.crypto.truststore import TrustStore
    from asyncua.crypto.validator import CertificateValidator, CertificateValidatorOptions
except ImportError:
    TrustStore = None


async def validator(folder, ca, crl):
    """The package's check of the server's certificate against ca and crl."""
    trusted, lists = Path(folder, "trusted"), Path(folder, "crl")
    trusted.mkdir()
    lists.mkdir()
    shutil.copy(ca, trusted / "ca.der")
    # the versions differ in which names they read
    shutil.copy(crl, lists / "ca.der")
    shutil.copy(crl, lists / "ca.crl")
    store = TrustStore([trusted], [lists])
    await store.load()
    options = (CertificateValidatorOptions.TRUSTED_VALIDATION
               | CertificateValidatorOptions.PEER_SERVER)
    check = CertificateValidator(options, store)

    async def as_server(cert, description):
        # asyncua 3.0.1 refuses every server whose ApplicationType is
        # DiscoveryServer ("mismatch between application type and certificate
        # ExtendedKeyUsage"), and a GDS is one: the validator is told Server
        # for it, and the rest of its checks run
        print(f"note: server ApplicationType {description.ApplicationType!r}", file=sys.stderr)
        if description.ApplicationType == ua.ApplicationType.DiscoveryServer:
            description.ApplicationType = ua.ApplicationType.Server
        await check(cert, description)
        print("note: the server certificate passed the validator", file=sys.stderr)

    return as_server


async def connect(url, cert, key, ca, crl, uri, user, password_file):
    password = Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
    client = Client(url)
    client.application_uri = uri
    client.set_user(user)
    client.set_password(password)
    with tempfile.TemporaryDirectory() as folder:
        if TrustStore is None:
            print("note: this asyncua does not check the server's certificate", file=sys.stderr)
        else:
            client.certificate_validator = await validator(folder, ca, crl)
        await client.set_security(SecurityPolicyBasic256Sha256, certificate=cert,
                                  private_key=key, mode=ua.MessageSecurityMode.SignAndEncrypt)
        async with client:
            print("connected")


def main(argv):
    if len(argv) != 9:
        print(f"usage: {argv[0]} URL CERT KEY CA CRL APPLICATION_URI USER PASSWORD_FILE",
              file=sys.stderr)
        return 2
    try:
        asyncio.run(connect(*argv[1:]))
    except Exception as e:  # whatever it is, it is the result
        print(f"{type(e).__name__}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
