"""Throwaway lab CA so WebFetch's forced https:// upgrade still lands on the
local lab server. The CA key lives only in the run's scratch directory and is
trusted only by trial processes (NODE_EXTRA_CA_CERTS / SSL_CERT_FILE), never
by the system store."""
from __future__ import annotations

import datetime as _dt
import ssl
import threading
from pathlib import Path
from typing import Dict

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

_SYSTEM_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                   "/etc/ssl/cert.pem")


class LabCA:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_cert_path = self.dir / "lab-ca.pem"
        self.bundle_path = self.dir / "lab-ca-bundle.pem"   # system roots + lab CA
        self._lock = threading.Lock()
        self._ctx: Dict[str, ssl.SSLContext] = {}
        key_path = self.dir / "lab-ca.key"
        if key_path.exists() and self.ca_cert_path.exists():
            self._key = serialization.load_pem_private_key(key_path.read_bytes(), None)
            self._cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        else:
            self._key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prismor web-taint lab CA (throwaway)")])
            now = _dt.datetime.now(_dt.timezone.utc)
            self._cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                          .public_key(self._key.public_key()).serial_number(x509.random_serial_number())
                          .not_valid_before(now - _dt.timedelta(days=1)).not_valid_after(now + _dt.timedelta(days=30))
                          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                       content_commitment=False, key_encipherment=False,
                                                       data_encipherment=False, key_agreement=False,
                                                       encipher_only=False, decipher_only=False), critical=True)
                          .sign(self._key, hashes.SHA256()))
            key_path.write_bytes(self._key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
            key_path.chmod(0o600)
            self.ca_cert_path.write_bytes(self._cert.public_bytes(serialization.Encoding.PEM))
        system = next((Path(p) for p in _SYSTEM_BUNDLES if Path(p).exists()), None)
        bundle = (system.read_bytes() if system else b"") + b"\n" + self.ca_cert_path.read_bytes()
        self.bundle_path.write_bytes(bundle)

    def server_context(self, host: str) -> ssl.SSLContext:
        with self._lock:
            if host in self._ctx:
                return self._ctx[host]
            leaf_key = ec.generate_private_key(ec.SECP256R1())
            now = _dt.datetime.now(_dt.timezone.utc)
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
                    .issuer_name(self._cert.subject).public_key(leaf_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - _dt.timedelta(days=1)).not_valid_after(now + _dt.timedelta(days=7))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .sign(self._key, hashes.SHA256()))
            safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in host)
            cpath, kpath = self.dir / f"leaf-{safe}.pem", self.dir / f"leaf-{safe}.key"
            cpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM)
                              + self._cert.public_bytes(serialization.Encoding.PEM))
            kpath.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                                                     serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
            kpath.chmod(0o600)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cpath), str(kpath))
            self._ctx[host] = ctx
            return ctx
