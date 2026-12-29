"""Disposable authenticator fixture for offline integration tests."""
import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


class _SoftwarePasskey:
    """Minimal software FIDO2 ECDSA-P256 authenticator for offline WebAuthn UV tests."""

    def __init__(self, rp_id: str, origin: str) -> None:
        self.rp_id = rp_id
        self.origin = origin
        self.cred_id = os.urandom(32)
        self.cred_id_b64 = base64.urlsafe_b64encode(self.cred_id).decode("ascii").rstrip("=")
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.sign_count = 0

    def cose_pubkey_b64(self) -> str:
        nums = self.priv.public_key().public_numbers()
        cose = {
            1: 2,  # EC2
            3: -7,  # ES256
            -1: 1,  # P-256
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big"),
        }
        return base64.b64encode(cbor2.dumps(cose)).decode("ascii")

    def assert_challenge(self, challenge_b64: str) -> dict:
        self.sign_count += 1
        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": False,
        }).encode("utf-8")
        rp_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        flags = 0x05  # UP | UV
        auth_data = rp_hash + struct.pack(">BI", flags, self.sign_count)
        sig = self.priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        b64u = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")
        return {
            "id": self.cred_id_b64,
            "rawId": self.cred_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(client_data),
                "authenticatorData": b64u(auth_data),
                "signature": b64u(sig),
            },
        }
