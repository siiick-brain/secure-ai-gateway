"""Ed25519 signing inside the SoftHSM token (C5, D1).

SoftHSM 2.6 implements CKM_EDDSA, so the private keys are token objects that
never leave it. The public halves are public token objects (CKA_PRIVATE false),
which lets the verifier read them without the user PIN.

Two roles, two keys: the gateway signs entries with audit-signing and the
checkpointer signs checkpoints with checkpoint-signing. The verifier accepts a
signature only from a key of the expected role, so a stolen gateway session
cannot forge a checkpoint.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass
from pkcs11 import Session as P11Session
from pkcs11.exceptions import MultipleObjectsReturned, NoSuchKey
from pkcs11.util.ec import encode_named_curve_parameters

from app.audit.signing import SigningError
from app.crypto.hsm import HsmError, HsmSession, KeyHandle

ED25519_OID = "1.3.101.112"
AUDIT_SIGNING = "audit-signing"
CHECKPOINT_SIGNING = "checkpoint-signing"


def key_id_for(public_key: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_key).hexdigest()[:32]


def _raw_point(ec_point: bytes) -> bytes:
    # CKA_EC_POINT is a DER OCTET STRING (04 20 || key) in PKCS#11 3.0; some
    # modules return the bare 32 bytes.
    if len(ec_point) == 34 and ec_point[:2] == b"\x04\x20":
        return ec_point[2:]
    if len(ec_point) == 32:
        return ec_point
    raise SigningError("unexpected Ed25519 public key encoding")


class HsmEd25519Signer:
    def __init__(self, hsm: HsmSession, role: str) -> None:
        self._hsm = hsm
        label = hsm.label(role)
        try:
            with hsm.use() as session:
                self._private = self._private_key(session, label)
                public = session.get_key(
                    object_class=ObjectClass.PUBLIC_KEY, key_type=KeyType.EC_EDWARDS, label=label
                )
                point: bytes = public[Attribute.EC_POINT]
        except (HsmError, NoSuchKey, MultipleObjectsReturned) as exc:
            raise SigningError(f"signing key unavailable ({type(exc).__name__})") from None
        self.public_key = _raw_point(point)
        self.key_id = key_id_for(self.public_key)

    def sign(self, data: bytes) -> bytes:
        try:
            with self._hsm.use():
                signature: bytes = self._private.sign(data, mechanism=Mechanism.EDDSA)
        except HsmError as exc:
            raise SigningError(f"signing failed: {exc}") from None
        return signature

    def close(self) -> None:
        self._hsm.close()

    @staticmethod
    def _private_key(session: P11Session, label: str) -> KeyHandle:
        try:
            key: KeyHandle = session.get_key(
                object_class=ObjectClass.PRIVATE_KEY, key_type=KeyType.EC_EDWARDS, label=label
            )
            return key
        except NoSuchKey:
            pass
        # First use. Each role has one writer process (gateway or checkpointer),
        # so a cross-process race on creation does not arise in practice.
        params = session.create_domain_parameters(
            KeyType.EC_EDWARDS,
            {Attribute.EC_PARAMS: encode_named_curve_parameters(ED25519_OID)},
            local=True,
        )
        _public, private = params.generate_keypair(
            label=label,
            store=True,
            public_template={Attribute.PRIVATE: False, Attribute.MODIFIABLE: False},
            private_template={
                Attribute.PRIVATE: True,
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: False,
                Attribute.MODIFIABLE: False,
            },
        )
        generated: KeyHandle = private
        return generated


def load_public_keys(hsm: HsmSession, role: str) -> dict[str, Ed25519PublicKey]:
    """Every public key of one role in the token, by key id. Old keys stay in
    the token after a signing key change so old entries still verify."""
    label = hsm.label(role)
    try:
        with hsm.use() as session:
            points: Iterable[bytes] = [
                obj[Attribute.EC_POINT]
                for obj in session.get_objects(
                    {
                        Attribute.CLASS: ObjectClass.PUBLIC_KEY,
                        Attribute.KEY_TYPE: KeyType.EC_EDWARDS,
                        Attribute.LABEL: label,
                    }
                )
            ]
    except HsmError as exc:
        raise SigningError(f"cannot read public keys: {exc}") from None
    keys = {}
    for point in points:
        raw = _raw_point(point)
        keys[key_id_for(raw)] = Ed25519PublicKey.from_public_bytes(raw)
    return keys
