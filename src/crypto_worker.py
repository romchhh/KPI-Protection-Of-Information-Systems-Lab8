from __future__ import annotations

import os
import json
import base64
import hashlib
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDSA, SECP256R1, SECP384R1, SECP521R1,
    EllipticCurvePrivateKey, EllipticCurvePublicKey,
    generate_private_key, ECDH,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


CURVES = {
    "secp256r1": SECP256R1(),
    "secp384r1": SECP384R1(),
    "secp521r1": SECP521R1(),
}
DEFAULT_CURVE = "secp256r1"
HKDF_INFO = b"lab8-messenger-ecdh-aesgcm"
AES_KEY_LEN = 32
NONCE_LEN = 12


def get_curve(name: str):
    if name not in CURVES:
        raise ValueError(f"Невідома крива: {name}. Доступні: {list(CURVES)}")
    return CURVES[name]


def generate_keypair(curve_name: str = DEFAULT_CURVE):
    curve = get_curve(curve_name)
    private_key = generate_private_key(curve, default_backend())
    return private_key, private_key.public_key()


def serialize_private_key(key: EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def serialize_public_key(key: EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem: bytes) -> EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(
        pem, password=None, backend=default_backend())


def load_public_key(pem: bytes) -> EllipticCurvePublicKey:
    return serialization.load_pem_public_key(pem, backend=default_backend())


def ecdsa_sign(message: bytes,
               private_key: EllipticCurvePrivateKey) -> bytes:
    """Підписує повідомлення ECDSA-SHA256."""
    return private_key.sign(message, ECDSA(hashes.SHA256()))


def ecdsa_verify(message: bytes, signature: bytes,
                 public_key: EllipticCurvePublicKey) -> bool:
    """Верифікує ECDSA-підпис. Повертає True при успіху."""
    try:
        public_key.verify(signature, message, ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _derive_key(shared_secret: bytes) -> bytes:
    """HKDF-SHA256 деривація AES-256 ключа зі спільного секрету."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_LEN,
        salt=None,
        info=HKDF_INFO,
        backend=default_backend(),
    )
    return hkdf.derive(shared_secret)


@dataclass
class EncryptedPacket:
    """Пакет передавання між абонентами месенджера."""
    sender: str
    recipient: str
    sent_at: str
    ephemeral_public_key_pem: str   # Q_eph (Base64 PEM)
    nonce_b64: str                  # AES-GCM nonce
    ciphertext_b64: str             # шифротекст + GCM тег
    signature_b64: str              # ECDSA підпис службових полів
    curve: str

    def _signed_payload(self) -> bytes:
        """Дані, що підписуються (без самого підпису)."""
        fields = {
            "sender": self.sender,
            "recipient": self.recipient,
            "sent_at": self.sent_at,
            "ephemeral_public_key_pem": self.ephemeral_public_key_pem,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "curve": self.curve,
        }
        return json.dumps(fields, sort_keys=True, ensure_ascii=False).encode("utf-8")

    def to_dict(self) -> dict:
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "sent_at": self.sent_at,
            "ephemeral_public_key_pem": self.ephemeral_public_key_pem,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "signature_b64": self.signature_b64,
            "curve": self.curve,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EncryptedPacket":
        return cls(**d)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_json(cls, s: str) -> "EncryptedPacket":
        return cls.from_dict(json.loads(s))


def encrypt_and_sign(
    message: str,
    sender_id: str,
    recipient_id: str,
    sender_private_key: EllipticCurvePrivateKey,
    recipient_public_key: EllipticCurvePublicKey,
    curve_name: str = DEFAULT_CURVE,
    sent_at: str = "",
) -> EncryptedPacket:
    """
    Гібридне шифрування + ECDSA підпис:
    1. Генерується ефемерна пара ECDH
    2. ECDH → HKDF → AES-256-GCM ключ
    3. Повідомлення шифрується AES-GCM
    4. Пакет підписується ECDSA закритим ключем відправника
    """
    import datetime
    if not sent_at:
        sent_at = datetime.datetime.utcnow().isoformat() + "Z"

    # Ефемерна пара для ECDH
    eph_private = generate_private_key(
        get_curve(curve_name), default_backend())
    eph_public = eph_private.public_key()

    # ECDH спільний секрет
    shared_secret = eph_private.exchange(ECDH(), recipient_public_key)
    aes_key = _derive_key(shared_secret)

    # AES-256-GCM шифрування
    nonce = os.urandom(NONCE_LEN)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, message.encode("utf-8"), None)

    eph_pub_pem = serialize_public_key(eph_public).decode("ascii")

    packet = EncryptedPacket(
        sender=sender_id,
        recipient=recipient_id,
        sent_at=sent_at,
        ephemeral_public_key_pem=eph_pub_pem,
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        signature_b64="",
        curve=curve_name,
    )

    # ECDSA підпис службових полів
    signature = ecdsa_sign(packet._signed_payload(), sender_private_key)
    packet.signature_b64 = base64.b64encode(signature).decode("ascii")

    return packet


def verify_and_decrypt(
    packet: EncryptedPacket,
    sender_public_key: EllipticCurvePublicKey,
    recipient_private_key: EllipticCurvePrivateKey,
) -> Tuple[str, bool]:
    """
    Верифікація ECDSA підпису та гібридне дешифрування:
    1. Перевірка підпису відкритим ключем відправника
    2. ECDH → HKDF → AES-256-GCM ключ
    3. Дешифрування AES-GCM
    Повертає (plaintext, signature_valid).
    """
    # Верифікація підпису
    signature = base64.b64decode(packet.signature_b64)
    sig_valid = ecdsa_verify(
        packet._signed_payload(), signature, sender_public_key)

    # ECDH дешифрування
    eph_public = load_public_key(
        packet.ephemeral_public_key_pem.encode("ascii"))
    shared_secret = recipient_private_key.exchange(ECDH(), eph_public)
    aes_key = _derive_key(shared_secret)

    # AES-256-GCM дешифрування
    nonce = base64.b64decode(packet.nonce_b64)
    ciphertext = base64.b64decode(packet.ciphertext_b64)
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")

    return plaintext, sig_valid