from __future__ import annotations

import hashlib
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1, SECP384R1, SECP521R1,
    generate_private_key, EllipticCurvePrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.hazmat.backends import default_backend
from src.crypto_worker import get_curve


def _hash_int(msg: bytes) -> int:
    """SHA-256 хеш повідомлення як ціле число."""
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def _mod_inverse(a: int, n: int) -> int:
    return pow(a, -1, n)


def nonce_reuse_attack(
    msg1: bytes, sig1: bytes,
    msg2: bytes, sig2: bytes,
    curve_name: str = "secp256r1",
) -> dict:
    """
    Атака на повторне використання nonce k в ECDSA.

    Якщо два повідомлення підписано одним і тим самим k:
        k = (z1 - z2) * (s1 - s2)^(-1) mod n
        d = (s1 * k - z1) * r^(-1) mod n

    Повертає словник із відновленим приватним ключем та деталями атаки.
    """
    from cryptography.hazmat.primitives.asymmetric.ec import (
        EllipticCurvePrivateNumbers, EllipticCurvePublicNumbers,
    )

    curve = get_curve(curve_name)

    # Порядок кривої n
    curve_orders = {
        "secp256r1": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "secp384r1": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        "secp521r1": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    }
    n = curve_orders[curve_name]

    r1, s1 = decode_dss_signature(sig1)
    r2, s2 = decode_dss_signature(sig2)

    if r1 != r2:
        return {"success": False, "reason": "r1 != r2: різні nonce, атака неможлива"}

    z1 = _hash_int(msg1)
    z2 = _hash_int(msg2)

    # Відновлення k та d
    k = ((z1 - z2) * _mod_inverse(s1 - s2, n)) % n
    d = ((s1 * k - z1) * _mod_inverse(r1, n)) % n

    return {
        "success": True,
        "recovered_private_key_int": d,
        "recovered_k": k,
        "r": r1,
        "curve": curve_name,
    }


def demo_attack(curve_name: str = "secp256r1",
                msg_size: int = 256) -> dict:
    """
    Демонструє атаку nonce reuse:
    1. Генерується ключова пара
    2. Два повідомлення підписуються одним k (симуляція помилки)
    3. d відновлюється аналітично
    """
    import time
    from cryptography.hazmat.primitives.asymmetric.ec import (
        EllipticCurvePrivateNumbers,
    )
    from cryptography.hazmat.primitives.asymmetric.utils import (
        encode_dss_signature,
    )

    curve = get_curve(curve_name)
    private_key = generate_private_key(curve, default_backend())
    d_real = private_key.private_numbers().private_value

    curve_orders = {
        "secp256r1": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "secp384r1": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        "secp521r1": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    }
    n = curve_orders[curve_name]

    # Два повідомлення
    import secrets
    msg1 = secrets.token_bytes(msg_size)
    msg2 = secrets.token_bytes(msg_size)

    # Підпис одним k (симуляція помилки реалізації)
    k = secrets.randbelow(n - 1) + 1
    z1 = _hash_int(msg1)
    z2 = _hash_int(msg2)

    # Обчислення r (x-координата точки kG) — спрощено через бібліотеку
    sig1 = private_key.sign(msg1, ECDSA(hashes.SHA256()))
    # Другий підпис з тим самим k — симулюємо, підмінивши s
    r1, s1_real = decode_dss_signature(sig1)

    inv_k = _mod_inverse(k, n)
    s1_forced = (inv_k * (z1 + d_real * r1)) % n
    s2_forced = (inv_k * (z2 + d_real * r1)) % n

    sig1_forced = encode_dss_signature(r1, s1_forced)
    sig2_forced = encode_dss_signature(r1, s2_forced)

    t0 = time.perf_counter()
    result = nonce_reuse_attack(
        msg1, sig1_forced, msg2, sig2_forced, curve_name)
    elapsed_ms = (time.perf_counter() - t0) * 1000

    attack_ok = result["success"] and result.get(
        "recovered_private_key_int") == d_real

    return {
        "curve": curve_name,
        "msg_size": msg_size,
        "attack_successful": attack_ok,
        "elapsed_ms": elapsed_ms,
        "d_real": d_real,
        "d_recovered": result.get("recovered_private_key_int"),
    }