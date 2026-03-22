from __future__ import annotations

from pathlib import Path
from .crypto_worker import (
    generate_keypair, serialize_private_key, serialize_public_key,
    load_private_key, load_public_key, DEFAULT_CURVE,
)


KEYS_DIR = Path("data/keys")


def _priv_path(user_id: str) -> Path:
    return KEYS_DIR / f"user_{user_id}_private.pem"


def _pub_path(user_id: str) -> Path:
    return KEYS_DIR / f"user_{user_id}_public.pem"


def init_user(user_id: str, curve_name: str = DEFAULT_CURVE) -> None:
    """Генерує та зберігає ключову пару для абонента."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    priv, pub = generate_keypair(curve_name)
    _priv_path(user_id).write_bytes(serialize_private_key(priv))
    _pub_path(user_id).write_bytes(serialize_public_key(pub))
    print(f"[init] Абонент {user_id}: ключі згенеровано ({curve_name})")
    print(f"       {_priv_path(user_id)}")
    print(f"       {_pub_path(user_id)}")


def get_private_key(user_id: str):
    return load_private_key(_priv_path(user_id).read_bytes())


def get_public_key(user_id: str):
    return load_public_key(_pub_path(user_id).read_bytes())


def keys_exist(user_id: str) -> bool:
    return _priv_path(user_id).exists() and _pub_path(user_id).exists()