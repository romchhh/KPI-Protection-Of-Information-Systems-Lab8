from __future__ import annotations

import json
from pathlib import Path
from src.crypto_worker import EncryptedPacket


MESSAGES_DIR = Path("data/messages")


def _inbox_path(user_id: str) -> Path:
    MESSAGES_DIR.mkdir(parents=True, exist_ok=True)
    return MESSAGES_DIR / f"inbox_{user_id}.jsonl"


def save_packet(packet: EncryptedPacket) -> None:
    """Зберігає зашифрований пакет у вхідну скриньку отримувача."""
    path = _inbox_path(packet.recipient)
    with open(path, "a", encoding="utf-8") as f:
        f.write(packet.to_json().replace("\n", " ") + "\n")


def load_packets(user_id: str):
    """Завантажує всі пакети зі вхідної скриньки абонента."""
    path = _inbox_path(user_id)
    if not path.exists():
        return []
    packets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            packets.append(EncryptedPacket.from_json(line))
    return packets