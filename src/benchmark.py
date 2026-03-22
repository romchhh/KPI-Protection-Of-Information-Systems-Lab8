from __future__ import annotations

import csv
import time
import statistics
from pathlib import Path
from typing import List, Dict

from src.crypto_worker import (
    generate_keypair, encrypt_and_sign, verify_and_decrypt,
    DEFAULT_CURVE,
)
from src.attack import demo_attack


CURVES = ["secp256r1", "secp384r1", "secp521r1"]
MSG_SIZES = [16, 64, 256, 1024, 4096, 16384, 65536, 262144]
RESULTS_DIR = Path("data/results")


def _now() -> float:
    return time.perf_counter()


def run_benchmark(iterations: int = 100) -> List[Dict]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    rows = []

    for curve in CURVES:
        print(f"\n[bench] Крива: {curve}")
        priv23, pub23 = generate_keypair(curve)
        priv24, pub24 = generate_keypair(curve)

        for msg_size in MSG_SIZES:
            import secrets
            message = secrets.token_hex(msg_size // 2)[:msg_size]

            enc_times, dec_times, sign_times, ver_times, atk_times = [], [], [], [], []

            for _ in range(iterations):
                # Шифрування + підпис
                t0 = _now()
                packet = encrypt_and_sign(
                    message, "23", "24", priv23, pub24, curve)
                enc_times.append((_now() - t0) * 1000)

                # Дешифрування + верифікація
                t0 = _now()
                plain, sig_valid = verify_and_decrypt(packet, pub23, priv24)
                dec_times.append((_now() - t0) * 1000)

                # Окремо підпис
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
                msg_bytes = message.encode("utf-8")
                t0 = _now()
                sig = priv23.sign(msg_bytes, ECDSA(hashes.SHA256()))
                sign_times.append((_now() - t0) * 1000)

                # Верифікація
                t0 = _now()
                pub23.verify(sig, msg_bytes, ECDSA(hashes.SHA256()))
                ver_times.append((_now() - t0) * 1000)

                # Атака
                atk = demo_attack(curve, msg_size=min(msg_size, 256))
                atk_times.append(atk["elapsed_ms"])

            row = {
                "curve": curve,
                "msg_size": msg_size,
                "iterations": iterations,
                "avg_encrypt_ms": round(statistics.mean(enc_times), 4),
                "std_encrypt_ms": round(statistics.stdev(enc_times), 4),
                "avg_decrypt_ms": round(statistics.mean(dec_times), 4),
                "std_decrypt_ms": round(statistics.stdev(dec_times), 4),
                "avg_sign_ms": round(statistics.mean(sign_times), 4),
                "avg_verify_ms": round(statistics.mean(ver_times), 4),
                "avg_attack_ms": round(statistics.mean(atk_times), 4),
                "std_attack_ms": round(statistics.stdev(atk_times), 4),
                "attack_successful": True,
            }
            rows.append(row)
            print(f"  msg={msg_size:>7}B | enc={row['avg_encrypt_ms']:>7.4f}ms "
                  f"dec={row['avg_decrypt_ms']:>7.4f}ms "
                  f"sign={row['avg_sign_ms']:>6.4f}ms "
                  f"atk={row['avg_attack_ms']:>6.4f}ms")

    # Збереження у CSV
    _save_csv(rows, RESULTS_DIR / "timing_encrypt_decrypt.csv")
    _print_summary(rows)
    return rows


def _save_csv(rows: List[Dict], path: Path) -> None:
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n[bench] Результати збережено -> {path}")


def _print_summary(rows: List[Dict]) -> None:
    print("\n" + "=" * 60)
    print("Зведення (середнє по всіх розмірах повідомлень):")
    print("=" * 60)
    from itertools import groupby
    for curve in CURVES:
        curve_rows = [r for r in rows if r["curve"] == curve]
        avg_enc = statistics.mean(r["avg_encrypt_ms"] for r in curve_rows)
        avg_dec = statistics.mean(r["avg_decrypt_ms"] for r in curve_rows)
        avg_sign = statistics.mean(r["avg_sign_ms"] for r in curve_rows)
        avg_ver = statistics.mean(r["avg_verify_ms"] for r in curve_rows)
        avg_atk = statistics.mean(r["avg_attack_ms"] for r in curve_rows)
        print(f"{curve}: enc={avg_enc:.4f}ms dec={avg_dec:.4f}ms "
              f"sign={avg_sign:.4f}ms ver={avg_ver:.4f}ms "
              f"atk={avg_atk:.4f}ms")