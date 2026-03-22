from __future__ import annotations

import argparse
from src.keyring import init_user, get_private_key, get_public_key, keys_exist
from src.crypto_worker import encrypt_and_sign, verify_and_decrypt, DEFAULT_CURVE
from src.messaging import save_packet, load_packets
from src.attack import demo_attack
from src.benchmark import run_benchmark


USERS = ["23", "24"]
DEFAULT_CURVE_NAME = DEFAULT_CURVE


def cmd_init(args) -> None:
    for user_id in USERS:
        init_user(user_id, args.curve)
    print("\n[init] Ключі абонентів 23 та 24 згенеровано.")


def cmd_send(args) -> None:
    sender = args.sender
    recipient = args.recipient

    if not keys_exist(sender) or not keys_exist(recipient):
        print("[error] Спочатку виконайте: python main.py init")
        return

    priv = get_private_key(sender)
    pub_rec = get_public_key(recipient)

    packet = encrypt_and_sign(
        args.message, sender, recipient, priv, pub_rec, args.curve)
    save_packet(packet)

    print(f"[send] {sender} → {recipient}")
    print(f"       Підпис: {packet.signature_b64[:40]}...")
    print(f"       Шифротекст: {packet.ciphertext_b64[:40]}...")
    print(f"       Пакет збережено у inbox_{recipient}.jsonl")


def cmd_receive(args) -> None:
    user_id = args.user
    packets = load_packets(user_id)

    if not packets:
        print(f"[receive] Inbox абонента {user_id} порожній.")
        return

    print(f"[receive] Абонент {user_id}: {len(packets)} повідомлень\n")

    priv = get_private_key(user_id)
    for i, packet in enumerate(packets, 1):
        pub_sender = get_public_key(packet.sender)
        plaintext, sig_valid = verify_and_decrypt(packet, pub_sender, priv)
        print(f"  [{i}] Від: {packet.sender} | {packet.sent_at}")
        print(f"       signature_valid: {sig_valid}")
        print(f"       Повідомлення: {plaintext}\n")


def cmd_demo_exchange(args) -> None:
    print("=" * 60)
    print("Демонстраційний взаємний обмін 23 ↔ 24")
    print("=" * 60)

    if not keys_exist("23") or not keys_exist("24"):
        print("[demo] Ініціалізація ключів...")
        init_user("23", DEFAULT_CURVE_NAME)
        init_user("24", DEFAULT_CURVE_NAME)

    priv23 = get_private_key("23")
    pub23 = get_public_key("23")
    priv24 = get_private_key("24")
    pub24 = get_public_key("24")

    msg_23 = "Привіт, абоненте 24! Це захищене повідомлення з месенджера."
    msg_24 = "Відповідь абонента 24 для абонента 23. ECDSA підпис підтверджено!"

    print(f"\n[23→24] Повідомлення: '{msg_23}'")
    pkt_23_24 = encrypt_and_sign(msg_23, "23", "24", priv23, pub24)
    plain_24, valid_24 = verify_and_decrypt(pkt_23_24, pub23, priv24)
    print(f"        Відновлено : '{plain_24}'")
    print(f"        signature_valid: {valid_24}")

    print(f"\n[24→23] Повідомлення: '{msg_24}'")
    pkt_24_23 = encrypt_and_sign(msg_24, "24", "23", priv24, pub23)
    plain_23, valid_23 = verify_and_decrypt(pkt_24_23, pub24, priv23)
    print(f"        Відновлено : '{plain_23}'")
    print(f"        signature_valid: {valid_23}")

    print("\n[demo] Взаємний обмін завершено успішно.")


def cmd_attack_demo(args) -> None:
    print(f"[attack] Демонстрація атаки nonce reuse")
    print(f"         Крива: {args.curve}, msg_size: {args.msg_size} байт\n")
    result = demo_attack(args.curve, args.msg_size)
    print(f"  attack_successful : {result['attack_successful']}")
    print(f"  elapsed_ms        : {result['elapsed_ms']:.4f} ms")
    print(f"  d_real == d_rec   : {result['d_real'] == result['d_recovered']}")
    print(f"\n  Висновок: повторне використання nonce дозволяє відновити")
    print(f"  приватний ключ аналітично за O(1) — без brute-force.")


def cmd_benchmark(args) -> None:
    print(f"[bench] Запуск benchmark, ітерацій: {args.iterations}")
    run_benchmark(args.iterations)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py",
        description="Lab 8 — ECDSA месенджер (абоненти 23 ↔ 24)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="Генерація ключових пар абонентів 23 та 24")
    pi.add_argument("--curve", default=DEFAULT_CURVE_NAME,
                    choices=["secp256r1", "secp384r1", "secp521r1"])
    pi.set_defaults(func=cmd_init)

    ps = sub.add_parser("send", help="Відправити повідомлення")
    ps.add_argument("--from", dest="sender", required=True,
                    choices=["23", "24"])
    ps.add_argument("--to", dest="recipient", required=True,
                    choices=["23", "24"])
    ps.add_argument("--message", required=True)
    ps.add_argument("--curve", default=DEFAULT_CURVE_NAME)
    ps.set_defaults(func=cmd_send)

    pr = sub.add_parser("receive", help="Отримати повідомлення")
    pr.add_argument("--user", required=True, choices=["23", "24"])
    pr.set_defaults(func=cmd_receive)

    pd = sub.add_parser("demo-exchange",
                        help="Демонстраційний взаємний обмін 23 ↔ 24")
    pd.set_defaults(func=cmd_demo_exchange)

    pa = sub.add_parser("attack-demo", help="Демонстрація атаки nonce reuse")
    pa.add_argument("--curve", default="secp256r1",
                    choices=["secp256r1", "secp384r1", "secp521r1"])
    pa.add_argument("--msg-size", type=int, default=256)
    pa.set_defaults(func=cmd_attack_demo)

    pb = sub.add_parser("benchmark", help="Автоматизований benchmark")
    pb.add_argument("--iterations", type=int, default=100)
    pb.set_defaults(func=cmd_benchmark)

    return p