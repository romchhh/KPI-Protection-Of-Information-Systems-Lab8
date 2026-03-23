# Lab 8 — ECDSA Месенджер (абоненти 23 ↔ 24)

Захищений месенджер на основі **ECDH + AES-256-GCM** шифрування та **ECDSA** цифрового підпису. Реалізує гібридне шифрування, верифікацію підписів, а також демонстрацію атаки **nonce reuse** на ECDSA.

---

## Структура проєкту

```
Lab8/
├── main.py               # Точка входу CLI
├── requirements.txt
├── data/
│   ├── keys/             # PEM-ключі абонентів
│   ├── messages/         # Inbox (JSONL)
│   └── results/          # CSV benchmark-результати
└── src/
    ├── cli.py            # Команди CLI (argparse)
    ├── crypto.py         # ECDH, AES-GCM, ECDSA, EncryptedPacket
    ├── keyring.py        # Генерація та зберігання ключів
    ├── messaging.py      # Збереження/зчитування пакетів
    ├── attack.py         # Атака nonce reuse на ECDSA
    └── benchmark.py      # Timing benchmark по кривих і розмірах
```

---

## Встановлення

```bash
pip install cryptography
```

---

## Використання

### Генерація ключів

```bash
python main.py init
python main.py init --curve secp384r1
```

### Відправка повідомлення

```bash
python main.py send --from 23 --to 24 --message "Привіт!"
```

### Отримання повідомлень

```bash
python main.py receive --user 24
```

### Демонстраційний обмін 23 ↔ 24

```bash
python main.py demo-exchange
```

### Демонстрація атаки nonce reuse

```bash
python main.py attack-demo
python main.py attack-demo --curve secp384r1 --msg-size 512
```

### Benchmark

```bash
python main.py benchmark
python main.py benchmark --iterations 50
```

---

## Криптографічна схема

```
Відправник (23)                          Отримувач (24)
───────────────                          ──────────────
Генерує ефемерну пару ECDH
eph_priv, eph_pub

ECDH(eph_priv, pub_24) → shared_secret
HKDF(shared_secret) → AES-256 ключ
AES-256-GCM(message) → ciphertext

ECDSA(priv_23, payload) → signature

──── { eph_pub, nonce, ciphertext, signature } ────►

                                         ECDSA.verify(pub_23, signature) ✓
                                         ECDH(priv_24, eph_pub) → shared_secret
                                         HKDF(shared_secret) → AES-256 ключ
                                         AES-256-GCM.decrypt → plaintext
```

---

## Підтримувані криві

| Крива      | Розмір ключа | Рівень безпеки |
|------------|-------------|----------------|
| secp256r1  | 256 біт     | ~128 біт       |
| secp384r1  | 384 біт     | ~192 біт       |
| secp521r1  | 521 біт     | ~260 біт       |

---

## Атака: повторне використання nonce (nonce reuse)

Якщо два підписи ECDSA створено з однаковим `k`:

```
k  = (z1 - z2) · (s1 - s2)⁻¹  mod n
d  = (s1 · k - z1) · r⁻¹      mod n
```

Приватний ключ відновлюється **аналітично за O(1)** без brute-force.

---

## Формат пакету (JSON)

```json
{
  "sender": "23",
  "recipient": "24",
  "sent_at": "2025-01-01T12:00:00Z",
  "ephemeral_public_key_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "nonce_b64": "base64...",
  "ciphertext_b64": "base64...",
  "signature_b64": "base64...",
  "curve": "secp256r1"
}
```

---

## Автор

КПІ — Захист інформаційних систем, Лабораторна робота №8, Федонюк Роман, ІО-24