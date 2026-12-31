#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Симметричное аутентифицированное шифрование и асимметричные конверты Диффи-Хеллмана.

Учебная схема Encrypt-then-MAC на основе HMAC-SHA-256 (только стандартная библиотека):
- из общего секрета K выводится мастер-ключ;
- из мастер-ключа выводятся ключ шифрования и ключ аутентификации;
- шифрование — XOR с потоком блоков HMAC-SHA-256(enc_key, nonce || counter);
- тег — HMAC-SHA-256(mac_key, aad || nonce || ciphertext), проверяется через compare_digest.

Дополнительно реализованы асимметричные конверты: отправитель генерирует одноразовый
приватный ключ b, вычисляет B = g^b mod p и общий секрет K = A^b mod p по открытому
ключу получателя A; получатель восстанавливает K = B^a mod p своим приватным ключом a.
Это учебная демонстрация идеи из методички; в промышленных системах применяются
стандартизованные AEAD (AES-GCM, ChaCha20-Poly1305) и проверенные протоколы (TLS).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

from dh import (
    DEFAULT_G,
    DEFAULT_P,
    Certificate,
    DHKeyPair,
    generate_private_key,
    shared_secret,
    validate_parameters,
)

NONCE_SIZE = 16
TAG_SIZE = 32
MAX_PLAINTEXT_SIZE = 16 * 1024 * 1024


class AuthenticationError(ValueError):
    """Ошибка проверки целостности/подлинности шифротекста."""


def _require_bytes(value: Any, what: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(f"{what} должен быть объектом bytes")
    return bytes(value)


def derive_keys(master: bytes, context: bytes = b"") -> tuple[bytes, bytes]:
    """Вывести пару ключей (enc_key, mac_key) из мастер-ключа и контекста."""
    master = _require_bytes(master, "мастер-ключ")
    context = _require_bytes(context, "контекст")
    if len(master) < 16:
        raise ValueError("мастер-ключ слишком короткий (нужно не менее 16 байт)")
    enc_key = hmac.new(master, b"enc|" + context, hashlib.sha256).digest()
    mac_key = hmac.new(master, b"mac|" + context, hashlib.sha256).digest()
    return enc_key, mac_key


def derive_session_key(shared_secret_value: int, context: bytes) -> bytes:
    """Вывести мастер-ключ сессии из общего секрета Диффи-Хеллмана."""
    if not isinstance(shared_secret_value, int) or isinstance(shared_secret_value, bool):
        raise ValueError("общий секрет должен быть целым числом")
    if shared_secret_value <= 1:
        raise ValueError("общий секрет должен быть больше 1")
    context = _require_bytes(context, "контекст")
    raw = shared_secret_value.to_bytes(max(1, (shared_secret_value.bit_length() + 7) // 8), "big")
    return hmac.new(raw, b"dh-session-v1|" + context, hashlib.sha256).digest()


def derive_subkey(master: bytes, label: bytes) -> bytes:
    """Вывести подключ для отдельного канала/направления (например, FTP-данных)."""
    master = _require_bytes(master, "мастер-ключ")
    label = _require_bytes(label, "метка")
    if len(master) < 16:
        raise ValueError("мастер-ключ слишком короткий (нужно не менее 16 байт)")
    return hmac.new(master, b"subkey-v1|" + label, hashlib.sha256).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    chunks: list[bytes] = []
    produced = 0
    counter = 0
    while produced < length:
        block = hmac.new(
            enc_key,
            b"keystream-v1|" + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        chunks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(chunks)[:length]


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _compute_tag(mac_key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    mac = hmac.new(mac_key, b"tag-v1|", hashlib.sha256)
    mac.update(len(aad).to_bytes(8, "big"))
    mac.update(aad)
    mac.update(nonce)
    mac.update(ciphertext)
    return mac.digest()


def seal(master: bytes, plaintext: bytes, aad: bytes = b"") -> dict[str, str]:
    """Зашифровать bytes и вернуть конверт {nonce, ciphertext, tag} в hex."""
    plaintext = _require_bytes(plaintext, "открытый текст")
    aad = _require_bytes(aad, "aad")
    if len(plaintext) > MAX_PLAINTEXT_SIZE:
        raise ValueError("сообщение слишком большое")
    enc_key, mac_key = derive_keys(master)
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = _xor_bytes(plaintext, _keystream(enc_key, nonce, len(plaintext)))
    tag = _compute_tag(mac_key, nonce, ciphertext, aad)
    return {
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
        "tag": tag.hex(),
    }


def _parse_hex_field(sealed: dict[str, Any], key: str, expected_size: int | None = None) -> bytes:
    raw = sealed.get(key)
    if not isinstance(raw, str):
        raise AuthenticationError(f"в шифрованном конверте отсутствует поле {key!r}")
    try:
        value = bytes.fromhex(raw)
    except ValueError as error:
        raise AuthenticationError(f"поле {key!r} не является корректным hex") from error
    if expected_size is not None and len(value) != expected_size:
        raise AuthenticationError(
            f"поле {key!r} должно иметь длину {expected_size} байт, получено {len(value)}"
        )
    return value


def open_sealed(master: bytes, sealed: Any, aad: bytes = b"") -> bytes:
    """Проверить тег и расшифровать конверт, созданный функцией seal."""
    aad = _require_bytes(aad, "aad")
    if not isinstance(sealed, dict):
        raise AuthenticationError("шифрованный конверт должен быть JSON-объектом")
    nonce = _parse_hex_field(sealed, "nonce", NONCE_SIZE)
    ciphertext = _parse_hex_field(sealed, "ciphertext")
    tag = _parse_hex_field(sealed, "tag", TAG_SIZE)
    if len(ciphertext) > MAX_PLAINTEXT_SIZE:
        raise AuthenticationError("шифротекст слишком большой")
    enc_key, mac_key = derive_keys(master)
    expected_tag = _compute_tag(mac_key, nonce, ciphertext, aad)
    if not hmac.compare_digest(tag, expected_tag):
        raise AuthenticationError("неверный тег аутентификации: данные повреждены или ключ неверен")
    return _xor_bytes(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))


def seal_json(master: bytes, obj: Any, aad: bytes = b"") -> dict[str, str]:
    """Сериализовать объект в JSON (UTF-8) и зашифровать."""
    plaintext = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return seal(master, plaintext, aad)


def open_json(master: bytes, sealed: Any, aad: bytes = b"") -> Any:
    """Расшифровать конверт и разобрать JSON."""
    plaintext = open_sealed(master, sealed, aad)
    try:
        return json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuthenticationError("расшифрованные данные не являются корректным JSON") from error


def _parse_hex_int(data: dict[str, Any], key: str) -> int:
    raw = data.get(key)
    if not isinstance(raw, str) or not raw.strip():
        raise AuthenticationError(f"в асимметричном конверте отсутствует поле {key!r}")
    try:
        value = int(raw.strip(), 16)
    except ValueError as error:
        raise AuthenticationError(f"поле {key!r} не является корректным hex-числом") from error
    if value < 0:
        raise AuthenticationError(f"поле {key!r} не может быть отрицательным")
    return value


def _asym_context(recipient_fingerprint: str) -> bytes:
    return f"dh-asym-v1|{recipient_fingerprint}".encode("ascii")


def seal_asymmetric(recipient: Certificate, plaintext: bytes) -> dict[str, Any]:
    """Зашифровать сообщение только открытым ключом получателя (одноразовый DH).

    Отправитель выбирает случайный b, вычисляет B = g^b mod p и K = A^b mod p.
    Конверт содержит B, p, g, отпечаток получателя и симметричный шифротекст.
    """
    if not isinstance(recipient, Certificate):
        raise ValueError("recipient должен быть объектом Certificate")
    plaintext = _require_bytes(plaintext, "открытый текст")
    if len(plaintext) > MAX_PLAINTEXT_SIZE:
        raise ValueError("сообщение слишком большое")
    p, g, public = recipient.p, recipient.g, recipient.public
    validate_parameters(p, g)
    ephemeral_private = generate_private_key(p)
    ephemeral_public = pow(g, ephemeral_private, p)
    # Если одноразовый открытый ключ тривиален, выбираем другой b.
    attempts = 0
    while ephemeral_public in (0, 1, p - 1) and attempts < 100:
        ephemeral_private = generate_private_key(p)
        ephemeral_public = pow(g, ephemeral_private, p)
        attempts += 1
    if ephemeral_public in (0, 1, p - 1):
        raise ValueError("не удалось подобрать нетривиальный одноразовый ключ")
    secret = shared_secret(ephemeral_private, public, p)
    context = _asym_context(recipient.fingerprint)
    master = derive_session_key(secret, context)
    sealed = seal(master, plaintext, aad=context)
    return {
        "type": "dh-asym",
        "version": 1,
        "recipient": recipient.fingerprint,
        "p": hex(p),
        "g": hex(g),
        "B": hex(ephemeral_public),
        "sealed": sealed,
    }


def open_asymmetric(keypair: DHKeyPair, envelope: Any) -> bytes:
    """Расшифровать асимметричный конверт приватным ключом получателя."""
    if not isinstance(keypair, DHKeyPair):
        raise ValueError("keypair должен быть объектом DHKeyPair")
    if not isinstance(envelope, dict):
        raise AuthenticationError("асимметричный конверт должен быть JSON-объектом")
    if envelope.get("type") != "dh-asym" or envelope.get("version") != 1:
        raise AuthenticationError("неподдерживаемый формат асимметричного конверта")
    recipient_fp = envelope.get("recipient")
    if not isinstance(recipient_fp, str) or recipient_fp != keypair.fingerprint:
        raise AuthenticationError("конверт адресован другому получателю (не совпал отпечаток)")
    p = _parse_hex_int(envelope, "p")
    g = _parse_hex_int(envelope, "g")
    if p != keypair.p or g != keypair.g:
        raise AuthenticationError("параметры p, g в конверте не совпадают с ключом получателя")
    ephemeral_public = _parse_hex_int(envelope, "B")
    try:
        secret = shared_secret(keypair.private, ephemeral_public, p)
    except ValueError as error:
        raise AuthenticationError(f"некорректный одноразовый открытый ключ B: {error}") from error
    context = _asym_context(recipient_fp)
    master = derive_session_key(secret, context)
    return open_sealed(master, envelope.get("sealed"), aad=context)


__all__ = [
    "AuthenticationError",
    "derive_keys",
    "derive_session_key",
    "derive_subkey",
    "seal",
    "open_sealed",
    "seal_json",
    "open_json",
    "seal_asymmetric",
    "open_asymmetric",
]
