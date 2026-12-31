#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Протокол Диффи-Хеллмана: параметры, ключи, сертификаты и список разрешённых клиентов.

Модуль не зависит от сети и других модулей проекта. Он реализует:
- проверку простоты модуля p тестом Миллера — Рабина;
- генерацию приватного ключа и вычисление открытого ключа;
- вычисление общего секрета K = peer_public^private mod p;
- сохранение/загрузку ключевых пар и открытых сертификатов в текстовые JSON-файлы;
- отпечаток открытого ключа (SHA-256) и проверку сертификата по allowlist.

По умолчанию используется безопасная группа 14 из RFC 3526 (2048 бит, g = 2).
Для учебных демонстраций и тестов можно передать маленькие p и g (например, 23 и 5).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

# Группа 14 RFC 3526 (2048-битный MODP, безопасный простой p, g = 2).
DEFAULT_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DEFAULT_G = 2

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


class CertificateRejected(ValueError):
    """Сертификат клиента не прошёл проверку по списку разрешённых."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@lru_cache(maxsize=64)
def is_probable_prime(n: int) -> bool:
    """Вероятностная проверка простоты Миллера — Рабина (детерминирована для малых n)."""
    if not _is_int(n) or n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    # n - 1 = d * 2^s, d нечётно.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    # Для 2048-битных чисел 16 раундов дают пренебрежимо малую вероятность ошибки.
    for base in _SMALL_PRIMES:
        if base >= n:
            continue
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def validate_parameters(p: int, g: int) -> None:
    """Проверить параметры Диффи-Хеллмана: p — простое нечётное, 2 <= g <= p - 2."""
    if not _is_int(p) or not _is_int(g):
        raise ValueError("параметры p и g должны быть целыми числами")
    if p < 5 or p % 2 == 0:
        raise ValueError("модуль p должен быть нечётным целым числом не меньше 5")
    if not is_probable_prime(p):
        raise ValueError("модуль p должен быть простым числом")
    if not 2 <= g <= p - 2:
        raise ValueError("генератор g должен удовлетворять условию 2 <= g <= p - 2")


def generate_private_key(p: int) -> int:
    """Сгенерировать случайный приватный ключ в диапазоне [2, p - 2]."""
    if not _is_int(p) or p < 5 or p % 2 == 0 or not is_probable_prime(p):
        raise ValueError("модуль p должен быть простым нечётным числом не меньше 5")
    return secrets.randbelow(p - 3) + 2


def validate_private_key(private: int, p: int) -> None:
    if not _is_int(private) or not 2 <= private <= p - 2:
        raise ValueError("приватный ключ должен быть целым числом в диапазоне 2..p-2")


def validate_public_value(public: int, p: int) -> None:
    if not _is_int(public) or not 2 <= public <= p - 2:
        raise ValueError("открытый ключ должен быть целым числом в диапазоне 2..p-2")


def public_key(private: int, g: int, p: int) -> int:
    """Вычислить открытый ключ A = g^private mod p."""
    validate_parameters(p, g)
    validate_private_key(private, p)
    value = pow(g, private, p)
    if value in (0, 1, p - 1):
        raise ValueError("получен тривиальный открытый ключ; выберите другой приватный ключ")
    return value


def shared_secret(private: int, peer_public: int, p: int) -> int:
    """Вычислить общий секрет K = peer_public^private mod p."""
    if not _is_int(p) or p < 5 or p % 2 == 0 or not is_probable_prime(p):
        raise ValueError("модуль p должен быть простым нечётным числом не меньше 5")
    validate_private_key(private, p)
    validate_public_value(peer_public, p)
    secret = pow(peer_public, private, p)
    if secret in (0, 1, p - 1):
        raise ValueError("общий секрет тривиален (0, 1 или p-1); соединение отклонено")
    return secret


def validate_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("имя должно быть строкой")
    name = name.strip()
    if not name:
        raise ValueError("имя не должно быть пустым")
    if len(name) > 128 or any(ord(ch) < 32 for ch in name):
        raise ValueError("имя должно быть короче 128 символов и не содержать управляющих символов")
    return name


def _to_hex(value: int) -> str:
    return hex(value)


def _parse_int_field(data: dict[str, Any], key: str) -> int:
    if key not in data:
        raise ValueError(f"в файле отсутствует поле {key!r}")
    raw = data[key]
    if _is_int(raw):
        value = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError(f"поле {key!r} пустое")
        try:
            value = int(text, 0)
        except ValueError as error:
            raise ValueError(f"поле {key!r} не является целым числом: {raw!r}") from error
    else:
        raise ValueError(f"поле {key!r} должно быть целым числом или строкой")
    if value < 0:
        raise ValueError(f"поле {key!r} не может быть отрицательным")
    return value


def _key_fingerprint(p: int, g: int, public: int) -> str:
    canonical = f"dh-v1|p={p:x}|g={g:x}|public={public:x}".encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class Certificate:
    """Открытый ключ (сертификат) участника: имя, p, g и открытое значение."""

    name: str
    p: int
    g: int
    public: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", validate_name(self.name))
        validate_parameters(self.p, self.g)
        validate_public_value(self.public, self.p)

    @property
    def fingerprint(self) -> str:
        return _key_fingerprint(self.p, self.g, self.public)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "dh-public-key",
            "version": 1,
            "name": self.name,
            "p": _to_hex(self.p),
            "g": _to_hex(self.g),
            "public": _to_hex(self.public),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Certificate":
        if not isinstance(data, dict):
            raise ValueError("сертификат должен быть JSON-объектом")
        if data.get("type") not in (None, "dh-public-key", "dh-certificate"):
            raise ValueError(f"неизвестный тип сертификата: {data.get('type')!r}")
        if data.get("version", 1) != 1:
            raise ValueError(f"неподдерживаемая версия сертификата: {data.get('version')!r}")
        return cls(
            name=data.get("name", ""),
            p=_parse_int_field(data, "p"),
            g=_parse_int_field(data, "g"),
            public=_parse_int_field(data, "public"),
        )

    def save(self, path: str | os.PathLike[str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return target

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "Certificate":
        source = Path(path)
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise ValueError(f"файл сертификата {source} не является корректным JSON: {error}") from error
        except OSError as error:
            raise ValueError(f"не удалось прочитать сертификат {source}: {error}") from error
        try:
            return cls.from_dict(data)
        except ValueError as error:
            raise ValueError(f"некорректный сертификат {source}: {error}") from error


@dataclass(frozen=True)
class DHKeyPair:
    """Долговременная пара ключей Диффи-Хеллмана."""

    name: str
    p: int
    g: int
    private: int
    public: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", validate_name(self.name))
        validate_parameters(self.p, self.g)
        validate_private_key(self.private, self.p)
        validate_public_value(self.public, self.p)
        if pow(self.g, self.private, self.p) != self.public:
            raise ValueError("открытый ключ не соответствует приватному ключу")

    @classmethod
    def generate(cls, name: str = "client", p: int = DEFAULT_P, g: int = DEFAULT_G) -> "DHKeyPair":
        validate_parameters(p, g)
        for _ in range(1000):
            private = generate_private_key(p)
            public = pow(g, private, p)
            if public in (0, 1, p - 1):
                continue
            return cls(name=name, p=p, g=g, private=private, public=public)
        raise RuntimeError("не удалось сгенерировать нетривиальную пару ключей")

    def certificate(self) -> Certificate:
        return Certificate(name=self.name, p=self.p, g=self.g, public=self.public)

    @property
    def fingerprint(self) -> str:
        return self.certificate().fingerprint

    def shared_secret(self, peer_public: int) -> int:
        return shared_secret(self.private, peer_public, self.p)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "dh-private-key",
            "version": 1,
            "name": self.name,
            "p": _to_hex(self.p),
            "g": _to_hex(self.g),
            "private": _to_hex(self.private),
            "public": _to_hex(self.public),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "DHKeyPair":
        if not isinstance(data, dict):
            raise ValueError("файл ключа должен быть JSON-объектом")
        if data.get("type") not in (None, "dh-private-key"):
            raise ValueError(f"неизвестный тип ключевого файла: {data.get('type')!r}")
        if data.get("version", 1) != 1:
            raise ValueError(f"неподдерживаемая версия ключевого файла: {data.get('version')!r}")
        return cls(
            name=data.get("name", ""),
            p=_parse_int_field(data, "p"),
            g=_parse_int_field(data, "g"),
            private=_parse_int_field(data, "private"),
            public=_parse_int_field(data, "public"),
        )

    def save(self, path: str | os.PathLike[str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "DHKeyPair":
        source = Path(path)
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise ValueError(f"файл ключа {source} не является корректным JSON: {error}") from error
        except OSError as error:
            raise ValueError(f"не удалось прочитать ключевой файл {source}: {error}") from error
        try:
            return cls.from_dict(data)
        except ValueError as error:
            raise ValueError(f"некорректный ключевой файл {source}: {error}") from error


def load_or_create_identity(
    key_file: str | os.PathLike[str],
    public_file: str | os.PathLike[str],
    name: str | None = None,
    *,
    create: bool = True,
    p: int = DEFAULT_P,
    g: int = DEFAULT_G,
) -> DHKeyPair:
    """Загрузить ключевую пару и синхронизировать публичный сертификат.

    Если key_file отсутствует и create=True, создаётся новая пара и оба файла
    (в этом случае name обязателен). Если key_file существует, он переиспользуется;
    публичный файл при необходимости обновляется из ключевой пары. Несовпадение
    существующего публичного файла с ключевой парой считается ошибкой.
    """
    key_path = Path(key_file)
    public_path = Path(public_file)
    if key_path.exists():
        keypair = DHKeyPair.load(key_path)
        if name is not None and keypair.name != name:
            # Имя из ключевого файла считается основным; явное другое имя — ошибка.
            raise ValueError(
                f"в ключевом файле {key_path} указано имя {keypair.name!r}, "
                f"а запрошено {name!r}"
            )
        expected = keypair.certificate()
        if public_path.exists():
            existing = Certificate.load(public_path)
            if existing != expected:
                raise ValueError(
                    f"публичный файл {public_path} не соответствует ключевому файлу {key_path}"
                )
        else:
            expected.save(public_path)
        return keypair
    if not create:
        raise ValueError(
            f"ключевой файл {key_path} не найден; сначала выполните генерацию ключей"
        )
    if public_path.exists():
        raise ValueError(
            f"публичный файл {public_path} уже существует, но ключевой файл {key_path} отсутствует"
        )
    if name is None:
        raise ValueError("для создания новой ключевой пары необходимо указать имя")
    keypair = DHKeyPair.generate(name=name, p=p, g=g)
    keypair.save(key_path)
    keypair.certificate().save(public_path)
    return keypair


def load_allowlist_certificates(path: str | os.PathLike[str]) -> list[Certificate]:
    """Прочитать список разрешённых сертификатов из JSON-файла."""
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"файл allowlist {source} не является корректным JSON: {error}") from error
    except OSError as error:
        raise ValueError(f"не удалось прочитать allowlist {source}: {error}") from error
    if not isinstance(data, dict) or data.get("type") != "dh-allowlist":
        raise ValueError("allowlist должен быть JSON-объектом с type = 'dh-allowlist'")
    if data.get("version", 1) != 1:
        raise ValueError(f"неподдерживаемая версия allowlist: {data.get('version')!r}")
    raw_certificates = data.get("certificates")
    if not isinstance(raw_certificates, list):
        raise ValueError("поле 'certificates' в allowlist должно быть списком")
    result: list[Certificate] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_certificates):
        try:
            certificate = Certificate.from_dict(raw)
        except ValueError as error:
            raise ValueError(f"некорректный сертификат № {index + 1} в allowlist: {error}") from error
        if certificate.fingerprint in seen:
            raise ValueError(f"дублирующийся сертификат в allowlist: {certificate.name!r}")
        seen.add(certificate.fingerprint)
        result.append(certificate)
    return result


def load_allowlist(path: str | os.PathLike[str]) -> dict[str, str]:
    """Вернуть отображение fingerprint -> разрешённое имя."""
    return {cert.fingerprint: cert.name for cert in load_allowlist_certificates(path)}


def save_allowlist(path: str | os.PathLike[str], certificates: list[Certificate]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "type": "dh-allowlist",
        "version": 1,
        "certificates": [certificate.to_dict() for certificate in certificates],
    }
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


def add_to_allowlist(path: str | os.PathLike[str], certificate: Certificate) -> bool:
    """Добавить сертификат в allowlist; вернуть True, если список изменился."""
    target = Path(path)
    certificates = load_allowlist_certificates(target) if target.exists() else []
    for existing in certificates:
        if existing.fingerprint == certificate.fingerprint:
            if existing.name != certificate.name:
                raise ValueError(
                    f"ключ уже разрешён под именем {existing.name!r}, "
                    f"нельзя добавить его как {certificate.name!r}"
                )
            return False
    certificates.append(certificate)
    save_allowlist(target, certificates)
    return True


def check_certificate(certificate: Certificate, allowlist: dict[str, str]) -> str:
    """Проверить сертификат по allowlist; вернуть разрешённое имя или выбросить ошибку."""
    allowed_name = allowlist.get(certificate.fingerprint)
    if allowed_name is None:
        raise CertificateRejected(
            f"сертификат клиента {certificate.name!r} "
            f"(отпечаток {certificate.fingerprint[:16]}…) не входит в список разрешённых"
        )
    if allowed_name != certificate.name:
        raise CertificateRejected(
            f"имя в сертификате {certificate.name!r} не совпадает с разрешённым именем "
            f"{allowed_name!r} для этого ключа"
        )
    return allowed_name


__all__ = [
    "DEFAULT_P",
    "DEFAULT_G",
    "CertificateRejected",
    "is_probable_prime",
    "validate_parameters",
    "generate_private_key",
    "validate_private_key",
    "validate_public_value",
    "public_key",
    "shared_secret",
    "validate_name",
    "Certificate",
    "DHKeyPair",
    "load_or_create_identity",
    "load_allowlist_certificates",
    "load_allowlist",
    "save_allowlist",
    "add_to_allowlist",
    "check_certificate",
]
