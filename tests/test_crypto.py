# -*- coding: utf-8 -*-
"""Тесты симметричного AEAD-конверта и асимметричных конвертов Диффи-Хеллмана."""

from __future__ import annotations

import unittest

from crypto import (
    AuthenticationError,
    derive_keys,
    derive_session_key,
    derive_subkey,
    open_asymmetric,
    open_json,
    open_sealed,
    seal,
    seal_asymmetric,
    seal_json,
)
from dh import DHKeyPair

MASTER = bytes(range(32))


class SymmetricEnvelopeTests(unittest.TestCase):
    def test_roundtrip_bytes_and_unicode_json(self) -> None:
        for plaintext in (b"", b"hello", bytes(range(256)), "Привет, мир!".encode("utf-8")):
            envelope = seal(MASTER, plaintext)
            self.assertEqual(set(envelope), {"nonce", "ciphertext", "tag"})
            self.assertEqual(len(bytes.fromhex(envelope["nonce"])), 16)
            self.assertEqual(len(bytes.fromhex(envelope["tag"])), 32)
            self.assertEqual(open_sealed(MASTER, envelope), plaintext)
        obj = {"text": "Сообщение", "numbers": [1, 2, 3], "nested": {"ok": True}}
        sealed = seal_json(MASTER, obj)
        self.assertEqual(open_json(MASTER, sealed), obj)

    def test_nonce_is_random_and_ciphertext_differs(self) -> None:
        first = seal(MASTER, b"same message")
        second = seal(MASTER, b"same message")
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])
        self.assertNotEqual(first["tag"], second["tag"])
        self.assertEqual(open_sealed(MASTER, first), open_sealed(MASTER, second))

    def test_key_and_context_separation(self) -> None:
        enc1, mac1 = derive_keys(MASTER, b"ctx")
        enc2, mac2 = derive_keys(MASTER, b"ctx")
        enc3, mac3 = derive_keys(MASTER, b"other")
        self.assertEqual((enc1, mac1), (enc2, mac2))
        self.assertNotEqual(enc1, mac1)
        self.assertNotEqual(enc1, enc3)
        self.assertNotEqual(mac1, mac3)
        self.assertNotEqual(derive_subkey(MASTER, b"a"), derive_subkey(MASTER, b"b"))
        self.assertEqual(derive_subkey(MASTER, b"a"), derive_subkey(MASTER, b"a"))
        self.assertEqual(derive_session_key(12345, b"ctx"), derive_session_key(12345, b"ctx"))
        self.assertNotEqual(derive_session_key(12345, b"ctx"), derive_session_key(12345, b"other"))
        self.assertNotEqual(derive_session_key(12345, b"ctx"), derive_session_key(12346, b"ctx"))

    def test_wrong_key_aad_and_tampering_rejected(self) -> None:
        envelope = seal(MASTER, b"secret", aad=b"context")
        with self.assertRaises(AuthenticationError):
            open_sealed(bytes(32), envelope, aad=b"context")
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, envelope, aad=b"other")
        for field in ("nonce", "ciphertext", "tag"):
            tampered = dict(envelope)
            raw = bytearray.fromhex(tampered[field])
            raw[0] ^= 0x01
            tampered[field] = raw.hex()
            with self.assertRaises(AuthenticationError, msg=field):
                open_sealed(MASTER, tampered, aad=b"context")

    def test_malformed_envelopes_rejected(self) -> None:
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, "not a dict")
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, {})
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, {"nonce": "zz", "ciphertext": "", "tag": "00" * 32})
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, {"nonce": "00" * 16, "ciphertext": "zz", "tag": "00" * 32})
        with self.assertRaises(AuthenticationError):
            open_sealed(MASTER, {"nonce": "00" * 16, "ciphertext": "", "tag": "00" * 31})
        with self.assertRaises(ValueError):
            derive_keys(b"short", b"")
        with self.assertRaises(ValueError):
            derive_session_key(1, b"")
        with self.assertRaises(ValueError):
            seal(MASTER, "text")  # type: ignore[arg-type]


class AsymmetricEnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.alice = DHKeyPair.generate("alice")
        cls.bob = DHKeyPair.generate("bob")

    def test_roundtrip_only_with_recipient_private_key(self) -> None:
        plaintext = "Асимметричное сообщение: только для Боба".encode("utf-8")
        envelope = seal_asymmetric(self.bob.certificate(), plaintext)
        self.assertEqual(envelope["type"], "dh-asym")
        self.assertEqual(envelope["recipient"], self.bob.fingerprint)
        self.assertNotIn("private", envelope)
        self.assertEqual(open_asymmetric(self.bob, envelope), plaintext)
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.alice, envelope)

    def test_ephemeral_key_is_fresh(self) -> None:
        first = seal_asymmetric(self.bob.certificate(), b"one")
        second = seal_asymmetric(self.bob.certificate(), b"two")
        self.assertNotEqual(first["B"], second["B"])
        self.assertNotEqual(first["sealed"]["nonce"], second["sealed"]["nonce"])

    def test_tampering_and_wrong_recipient_fingerprint_rejected(self) -> None:
        envelope = seal_asymmetric(self.bob.certificate(), b"secret")
        tampered = dict(envelope)
        sealed = dict(envelope["sealed"])
        raw = bytearray.fromhex(sealed["ciphertext"])
        raw[0] ^= 0x01
        sealed["ciphertext"] = raw.hex()
        tampered["sealed"] = sealed
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, tampered)

        tampered = dict(envelope)
        tampered["B"] = hex(2 if int(envelope["B"], 16) != 2 else 3)
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, tampered)

        wrong_recipient = dict(envelope)
        wrong_recipient["recipient"] = self.alice.fingerprint
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, wrong_recipient)

    def test_bad_format_and_parameters_rejected(self) -> None:
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, [])
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, {"type": "dh-asym", "version": 2})
        envelope = seal_asymmetric(self.bob.certificate(), b"secret")
        bad_p = dict(envelope)
        bad_p["p"] = hex(self.bob.p - 1)
        with self.assertRaises(AuthenticationError):
            open_asymmetric(self.bob, bad_p)
        with self.assertRaises(ValueError):
            seal_asymmetric("not a certificate", b"x")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            open_asymmetric("not a keypair", envelope)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
