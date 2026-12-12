"""TLS 1.3 z zewnetrznym PSK z QKD (RFC 8446 2.2, 4.2.11, 7.1; tryb psk_ke) i wymiana klucza QKD w AES-256-GCM."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from dataclasses import dataclass
from typing import Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .h1_common import _SHA256, RecordProtector, TrafficKeys, hkdf_expand_label, tls13_traffic_keys, tls_record_aad
from .network_model import PSK_ASSUMPTIONS, psk_message_sizes
from .qkd_kms import QKDLink

ZERO32 = b"\x00" * 32
EMPTY_HASH = hashlib.sha256(b"").digest()
SIZES = psk_message_sizes()


class BinderVerificationError(RuntimeError):
    """Serwer odrzucil binder PSK (inny PSK po obu stronach)."""


class FinishedVerificationError(RuntimeError):
    """Weryfikacja komunikatu Finished nie powiodla sie."""


def _derive(secret: bytes, label: bytes, transcript_hash: bytes) -> bytes:
    return hkdf_expand_label(secret, label, transcript_hash, 32)


def _keys(secret: bytes, finished: bool = True) -> TrafficKeys:
    """Klucz/IV rekordu; finished_key tylko dla sekretow handshake (RFC 8446 4.4.4), dla ruchu aplikacyjnego pusty."""
    return TrafficKeys(key=hkdf_expand_label(secret, b"key", b"", 32),
                       iv=hkdf_expand_label(secret, b"iv", b"", 12),
                       finished_key=hkdf_expand_label(secret, b"finished", b"", 32) if finished else b"")


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hs_header(msg_type: int, total_len: int) -> bytes:
    return bytes([msg_type]) + (total_len - 4).to_bytes(3, "big")


# Stale czesci symulowanych komunikatow (dlugosci zgodne z modelem sieci, network_model.psk_message_sizes)
_P = PSK_ASSUMPTIONS
_CH_HDR = _hs_header(1, SIZES["client_hello_msg_B"]) + b"\x03\x03"
_CH_PAD = b"\x00" * (SIZES["client_hello_msg_B"] - SIZES["pre_shared_key_ext_B"]
                     - _P["psk_key_exchange_modes_ext_B"] - len(_CH_HDR) - 32)
_PSK_MODES = b"\x00\x2d\x00\x02\x01\x00"
_PSK_EXT_PREFIX = (b"\x00\x29" + (SIZES["pre_shared_key_ext_B"] - 4).to_bytes(2, "big")
                   + (_P["psk_identity_len_B"] + _P["psk_identity_B"] + _P["obfuscated_ticket_age_B"]).to_bytes(2, "big")
                   + _P["psk_identity_B"].to_bytes(2, "big"))
_TICKET_AGE = b"\x00" * _P["obfuscated_ticket_age_B"]
_BINDERS_PREFIX = (_P["psk_binder_len_B"] + _P["psk_binder_B"]).to_bytes(2, "big") + bytes([_P["psk_binder_B"]])
_SH_HDR = _hs_header(2, SIZES["server_hello_msg_B"]) + b"\x03\x03"
_SH_PAD = b"\x00" * (SIZES["server_hello_msg_B"] - len(_SH_HDR) - 32 - _P["server_pre_shared_key_ext_B"])
_SH_PSK = b"\x00\x29\x00\x02\x00\x00"
_EE = _hs_header(8, SIZES["encrypted_extensions_msg_B"]) + b"\x00" * (SIZES["encrypted_extensions_msg_B"] - 4)
_FIN_HDR = _hs_header(20, SIZES["finished_msg_B"])
_SERVER_AAD = tls_record_aad(len(_EE) + SIZES["finished_msg_B"] + 1 + 16)
_CLIENT_AAD = tls_record_aad(SIZES["finished_msg_B"] + 1 + 16)


@dataclass(frozen=True)
class APKeys:
    client_write: TrafficKeys
    server_write: TrafficKeys


@dataclass(frozen=True)
class PSKHandshakeResult:
    t_kme_ns: int
    t_keyschedule_ns: int
    t_binder_finished_ns: int
    client_keys: APKeys
    server_keys: APKeys
    key_ID: str
    msg_lengths: dict

    @property
    def total_ns(self) -> int:
        return self.t_kme_ns + self.t_keyschedule_ns + self.t_binder_finished_ns


def qkd_psk_handshake(link: QKDLink, tamper_server_psk: Callable[[bytes], bytes] | None = None) -> PSKHandshakeResult:
    """Jeden handshake TLS 1.3 psk_ke z kluczem QKD jako zewnetrznym PSK (obie strony liczone w procesie)."""
    pc = time.perf_counter_ns
    ks = bf = 0

    t0 = pc()
    k = link.kme_a.get_key("SAE-B")["keys"][0]
    key_ID = k["key_ID"]
    psk_c = base64.b64decode(k["key"])
    psk_s = base64.b64decode(link.kme_b.get_key_with_key_ids("SAE-A", [key_ID])["keys"][0]["key"])
    a = pc()
    t_kme = a - t0
    if tamper_server_psk is not None:
        psk_s = tamper_server_psk(psk_s)
        a = pc()

    # Klient: early secret, klucz bindera, ClientHello do binderow
    early_c = HKDF.extract(_SHA256, ZERO32, psk_c)
    binder_fk_c = hkdf_expand_label(_derive(early_c, b"ext binder", EMPTY_HASH), b"finished", b"", 32)
    ch_trunc = (_CH_HDR + os.urandom(32) + _CH_PAD + _PSK_MODES + _PSK_EXT_PREFIX + key_ID.encode("ascii")
                + _TICKET_AGE)
    th_trunc_c = hashlib.sha256(ch_trunc).digest()
    b = pc()
    ks += b - a
    ch = ch_trunc + _BINDERS_PREFIX + _hmac(binder_fk_c, th_trunc_c)
    c = pc()
    bf += c - b

    # Serwer: early secret z PSK pobranego po key_ID, weryfikacja bindera
    early_s = HKDF.extract(_SHA256, ZERO32, psk_s)
    binder_fk_s = hkdf_expand_label(_derive(early_s, b"ext binder", EMPTY_HASH), b"finished", b"", 32)
    th_trunc_s = hashlib.sha256(ch[:SIZES["client_hello_truncated_B"]]).digest()
    d = pc()
    ks += d - c
    binder_ok = hmac.compare_digest(_hmac(binder_fk_s, th_trunc_s), ch[-_P["psk_binder_B"]:])
    e = pc()
    bf += e - d
    if not binder_ok:
        raise BinderVerificationError(f"serwer odrzucil binder PSK dla key_ID {key_ID}")

    # Serwer: ServerHello, sekrety handshake (psk_ke: IKM = 0^32)
    sh = _SH_HDR + os.urandom(32) + _SH_PAD + _SH_PSK
    th_sh_s = hashlib.sha256(ch + sh).digest()
    hs_s = HKDF.extract(_SHA256, _derive(early_s, b"derived", EMPTY_HASH), ZERO32)
    s_hs_s = _keys(_derive(hs_s, b"s hs traffic", th_sh_s))
    c_hs_s = _keys(_derive(hs_s, b"c hs traffic", th_sh_s))
    f = pc()
    ks += f - e

    # Serwer: Finished + rekord {EncryptedExtensions, Finished} pod kluczem s hs traffic
    fin_s = _FIN_HDR + _hmac(s_hs_s.finished_key, hashlib.sha256(ch + sh + _EE).digest())
    server_record = RecordProtector(s_hs_s).seal(_EE + fin_s + b"\x16", _SERVER_AAD)
    g = pc()
    bf += g - f

    # Klient: sekrety handshake
    th_sh_c = hashlib.sha256(ch + sh).digest()
    hs_c = HKDF.extract(_SHA256, _derive(early_c, b"derived", EMPTY_HASH), ZERO32)
    s_hs_c = _keys(_derive(hs_c, b"s hs traffic", th_sh_c))
    c_hs_c = _keys(_derive(hs_c, b"c hs traffic", th_sh_c))
    h = pc()
    ks += h - g

    # Klient: odszyfrowanie lotu serwera, weryfikacja Finished serwera, Finished klienta
    plain = RecordProtector(s_hs_c).open(server_record, _SERVER_AAD)
    ee_r, fin_r = plain[:len(_EE)], plain[len(_EE):len(_EE) + SIZES["finished_msg_B"]]
    s_fin_ok = hmac.compare_digest(fin_r[4:], _hmac(s_hs_c.finished_key, hashlib.sha256(ch + sh + ee_r).digest()))
    th_sfin_c = hashlib.sha256(ch + sh + ee_r + fin_r).digest()
    fin_c = _FIN_HDR + _hmac(c_hs_c.finished_key, th_sfin_c)
    client_record = RecordProtector(c_hs_c).seal(fin_c + b"\x16", _CLIENT_AAD)
    i = pc()
    bf += i - h

    # Serwer: weryfikacja Finished klienta
    th_sfin_s = hashlib.sha256(ch + sh + _EE + fin_s).digest()
    fin_c_r = RecordProtector(c_hs_s).open(client_record, _CLIENT_AAD)
    c_fin_ok = hmac.compare_digest(fin_c_r[4:4 + 32], _hmac(c_hs_s.finished_key, th_sfin_s))
    j = pc()
    bf += j - i
    if not (s_fin_ok and c_fin_ok):
        raise FinishedVerificationError(f"Finished {'serwera' if not s_fin_ok else 'klienta'} niepoprawny "
                                        f"(key_ID {key_ID})")

    # Obie strony: master secret i klucze ruchu aplikacyjnego
    ms_c = HKDF.extract(_SHA256, _derive(hs_c, b"derived", EMPTY_HASH), ZERO32)
    client_keys = APKeys(_keys(_derive(ms_c, b"c ap traffic", th_sfin_c), False),
                         _keys(_derive(ms_c, b"s ap traffic", th_sfin_c), False))
    ms_s = HKDF.extract(_SHA256, _derive(hs_s, b"derived", EMPTY_HASH), ZERO32)
    server_keys = APKeys(_keys(_derive(ms_s, b"c ap traffic", th_sfin_s), False),
                         _keys(_derive(ms_s, b"s ap traffic", th_sfin_s), False))
    m = pc()
    ks += m - j

    lengths = {"client_hello_msg_B": len(ch), "server_hello_msg_B": len(sh),
               "server_encrypted_record_B": 5 + len(server_record), "client_finished_record_B": 5 + len(client_record)}
    return PSKHandshakeResult(t_kme, ks, bf, client_keys, server_keys, key_ID, lengths)


def rekey_from_qkd(link: QKDLink, context: bytes):
    """Odpowiednik _rekey() z Hybrydy 1: kolejny klucz QKD z KMS -> HKDF-SHA256 -> AES-256-GCM (obie strony)."""
    k = link.kme_a.get_key("SAE-B")["keys"][0]
    key_ID = k["key_ID"]
    psk_a = base64.b64decode(k["key"])
    psk_b = base64.b64decode(link.kme_b.get_key_with_key_ids("SAE-A", [key_ID])["keys"][0]["key"])
    ctx = context + key_ID.encode("ascii")
    ka = tls13_traffic_keys(psk_a, ctx)
    kb = tls13_traffic_keys(psk_b, ctx)
    return AESGCM(ka.key), int.from_bytes(ka.iv, "big"), AESGCM(kb.key), int.from_bytes(kb.iv, "big"), key_ID
