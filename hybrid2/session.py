"""TLS 1.3 handshakes: H2-QKD (psk_ke), H2-HYB (psk_dhe_ke), H1-MLKEM and A2.

The default hash is SHA-384 (TLS_AES_256_GCM_SHA384, L = 48), including A2, matching Hybryda 1.
ECDSA P-256 still signs with SHA-256. Pass hash_alg=_SHA256 or "sha256" for an L = 32 schedule.
Binder and Finished lengths follow Hash.length.
H2-QKD on the wire is 568 B (SHA-384) or 520 B (SHA-256).
Hybrid epoch rotation follows ETSI TS 104 146 / NIST SP 800-227 and is not TLS 1.3 KeyUpdate.
Message bytes are a TLS-1.3-inspired encoding (correct order and transcripts) without X.509 validation.
"""

from __future__ import annotations

import base64
import hmac
import logging
import os
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .h1_common import (
    _SHA256, _SHA384, NonceAuditLog, RecordProtector, TrafficKeys, hashlib_for, hkdf_expand_label,
    resolve_hash, tls13_traffic_keys, tls_record_aad,
)
from .network_model import PSK_ASSUMPTIONS, psk_message_sizes
from .qkd_kms import (
    KeyAlreadyDeliveredError, KeyExhaustedError, KeySyncError, QBERAlarmError, QKDLink, UnknownKeyIDError,
)

log = logging.getLogger("hybrid2.session")

# Domain-separation labels. FALLBACK must never reuse the hybrid rekey label.
_HYBRID_REKEY = b"H2-HYB-REKEY-v1"
_FALLBACK_REKEY = b"H2-PQC-FALLBACK-v1"
_MLKEM_REKEY = b"H1-MLKEM-REKEY-v1"
_PSK_DHE_KE = 0x01
_GROUP_MLKEM = 0xFE01
_GROUP_P256 = 0x0017
_SYNC_ERRORS = (UnknownKeyIDError, KeyAlreadyDeliveredError)


class BinderVerificationError(RuntimeError):
    """Server rejected the PSK binder (the two sides do not share the PSK)."""


class FinishedVerificationError(RuntimeError):
    """Finished verification failed."""


class KeyConfirmError(RuntimeError):
    """Epoch key confirmation failed."""


class QKDDegradationPolicy(Enum):
    """What to do when QKD cannot supply a fresh key."""

    FAIL_CLOSED = "FAIL_CLOSED"
    FALLBACK_PQC = "FALLBACK_PQC"


def _derive(secret: bytes, label: bytes, transcript_hash: bytes, hash_alg) -> bytes:
    return hkdf_expand_label(secret, label, transcript_hash, hash_alg.digest_size, hash_alg)


def _keys(secret: bytes, hash_alg, finished: bool = True) -> TrafficKeys:
    """Record key and IV. finished_key is present only for handshake secrets (RFC 8446 4.4.4)."""
    length = hash_alg.digest_size
    return TrafficKeys(
        key=hkdf_expand_label(secret, b"key", b"", 32, hash_alg),
        iv=hkdf_expand_label(secret, b"iv", b"", 12, hash_alg),
        finished_key=hkdf_expand_label(secret, b"finished", b"", length, hash_alg) if finished else b"",
    )


def _hmac(key: bytes, data: bytes, digest) -> bytes:
    return hmac.new(key, data, digest).digest()


def _hs_header(msg_type: int, total_len: int) -> bytes:
    return bytes([msg_type]) + (total_len - 4).to_bytes(3, "big")


def _psk_wire(hash_alg) -> dict:
    """Simulated handshake messages whose lengths match network_model.psk_message_sizes."""
    sizes = psk_message_sizes(hash_alg.name)
    p = PSK_ASSUMPTIONS
    length = hash_alg.digest_size
    ch_hdr = _hs_header(1, sizes["client_hello_msg_B"]) + b"\x03\x03"
    pad_len = (sizes["client_hello_msg_B"] - sizes["pre_shared_key_ext_B"]
               - p["psk_key_exchange_modes_ext_B"] - len(ch_hdr) - 32)
    sh_hdr = _hs_header(2, sizes["server_hello_msg_B"]) + b"\x03\x03"
    sh_pad_len = sizes["server_hello_msg_B"] - len(sh_hdr) - 32 - p["server_pre_shared_key_ext_B"]
    if pad_len < 0 or sh_pad_len < 0:
        raise RuntimeError(f"ujemne wypelnienie ClientHello/ServerHello dla {hash_alg.name}")
    identities_len = p["psk_identity_len_B"] + p["psk_identity_B"] + p["obfuscated_ticket_age_B"]
    ee = _hs_header(8, sizes["encrypted_extensions_msg_B"]) + b"\x00" * (sizes["encrypted_extensions_msg_B"] - 4)
    return {
        "sizes": sizes,
        "L": length,
        "ch_hdr": ch_hdr,
        "ch_pad": b"\x00" * pad_len,
        "psk_modes": b"\x00\x2d\x00\x02\x01\x00",
        "psk_ext_prefix": (b"\x00\x29" + (sizes["pre_shared_key_ext_B"] - 4).to_bytes(2, "big")
                           + identities_len.to_bytes(2, "big") + p["psk_identity_B"].to_bytes(2, "big")),
        "ticket_age": b"\x00" * p["obfuscated_ticket_age_B"],
        "binders_prefix": (p["psk_binder_len_B"] + length).to_bytes(2, "big") + bytes([length]),
        "sh_hdr": sh_hdr,
        "sh_pad": b"\x00" * sh_pad_len,
        "sh_psk": b"\x00\x29\x00\x02\x00\x00",
        "ee": ee,
        "fin_hdr": _hs_header(20, sizes["finished_msg_B"]),
        "server_aad": tls_record_aad(len(ee) + sizes["finished_msg_B"] + 1 + 16),
        "client_aad": tls_record_aad(sizes["finished_msg_B"] + 1 + 16),
    }


@dataclass(frozen=True)
class APKeys:
    client_write: TrafficKeys
    server_write: TrafficKeys


@dataclass(frozen=True)
class PSKHandshakeResult:
    t_kme_ns: int
    t_keyschedule_ns: int
    t_binder_finished_ns: int
    t_wall_ns: int
    client_keys: APKeys
    server_keys: APKeys
    key_ID: str
    msg_lengths: dict
    hash_alg: str

    @property
    def total_ns(self) -> int:
        """Single clock around the whole handshake, not the sum of the phase medians."""
        return self.t_wall_ns


def qkd_psk_handshake(link: QKDLink, tamper_server_psk: Callable[[bytes], bytes] | None = None,
                      hash_alg=_SHA384, audit: NonceAuditLog | None = None) -> PSKHandshakeResult:
    """One TLS 1.3 psk_ke handshake using a QKD key as the external PSK (both parties in-process)."""
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    wire = _psk_wire(alg)
    sizes = wire["sizes"]
    length = wire["L"]
    zero = b"\x00" * length
    empty = digest(b"").digest()
    pc = time.perf_counter_ns
    wall0 = pc()
    ks = bf = 0

    t0 = pc()
    got = link.kme_a.get_key("SAE-B")["keys"][0]
    key_id = got["key_ID"]
    if len(key_id.encode("ascii")) != PSK_ASSUMPTIONS["psk_identity_B"]:
        raise RuntimeError(f"key_ID ma {len(key_id)} B, model zaklada {PSK_ASSUMPTIONS['psk_identity_B']} B")
    psk_c = base64.b64decode(got["key"])
    psk_s = base64.b64decode(link.kme_b.get_key_with_key_ids("SAE-A", [key_id])["keys"][0]["key"])
    a = pc()
    t_kme = a - t0
    if tamper_server_psk is not None:
        psk_s = tamper_server_psk(psk_s)
        a = pc()

    early_c = HKDF.extract(alg, zero, psk_c)
    binder_fk_c = hkdf_expand_label(_derive(early_c, b"ext binder", empty, alg), b"finished", b"", length, alg)
    ch_trunc = (wire["ch_hdr"] + os.urandom(32) + wire["ch_pad"] + wire["psk_modes"] + wire["psk_ext_prefix"]
                + key_id.encode("ascii") + wire["ticket_age"])
    th_trunc_c = digest(ch_trunc).digest()
    b = pc()
    ks += b - a
    ch = ch_trunc + wire["binders_prefix"] + _hmac(binder_fk_c, th_trunc_c, digest)
    c = pc()
    bf += c - b
    if len(ch) != sizes["client_hello_msg_B"] or len(ch_trunc) != sizes["client_hello_truncated_B"]:
        raise RuntimeError(f"ClientHello {len(ch)} B != model {sizes['client_hello_msg_B']} B ({alg.name})")

    early_s = HKDF.extract(alg, zero, psk_s)
    binder_fk_s = hkdf_expand_label(_derive(early_s, b"ext binder", empty, alg), b"finished", b"", length, alg)
    th_trunc_s = digest(ch[:sizes["client_hello_truncated_B"]]).digest()
    d = pc()
    ks += d - c
    binder_ok = hmac.compare_digest(_hmac(binder_fk_s, th_trunc_s, digest), ch[-length:])
    e = pc()
    bf += e - d
    if not binder_ok:
        raise BinderVerificationError(f"serwer odrzucil binder PSK dla key_ID {key_id}")

    sh = wire["sh_hdr"] + os.urandom(32) + wire["sh_pad"] + wire["sh_psk"]
    if len(sh) != sizes["server_hello_msg_B"]:
        raise RuntimeError(f"ServerHello {len(sh)} B != model {sizes['server_hello_msg_B']} B")
    th_sh_s = digest(ch + sh).digest()
    hs_s = HKDF.extract(alg, _derive(early_s, b"derived", empty, alg), zero)
    s_hs_s = _keys(_derive(hs_s, b"s hs traffic", th_sh_s, alg), alg)
    c_hs_s = _keys(_derive(hs_s, b"c hs traffic", th_sh_s, alg), alg)
    f = pc()
    ks += f - e

    fin_s = wire["fin_hdr"] + _hmac(s_hs_s.finished_key, digest(ch + sh + wire["ee"]).digest(), digest)
    server_record = RecordProtector(s_hs_s, audit).seal(wire["ee"] + fin_s + b"\x16", wire["server_aad"])
    g = pc()
    bf += g - f

    th_sh_c = digest(ch + sh).digest()
    hs_c = HKDF.extract(alg, _derive(early_c, b"derived", empty, alg), zero)
    s_hs_c = _keys(_derive(hs_c, b"s hs traffic", th_sh_c, alg), alg)
    c_hs_c = _keys(_derive(hs_c, b"c hs traffic", th_sh_c, alg), alg)
    h = pc()
    ks += h - g

    plain = RecordProtector(s_hs_c).open(server_record, wire["server_aad"])
    ee_r, fin_r = plain[:len(wire["ee"])], plain[len(wire["ee"]):len(wire["ee"]) + sizes["finished_msg_B"]]
    s_fin_ok = hmac.compare_digest(fin_r[4:4 + length], _hmac(s_hs_c.finished_key, digest(ch + sh + ee_r).digest(), digest))
    th_sfin_c = digest(ch + sh + ee_r + fin_r).digest()
    fin_c = wire["fin_hdr"] + _hmac(c_hs_c.finished_key, th_sfin_c, digest)
    client_record = RecordProtector(c_hs_c, audit).seal(fin_c + b"\x16", wire["client_aad"])
    i = pc()
    bf += i - h

    th_sfin_s = digest(ch + sh + wire["ee"] + fin_s).digest()
    fin_c_r = RecordProtector(c_hs_s).open(client_record, wire["client_aad"])
    c_fin_ok = hmac.compare_digest(fin_c_r[4:4 + length], _hmac(c_hs_s.finished_key, th_sfin_s, digest))
    j = pc()
    bf += j - i
    if not (s_fin_ok and c_fin_ok):
        raise FinishedVerificationError(f"Finished {'serwera' if not s_fin_ok else 'klienta'} niepoprawny "
                                        f"(key_ID {key_id})")

    ms_c = HKDF.extract(alg, _derive(hs_c, b"derived", empty, alg), zero)
    client_keys = APKeys(_keys(_derive(ms_c, b"c ap traffic", th_sfin_c, alg), alg, False),
                         _keys(_derive(ms_c, b"s ap traffic", th_sfin_c, alg), alg, False))
    ms_s = HKDF.extract(alg, _derive(hs_s, b"derived", empty, alg), zero)
    server_keys = APKeys(_keys(_derive(ms_s, b"c ap traffic", th_sfin_s, alg), alg, False),
                         _keys(_derive(ms_s, b"s ap traffic", th_sfin_s, alg), alg, False))
    m = pc()
    ks += m - j

    lengths = {"client_hello_msg_B": len(ch), "server_hello_msg_B": len(sh),
               "server_encrypted_record_B": 5 + len(server_record), "client_finished_record_B": 5 + len(client_record),
               "hash_alg": alg.name, "digest_B": length}
    return PSKHandshakeResult(t_kme, ks, bf, pc() - wall0, client_keys, server_keys, key_id, lengths, alg.name)


def rekey_from_qkd(link: QKDLink, context: bytes, hash_alg=_SHA384, *,
                   out_keys: list[TrafficKeys] | None = None):
    """Next QKD key from the KMS -> HKDF -> AES-256-GCM on both sides.

    `link.reset_count` is mixed into the HKDF context so a buffer reload in benchmarks never re-derives
    the same traffic key and IV with `seq` restarted from 0.
    """
    alg = resolve_hash(hash_alg)
    got = link.kme_a.get_key("SAE-B")["keys"][0]
    key_id = got["key_ID"]
    psk_a = base64.b64decode(got["key"])
    psk_b = base64.b64decode(link.kme_b.get_key_with_key_ids("SAE-A", [key_id])["keys"][0]["key"])
    ctx = context + key_id.encode("ascii") + link.reset_count.to_bytes(4, "big")
    ka = tls13_traffic_keys(psk_a, ctx, hash_alg=alg)
    kb = tls13_traffic_keys(psk_b, ctx, hash_alg=alg)
    if out_keys is not None:
        out_keys.append(ka)
    return AESGCM(ka.key), int.from_bytes(ka.iv, "big"), AESGCM(kb.key), int.from_bytes(kb.iv, "big"), key_id


# --- H2-HYB, H1-MLKEM, A2 ---------------------------------------------------

@dataclass(frozen=True)
class DirectionalProtectors:
    """Separate seq=0 protectors: client write, server read of that key, and the opposite direction."""

    c_tx: RecordProtector
    c_rx: RecordProtector
    s_tx: RecordProtector
    s_rx: RecordProtector


@dataclass(frozen=True)
class HandshakeResult:
    t_kme_ns: int
    t_pqc_ns: int
    t_keyschedule_ns: int
    t_auth_ns: int
    t_wall_ns: int
    client_keys: APKeys
    server_keys: APKeys
    handshake_keys: APKeys
    protectors: DirectionalProtectors
    chain_secret: bytes
    key_ID: str | None
    session_id: bytes
    mode: str
    mode_tag: bytes
    with_cert: bool
    hash_alg: str
    kem_alg: str | None
    sig_alg: str | None
    msg_order: tuple
    client_hello_order: tuple
    psk_mode: int | None
    audit_events: tuple
    qkd_bytes: int
    eqrng_draw_B: int
    ikm_len: int

    @property
    def total_ns(self) -> int:
        """Single clock around the whole handshake, not the sum of the phase timers."""
        return self.t_wall_ns


@dataclass(frozen=True)
class EpochResult:
    t_kme_ns: int
    t_pqc_ns: int
    t_keyschedule_ns: int
    t_auth_ns: int
    t_wall_ns: int
    client_keys: APKeys
    server_keys: APKeys
    protectors: DirectionalProtectors
    chain_secret: bytes
    key_ID: str | None
    session_id: bytes
    epoch: int
    mode: str
    mode_tag: bytes
    label: bytes
    audit_events: tuple
    qkd_bytes: int
    eqrng_draw_B: int
    ikm_len: int
    qkd_in_ikm: bool

    @property
    def total_ns(self) -> int:
        return self.t_wall_ns


def _policy(policy: QKDDegradationPolicy) -> QKDDegradationPolicy:
    if isinstance(policy, QKDDegradationPolicy):
        return policy
    return QKDDegradationPolicy(policy)


def _msg(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def _ext(ext_type: int, body: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def _key_share_client(group: int, key: bytes) -> bytes:
    entry = group.to_bytes(2, "big") + len(key).to_bytes(2, "big") + key
    return _ext(0x0033, len(entry).to_bytes(2, "big") + entry)


def _key_share_server(group: int, key: bytes) -> bytes:
    return _ext(0x0033, group.to_bytes(2, "big") + len(key).to_bytes(2, "big") + key)


def _extension_types(after_random: bytes) -> list[int]:
    out = []
    i = 0
    while i < len(after_random):
        if i + 4 > len(after_random):
            raise RuntimeError("uciete rozszerzenie ClientHello")
        ext_type = int.from_bytes(after_random[i:i + 2], "big")
        ext_len = int.from_bytes(after_random[i + 2:i + 4], "big")
        if i + 4 + ext_len > len(after_random):
            raise RuntimeError("uciete rozszerzenie ClientHello")
        out.append(ext_type)
        i += 4 + ext_len
    return out


def _cv_content(transcript_hash: bytes) -> bytes:
    return b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + transcript_hash


def _certificate_msg(pk: bytes) -> bytes:
    entry = len(pk).to_bytes(3, "big") + pk + b"\x00\x00"
    return _msg(11, b"\x00" + len(entry).to_bytes(3, "big") + entry)


def _cert_verify_msg(sig: bytes) -> bytes:
    return _msg(15, b"\xfe\x42" + len(sig).to_bytes(2, "big") + sig)


def _parse_cert_pk(msg: bytes) -> bytes:
    body = msg[4:]
    if body[:1] != b"\x00":
        raise FinishedVerificationError("Certificate: niepusty request context")
    entry = body[4:]
    pk_len = int.from_bytes(entry[:3], "big")
    pk = entry[3:3 + pk_len]
    if len(pk) != pk_len:
        raise FinishedVerificationError("Certificate: uciety klucz publiczny")
    return pk


def _parse_cv_sig(msg: bytes) -> bytes:
    body = msg[4:]
    sig_len = int.from_bytes(body[2:4], "big")
    sig = body[4:4 + sig_len]
    if len(sig) != sig_len:
        raise FinishedVerificationError("CertificateVerify: uciety podpis")
    return sig


def _split_flight(plain: bytes) -> list[bytes]:
    if plain[-1:] != b"\x16":
        raise FinishedVerificationError("lot serwera bez content-type 0x16")
    data = plain[:-1]
    msgs = []
    i = 0
    while i < len(data):
        if i + 4 > len(data):
            raise FinishedVerificationError("uciety komunikat w locie serwera")
        ln = int.from_bytes(data[i + 1:i + 4], "big")
        j = i + 4 + ln
        if j > len(data):
            raise FinishedVerificationError("uciety komunikat w locie serwera")
        msgs.append(data[i:j])
        i = j
    return msgs


def _aad(plaintext: bytes) -> bytes:
    return tls_record_aad(len(plaintext) + 16)


def _protectors(client_write: TrafficKeys, server_write: TrafficKeys, audit: NonceAuditLog | None) -> DirectionalProtectors:
    made = DirectionalProtectors(
        RecordProtector(client_write, audit), RecordProtector(client_write, audit),
        RecordProtector(server_write, audit), RecordProtector(server_write, audit),
    )
    if made.c_tx.seq != 0 or made.s_tx.seq != 0 or made.c_rx.seq != 0 or made.s_rx.seq != 0:
        raise RuntimeError("RecordProtector epoki nie startuje od seq=0")
    return made


def _event(events: list, epoch: int, reason: str, prev_mode: str, new_mode: str, attempt: int | None = None) -> None:
    item = {"t": time.time_ns(), "epoch": epoch, "reason": reason, "prev_mode": prev_mode, "new_mode": new_mode}
    if attempt is not None:
        item["attempt"] = attempt
    events.append(item)


def _pool_mark(kem, sig) -> tuple:
    kem_pool = kem.pool
    sig_pool = None if sig is None or sig.pool is kem_pool else sig.pool
    return kem_pool.bytes_used, (None if sig_pool is None else sig_pool.bytes_used), sig_pool


def _pool_draw(kem, mark) -> int:
    kem_before, sig_before, sig_pool = mark
    drawn = kem.pool.bytes_used - kem_before
    if sig_pool is not None:
        drawn += sig_pool.bytes_used - sig_before
    return drawn


def _sid(session_id: bytes | str) -> bytes:
    if isinstance(session_id, str):
        return session_id.encode("ascii")
    return bytes(session_id)


def _acquire_qkd(link: QKDLink, policy: QKDDegradationPolicy, events: list, epoch: int, mode: str,
                 max_sync_retries: int) -> tuple[str, bytes, bytes] | None:
    """Return (key_ID, SS on A, SS on B), or None when FALLBACK_PQC takes over.

    Sync loss is retried up to max_sync_retries. QBER and an empty buffer follow ``policy``
    and never substitute 0^32 for a missing QKD secret.
    """
    if max_sync_retries < 1:
        raise ValueError("max_sync_retries musi byc >= 1")
    policy = _policy(policy)
    last: BaseException | None = None
    for attempt in range(1, max_sync_retries + 1):
        try:
            got = link.kme_a.get_key("SAE-B")["keys"][0]
            key_id = got["key_ID"]
            psk_c = base64.b64decode(got["key"])
            psk_s = base64.b64decode(link.kme_b.get_key_with_key_ids("SAE-A", [key_id])["keys"][0]["key"])
            if len(psk_c) != 32 or len(psk_s) != 32:
                raise RuntimeError(f"SS_QKD ma {len(psk_c)}/{len(psk_s)} B, oczekiwano 32 B")
            return key_id, psk_c, psk_s
        except _SYNC_ERRORS as exc:
            last = exc
            _event(events, epoch, type(exc).__name__, mode, mode, attempt)
    if policy is QKDDegradationPolicy.FAIL_CLOSED:
        raise KeySyncError(
            f"utrata synchronizacji key_ID po {max_sync_retries} probach ({type(last).__name__})"
        ) from last
    _event(events, epoch, f"sync_exhausted:{type(last).__name__}", mode, "PQC_ONLY_FALLBACK", max_sync_retries)
    return None


def _acquire_or_fallback(link, policy, events, epoch, mode, max_sync_retries):
    policy = _policy(policy)
    try:
        return _acquire_qkd(link, policy, events, epoch, mode, max_sync_retries)
    except (QBERAlarmError, KeyExhaustedError) as exc:
        if policy is QKDDegradationPolicy.FAIL_CLOSED:
            raise
        _event(events, epoch, type(exc).__name__, mode, "PQC_ONLY_FALLBACK")
        return None


def _client_hello_hybrid(key_id: str, ek: bytes, alg, digest, early: bytes) -> bytes:
    """random || key_share(ek) || psk_dhe_ke || pre_shared_key last, so the binder covers ek."""
    length = alg.digest_size
    key_raw = key_id.encode("ascii")
    if len(key_raw) != PSK_ASSUMPTIONS["psk_identity_B"]:
        raise RuntimeError(f"key_ID ma {len(key_raw)} B, model zaklada {PSK_ASSUMPTIONS['psk_identity_B']} B")
    random = os.urandom(32)
    key_share = _key_share_client(_GROUP_MLKEM, ek)
    modes = _ext(0x002D, bytes((1, _PSK_DHE_KE)))
    ident = len(key_raw).to_bytes(2, "big") + key_raw + b"\x00\x00\x00\x00"
    identities = len(ident).to_bytes(2, "big") + ident
    binder_tail = 2 + 1 + length
    psk_trunc = b"\x00\x29" + (len(identities) + binder_tail).to_bytes(2, "big") + identities
    body_trunc = random + key_share + modes + psk_trunc
    full_body_len = len(body_trunc) + binder_tail
    header = bytes([1]) + full_body_len.to_bytes(3, "big")
    ch_trunc = header + body_trunc
    binder_key = _derive(early, b"ext binder", digest(b"").digest(), alg)
    binder_fk = hkdf_expand_label(binder_key, b"finished", b"", length, alg)
    binder = _hmac(binder_fk, digest(ch_trunc).digest(), digest)
    binders = (1 + length).to_bytes(2, "big") + bytes([length]) + binder
    ch = header + body_trunc + binders
    if len(ch) != 4 + full_body_len or ch[-length:] != binder:
        raise RuntimeError("ClientHello hybrydowy: binder nie jest na koncu")
    if _extension_types(ch[4 + 32:]) != [0x0033, 0x002D, 0x0029]:
        raise RuntimeError("ClientHello hybrydowy: zla kolejnosc rozszerzen")
    if modes[-1:] != bytes((_PSK_DHE_KE,)):
        raise RuntimeError("psk_key_exchange_modes nie jest psk_dhe_ke (0x01)")
    return ch


def _hello(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def _dhe_flight(ch: bytes, sh: bytes, early_c: bytes, early_s: bytes, ss_c: bytes, ss_s: bytes,
                identity, alg, digest, audit, with_cert: bool):
    """Handshake secret joins IKM onto Derive-Secret(early, 'derived', ''), then the RFC 8446 server flight.

    TH_2 = H(CH || SH || EE || [Cert || CV] || ServerFinished). Application keys and res master use TH_2.
    """
    pc = time.perf_counter_ns
    length = alg.digest_size
    empty = digest(b"").digest()
    zero = b"\x00" * length
    ks = auth = 0
    order_cert = ("EncryptedExtensions", "Certificate", "CertificateVerify", "ServerFinished")
    order_plain = ("EncryptedExtensions", "ServerFinished")

    def _hs_from(early: bytes, ss: bytes):
        th1 = digest(ch + sh).digest()
        handshake_secret = HKDF.extract(alg, _derive(early, b"derived", empty, alg), ss)
        c_hs = _keys(_derive(handshake_secret, b"c hs traffic", th1, alg), alg, True)
        s_hs = _keys(_derive(handshake_secret, b"s hs traffic", th1, alg), alg, True)
        return handshake_secret, c_hs, s_hs

    t0 = pc()
    hs_s, c_hs_s, s_hs_s = _hs_from(early_s, ss_s)
    ks += pc() - t0
    ee = _msg(8, b"\x00\x00")
    before_fin = ee
    if with_cert:
        if identity is None:
            raise RuntimeError("lot z certyfikatem wymaga tozsamosci podpisu")
        cert = _certificate_msg(identity["pk"])
        t1 = pc()
        cv_hash = digest(ch + sh + ee + cert).digest()
        signature = identity["sign"](_cv_content(cv_hash))
        auth += pc() - t1
        cv = _cert_verify_msg(signature)
        before_fin = ee + cert + cv
    t2 = pc()
    fin_s = _msg(20, _hmac(s_hs_s.finished_key, digest(ch + sh + before_fin).digest(), digest))
    flight = before_fin + fin_s
    plain = flight + b"\x16"
    aad = _aad(plain)
    record = RecordProtector(s_hs_s, audit).seal(plain, aad)
    auth += pc() - t2

    t3 = pc()
    ss_client, _ = (ss_c, None)
    hs_c, c_hs_c, s_hs_c = _hs_from(early_c, ss_client)
    ks += pc() - t3
    opened = RecordProtector(s_hs_c, audit).open(record, tls_record_aad(len(record)))
    msgs = _split_flight(opened)
    types = tuple(m[0] for m in msgs)
    expect = (8, 11, 15, 20) if with_cert else (8, 20)
    if types != expect:
        raise FinishedVerificationError(f"kolejnosc lotu serwera {types}, oczekiwano {expect}")
    ee_r = msgs[0]
    if with_cert:
        cert_r, cv_r, fin_r = msgs[1], msgs[2], msgs[3]
        pk = _parse_cert_pk(cert_r)
        if pk != identity["pk"]:
            raise FinishedVerificationError("Certificate nie niesie oczekiwanego klucza publicznego")
        sig = _parse_cv_sig(cv_r)
        cv_hash_c = digest(ch + sh + ee_r + cert_r).digest()
        if not identity["verify"](_cv_content(cv_hash_c), sig, pk):
            raise FinishedVerificationError("CertificateVerify odrzucony")
        before_r = ee_r + cert_r + cv_r
    else:
        fin_r = msgs[1]
        before_r = ee_r
    if not hmac.compare_digest(fin_r[4:], _hmac(s_hs_c.finished_key, digest(ch + sh + before_r).digest(), digest)):
        raise FinishedVerificationError("ServerFinished niepoprawny")
    th2_c = digest(ch + sh + before_r + fin_r).digest()
    fin_c = _msg(20, _hmac(c_hs_c.finished_key, th2_c, digest))
    c_plain = fin_c + b"\x16"
    c_aad = _aad(c_plain)
    c_record = RecordProtector(c_hs_c, audit).seal(c_plain, c_aad)

    opened_c = RecordProtector(c_hs_s, audit).open(c_record, tls_record_aad(len(c_record)))
    if opened_c[-1:] != b"\x16":
        raise FinishedVerificationError("ClientFinished bez content-type 0x16")
    fin_c_r = opened_c[:-1]
    th2_s = digest(ch + sh + flight).digest()
    if not hmac.compare_digest(fin_c_r[4:], _hmac(c_hs_s.finished_key, th2_s, digest)):
        raise FinishedVerificationError("ClientFinished niepoprawny")

    def _app(handshake_secret, th2):
        master = HKDF.extract(alg, _derive(handshake_secret, b"derived", empty, alg), zero)
        c_ap = _keys(_derive(master, b"c ap traffic", th2, alg), alg, False)
        s_ap = _keys(_derive(master, b"s ap traffic", th2, alg), alg, False)
        chain = _derive(master, b"res master", th2, alg)
        return c_ap, s_ap, chain

    t4 = pc()
    c_ap_c, s_ap_c, chain_c = _app(hs_c, th2_c)
    c_ap_s, s_ap_s, chain_s = _app(hs_s, th2_s)
    ks += pc() - t4
    client_keys = APKeys(c_ap_c, s_ap_c)
    server_keys = APKeys(c_ap_s, s_ap_s)
    hs_client = APKeys(c_hs_c, s_hs_c)
    hs_server = APKeys(c_hs_s, s_hs_s)
    if client_keys != server_keys or chain_c != chain_s or hs_client != hs_server:
        raise RuntimeError("strony nie uzgodnily kluczy ruchu")
    if c_ap_c.key == s_ap_c.key or c_hs_c.key == s_hs_c.key or c_ap_c.key == c_hs_c.key:
        raise RuntimeError("brak separacji kluczy kierunkowych lub handshake/aplikacja")
    if len(chain_c) != length or c_ap_c.finished_key != b"" or len(c_hs_c.finished_key) != length:
        raise RuntimeError("niepoprawna dlugosc chain_secret lub finished_key")
    return {
        "client_keys": client_keys,
        "server_keys": server_keys,
        "handshake_keys": hs_client,
        "chain_secret": chain_c,
        "msg_order": order_cert if with_cert else order_plain,
        "ks": ks,
        "auth": auth,
        "protectors": _protectors(c_ap_c, s_ap_c, audit),
    }


def _identity_from_sig(sig, cert_pk: bytes | None) -> dict:
    pk = cert_pk
    if pk is None:
        pk, _ = sig.keygen()

    def _sign(message: bytes) -> bytes:
        raw, _ = sig.sign(message)
        return raw

    def _verify(message: bytes, signature: bytes, public: bytes) -> bool:
        ok, _ = sig.verify(message, signature, public)
        return ok

    return {"pk": pk, "sign": _sign, "verify": _verify, "alg": sig.alg}


def _early_from_psk(psk: bytes, alg) -> bytes:
    return HKDF.extract(alg, b"\x00" * alg.digest_size, psk)


def _early_zeros(alg) -> bytes:
    zero = b"\x00" * alg.digest_size
    return HKDF.extract(alg, zero, zero)


def _result_from(parts: dict, *, wall0: int, t_kme: int, t_pqc: int, events: list, events_from: int,
                 key_id, session_id, mode, mode_tag, with_cert, alg, kem_alg, sig_alg,
                 hello_order, psk_mode, qkd_bytes, eqrng, ikm_len) -> HandshakeResult:
    return HandshakeResult(
        t_kme_ns=t_kme, t_pqc_ns=t_pqc, t_keyschedule_ns=parts["ks"], t_auth_ns=parts["auth"],
        t_wall_ns=time.perf_counter_ns() - wall0, client_keys=parts["client_keys"], server_keys=parts["server_keys"],
        handshake_keys=parts["handshake_keys"], protectors=parts["protectors"], chain_secret=parts["chain_secret"],
        key_ID=key_id, session_id=session_id, mode=mode, mode_tag=mode_tag, with_cert=with_cert,
        hash_alg=alg.name, kem_alg=kem_alg, sig_alg=sig_alg, msg_order=parts["msg_order"],
        client_hello_order=hello_order, psk_mode=psk_mode, audit_events=tuple(events[events_from:]),
        qkd_bytes=qkd_bytes, eqrng_draw_B=eqrng, ikm_len=ikm_len,
    )


def _run_pqc_handshake(kem, sig, *, hash_alg, audit, cert_pk, mode: str, mode_tag: bytes,
                       wall0: int, t_kme: int, events: list, events_from: int, session_id: bytes,
                       qkd_bytes: int) -> HandshakeResult:
    """Full ML-KEM + ML-DSA handshake (H1-MLKEM, and the H2 handshake fallback)."""
    if sig is None:
        raise RuntimeError("handshake PQC wymaga PQC_SIG (ML-DSA); nie podstawiam sekretu QKD")
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    mark = _pool_mark(kem, sig)
    pc = time.perf_counter_ns
    t_pqc = 0
    t0 = pc()
    identity = _identity_from_sig(sig, cert_pk)
    ek, _ = kem.keygen()
    ct, ss_s, _ = kem.encaps(ek)
    ss_c, _ = kem.decaps(ct)
    t_pqc += pc() - t0
    if ss_c != ss_s or len(ss_c) != 32:
        raise RuntimeError(f"{kem.alg}: strony nie uzgodnily SS_MLKEM")
    ch = _hello(1, os.urandom(32) + _key_share_client(_GROUP_MLKEM, ek))
    sh = _hello(2, os.urandom(32) + _key_share_server(_GROUP_MLKEM, ct))
    if _extension_types(ch[4 + 32:]) != [0x0033]:
        raise RuntimeError("ClientHello PQC: brak key_share")
    early = _early_zeros(alg)
    parts = _dhe_flight(ch, sh, early, early, ss_c, ss_s, identity, alg, digest, audit, True)
    return _result_from(
        parts, wall0=wall0, t_kme=t_kme, t_pqc=t_pqc, events=events, events_from=events_from,
        key_id=None, session_id=session_id, mode=mode, mode_tag=mode_tag, with_cert=True, alg=alg,
        kem_alg=kem.alg, sig_alg=identity["alg"], hello_order=("random", "key_share"), psk_mode=None,
        qkd_bytes=qkd_bytes, eqrng=_pool_draw(kem, mark), ikm_len=len(ss_c),
    )


def hybrid_qkd_pqc_handshake(link: QKDLink, kem, sig=None, hash_alg=_SHA384, with_cert: bool = False,
                             policy: QKDDegradationPolicy = QKDDegradationPolicy.FAIL_CLOSED,
                             audit: NonceAuditLog | None = None, audit_events: list | None = None,
                             cert_pk: bytes | None = None, tamper_server_psk: Callable[[bytes], bytes] | None = None,
                             tamper_ct: Callable[[bytes], bytes] | None = None, max_sync_retries: int = 3,
                             session_id: bytes | str = b"") -> HandshakeResult:
    """TLS 1.3 psk_dhe_ke. handshake_secret = HKDF-Extract(Derive-Secret(early, derived), SS_MLKEM).

    with_cert False is H2-HYB (binder + Finished). with_cert True adds ML-DSA CertificateVerify.
    FALLBACK_PQC runs a full ML-KEM + ML-DSA handshake and does not feed 0^32 into this schedule.
    """
    if with_cert and sig is None:
        raise ValueError("with_cert=True wymaga PQC_SIG")
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    policy = _policy(policy)
    events = [] if audit_events is None else audit_events
    events_from = len(events)
    session = _sid(session_id)
    wall0 = time.perf_counter_ns()
    pc = time.perf_counter_ns
    mark = _pool_mark(kem, sig if with_cert else None)
    t0 = pc()
    acquired = _acquire_or_fallback(link, policy, events, 0, "H2-HYB", max_sync_retries)
    t_kme = pc() - t0
    if acquired is None:
        return _run_pqc_handshake(
            kem, sig, hash_alg=alg, audit=audit, cert_pk=cert_pk, mode="PQC_ONLY_FALLBACK",
            mode_tag=_FALLBACK_REKEY, wall0=wall0, t_kme=t_kme, events=events, events_from=events_from,
            session_id=session, qkd_bytes=0,
        )
    key_id, psk_c, psk_s = acquired
    if tamper_server_psk is not None:
        psk_s = tamper_server_psk(psk_s)
    t_pqc = 0
    t1 = pc()
    ek, _ = kem.keygen()
    t_pqc += pc() - t1
    early_c = _early_from_psk(psk_c, alg)
    ch = _client_hello_hybrid(key_id, ek, alg, digest, early_c)
    length = alg.digest_size
    binder_tail = 2 + 1 + length
    early_s = _early_from_psk(psk_s, alg)
    ch_trunc = ch[:-binder_tail]
    binder_key_s = _derive(early_s, b"ext binder", digest(b"").digest(), alg)
    binder_fk_s = hkdf_expand_label(binder_key_s, b"finished", b"", length, alg)
    if not hmac.compare_digest(_hmac(binder_fk_s, digest(ch_trunc).digest(), digest), ch[-length:]):
        raise BinderVerificationError(f"serwer odrzucil binder PSK dla key_ID {key_id}")
    t2 = pc()
    ct, ss_s, _ = kem.encaps(ek)
    ct_wire = ct if tamper_ct is None else tamper_ct(ct)
    if len(ct_wire) != len(ct):
        raise ValueError("tamper_ct zmienil dlugosc szyfrogramu ML-KEM")
    ss_c, _ = kem.decaps(ct_wire)
    t_pqc += pc() - t2
    sh = _hello(2, os.urandom(32) + _key_share_server(_GROUP_MLKEM, ct_wire) + b"\x00\x29\x00\x02\x00\x00")
    identity = _identity_from_sig(sig, cert_pk) if with_cert else None
    parts = _dhe_flight(ch, sh, early_c, early_s, ss_c, ss_s, identity, alg, digest, audit, with_cert)
    return _result_from(
        parts, wall0=wall0, t_kme=t_kme, t_pqc=t_pqc, events=events, events_from=events_from,
        key_id=key_id, session_id=session, mode="H2-HYB", mode_tag=b"H2-HYB", with_cert=with_cert, alg=alg,
        kem_alg=kem.alg, sig_alg=None if identity is None else identity["alg"],
        hello_order=("random", "key_share", "psk_key_exchange_modes", "pre_shared_key"),
        psk_mode=_PSK_DHE_KE, qkd_bytes=32, eqrng=_pool_draw(kem, mark), ikm_len=len(ss_c),
    )


def pqc_only_handshake(kem, sig, hash_alg=_SHA384, audit: NonceAuditLog | None = None,
                       cert_pk: bytes | None = None, session_id: bytes | str = b"") -> HandshakeResult:
    """H1-MLKEM: ML-KEM key share plus an ML-DSA certificate. No QKD secret."""
    events: list = []
    return _run_pqc_handshake(
        kem, sig, hash_alg=hash_alg, audit=audit, cert_pk=cert_pk, mode="H1-MLKEM", mode_tag=b"H1-MLKEM",
        wall0=time.perf_counter_ns(), t_kme=0, events=events, events_from=0, session_id=_sid(session_id),
        qkd_bytes=0,
    )


def classical_a2_handshake(a2=None, hash_alg=_SHA384, audit: NonceAuditLog | None = None,
                           session_id: bytes | str = b"", sign_sk=None) -> HandshakeResult:
    """A2: ECDH P-256 + ECDSA P-256, key schedule SHA-384 (TLS_AES_256_GCM_SHA384).

    The ECDSA signature itself is SHA-256. Randomness is OpenSSL's, not the EQRNG pool.
    """
    curve = a2.curve if a2 is not None else ec.SECP256R1()
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    wall0 = time.perf_counter_ns()
    pc = time.perf_counter_ns
    t0 = pc()
    client_sk = ec.generate_private_key(curve)
    server_eph = ec.generate_private_key(curve)
    if sign_sk is None:
        sign_sk = ec.generate_private_key(curve)
    client_pub = client_sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    server_pub = server_eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    sign_pk = sign_sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ss_s = server_eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, client_pub))
    ss_c = client_sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, server_pub))
    t_pqc = pc() - t0
    if ss_c != ss_s or len(ss_c) != 32:
        raise RuntimeError("ECDH P-256: strony nie uzgodnily 32 B")

    def _sign(message: bytes) -> bytes:
        return sign_sk.sign(message, ec.ECDSA(hashes.SHA256()))

    def _verify(message: bytes, signature: bytes, public: bytes) -> bool:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(curve, public).verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    identity = {"pk": sign_pk, "sign": _sign, "verify": _verify, "alg": "ECDSA P-256"}
    ch = _hello(1, os.urandom(32) + _key_share_client(_GROUP_P256, client_pub))
    sh = _hello(2, os.urandom(32) + _key_share_server(_GROUP_P256, server_pub))
    early = _early_zeros(alg)
    events: list = []
    parts = _dhe_flight(ch, sh, early, early, ss_c, ss_s, identity, alg, digest, audit, True)
    return _result_from(
        parts, wall0=wall0, t_kme=0, t_pqc=t_pqc, events=events, events_from=0, key_id=None,
        session_id=_sid(session_id), mode="A2", mode_tag=b"A2", with_cert=True, alg=alg,
        kem_alg="ECDH P-256", sig_alg="ECDSA P-256", hello_order=("random", "key_share"), psk_mode=None,
        qkd_bytes=0, eqrng=0, ikm_len=32,
    )


def _T(label: bytes, session_id: bytes, epoch: int, key_id: str | None, ek: bytes, ct: bytes, digest,
       reset_tag: bytes = b"") -> bytes:
    parts = [label, session_id, epoch.to_bytes(8, "big")]
    if reset_tag:
        parts.append(reset_tag)
    if key_id is not None:
        parts.append(key_id.encode("ascii"))
    parts.extend((ek, ct))
    return digest(b"".join(parts)).digest()


def _expand_epoch(prk: bytes, transcript: bytes, alg):
    length = alg.digest_size
    c_secret = hkdf_expand_label(prk, b"c ep traffic", transcript, length, alg)
    s_secret = hkdf_expand_label(prk, b"s ep traffic", transcript, length, alg)
    confirm = hkdf_expand_label(prk, b"ep confirm", transcript, length, alg)
    chain = hkdf_expand_label(prk, b"ep chain", transcript, length, alg)
    return _keys(c_secret, alg, False), _keys(s_secret, alg, False), confirm, chain


def _finish_epoch(*, label: bytes, session_id: bytes, epoch: int, key_id: str | None, ek: bytes, ct: bytes,
                  ikm_c: bytes, ikm_s: bytes, server_key_id: str | None, server_ek: bytes, server_ct: bytes,
                  prev_chain: bytes, alg, digest, audit, events: list, events_from: int, mode: str,
                  mode_tag: bytes, qkd_bytes: int, eqrng: int, t_kme: int, t_pqc: int, wall0: int,
                  reset_tag: bytes = b"") -> EpochResult:
    if label == _HYBRID_REKEY:
        if key_id is None or server_key_id is None or len(ikm_c) != 64 or len(ikm_s) != 64:
            raise RuntimeError("H2-HYB-REKEY-v1 wymaga key_ID oraz IKM = SS_QKD || SS_MLKEM")
    if label == _FALLBACK_REKEY:
        if key_id is not None or server_key_id is not None or len(ikm_c) != 32 or len(ikm_s) != 32:
            raise RuntimeError("H2-PQC-FALLBACK-v1 pomija key_ID i bierze samo SS_MLKEM (32 B)")
        if label == _HYBRID_REKEY:
            raise RuntimeError("FALLBACK_PQC nie moze uzyc etykiety H2-HYB-REKEY-v1")
    if len(prev_chain) != alg.digest_size:
        raise ValueError(f"prev_chain_secret ma {len(prev_chain)} B, skrot ma {alg.digest_size} B")
    pc = time.perf_counter_ns
    t0 = pc()
    t_c = _T(label, session_id, epoch, key_id, ek, ct, digest, reset_tag)
    t_s = _T(label, session_id, epoch, server_key_id, server_ek, server_ct, digest, reset_tag)
    salt_c = digest(prev_chain + t_c).digest()
    salt_s = digest(prev_chain + t_s).digest()
    prk_c = HKDF.extract(alg, salt_c, ikm_c)
    prk_s = HKDF.extract(alg, salt_s, ikm_s)
    c_c, s_c, confirm_c, chain_c = _expand_epoch(prk_c, t_c, alg)
    c_s, s_s, confirm_s, chain_s = _expand_epoch(prk_s, t_s, alg)
    t_ks = pc() - t0
    t1 = pc()
    tags_c = (_hmac(confirm_c, b"client_confirm" + t_c, digest), _hmac(confirm_c, b"server_confirm" + t_c, digest))
    tags_s = (_hmac(confirm_s, b"client_confirm" + t_s, digest), _hmac(confirm_s, b"server_confirm" + t_s, digest))
    ok = hmac.compare_digest(tags_c[0], tags_s[0]) and hmac.compare_digest(tags_c[1], tags_s[1])
    t_auth = pc() - t1
    if not ok:
        raise KeyConfirmError(f"KeyConfirm odrzucony w epoce {epoch} (etykieta {label.decode('ascii')})")
    if c_c != c_s or s_c != s_s or chain_c != chain_s:
        raise KeyConfirmError(f"KeyConfirm zgodny, ale klucze epoki {epoch} roznia sie")
    if c_c.key == s_c.key:
        raise RuntimeError("brak separacji kierunkow epoki")
    client_keys = APKeys(c_c, s_c)
    return EpochResult(
        t_kme_ns=t_kme, t_pqc_ns=t_pqc, t_keyschedule_ns=t_ks, t_auth_ns=t_auth,
        t_wall_ns=pc() - wall0, client_keys=client_keys, server_keys=APKeys(c_s, s_s),
        protectors=_protectors(c_c, s_c, audit), chain_secret=chain_c, key_ID=key_id, session_id=session_id,
        epoch=epoch, mode=mode, mode_tag=mode_tag, label=label, audit_events=tuple(events[events_from:]),
        qkd_bytes=qkd_bytes, eqrng_draw_B=eqrng, ikm_len=len(ikm_c), qkd_in_ikm=label == _HYBRID_REKEY,
    )


def _kem_share(kem) -> tuple[bytes, bytes, bytes, bytes, int]:
    pc = time.perf_counter_ns
    t0 = pc()
    ek, _ = kem.keygen()
    ct, ss_s, _ = kem.encaps(ek)
    ss_c, _ = kem.decaps(ct)
    return ek, ct, ss_c, ss_s, pc() - t0


def rekey_hybrid_qkd_pqc(link: QKDLink, kem, prev_chain_secret: bytes, session_id: bytes | str, epoch: int,
                         hash_alg=_SHA384, policy: QKDDegradationPolicy = QKDDegradationPolicy.FAIL_CLOSED,
                         audit: NonceAuditLog | None = None, audit_events: list | None = None,
                         tamper_server_ek: Callable[[bytes], bytes] | None = None,
                         tamper_server_key_id: Callable[[str], str] | None = None,
                         max_sync_retries: int = 3) -> EpochResult:
    """Hybrid epoch combiner. Not TLS 1.3 KeyUpdate.

    FALLBACK_PQC uses label H2-PQC-FALLBACK-v1, omits key_ID and sets IKM to SS_MLKEM only.
    """
    if epoch < 1:
        raise ValueError("epoka rekey musi byc >= 1")
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    policy = _policy(policy)
    events = [] if audit_events is None else audit_events
    events_from = len(events)
    session = _sid(session_id)
    wall0 = time.perf_counter_ns()
    pc = time.perf_counter_ns
    mark = _pool_mark(kem, None)
    t0 = pc()
    acquired = _acquire_or_fallback(link, policy, events, epoch, "H2-HYB", max_sync_retries)
    t_kme = pc() - t0
    ek, ct, ss_c, ss_s, t_pqc = _kem_share(kem)
    if ss_c != ss_s:
        raise RuntimeError("ML-KEM: strony nie uzgodnily SS w rotacji")
    eq_resets = getattr(kem.pool, "reset_count", 0)
    reset_tag = (link.reset_count.to_bytes(4, "big") + eq_resets.to_bytes(4, "big")
                 if (link.reset_count or eq_resets) else b"")
    if acquired is None:
        return _finish_epoch(
            label=_FALLBACK_REKEY, session_id=session, epoch=epoch, key_id=None, ek=ek, ct=ct,
            ikm_c=ss_c, ikm_s=ss_s, server_key_id=None, server_ek=ek, server_ct=ct,
            prev_chain=prev_chain_secret, alg=alg, digest=digest, audit=audit, events=events,
            events_from=events_from, mode="PQC_ONLY_FALLBACK", mode_tag=_FALLBACK_REKEY, qkd_bytes=0,
            eqrng=_pool_draw(kem, mark), t_kme=t_kme, t_pqc=t_pqc, wall0=wall0, reset_tag=reset_tag,
        )
    key_id, psk_c, psk_s = acquired
    server_ek = ek if tamper_server_ek is None else tamper_server_ek(ek)
    server_key_id = key_id if tamper_server_key_id is None else tamper_server_key_id(key_id)
    return _finish_epoch(
        label=_HYBRID_REKEY, session_id=session, epoch=epoch, key_id=key_id, ek=ek, ct=ct,
        ikm_c=psk_c + ss_c, ikm_s=psk_s + ss_s, server_key_id=server_key_id, server_ek=server_ek, server_ct=ct,
        prev_chain=prev_chain_secret, alg=alg, digest=digest, audit=audit, events=events, events_from=events_from,
        mode="H2-HYB", mode_tag=_HYBRID_REKEY, qkd_bytes=32, eqrng=_pool_draw(kem, mark),
        t_kme=t_kme, t_pqc=t_pqc, wall0=wall0, reset_tag=reset_tag,
    )


def rekey_mlkem_only(kem, prev_chain_secret: bytes, session_id: bytes | str, epoch: int, hash_alg=_SHA384,
                     audit: NonceAuditLog | None = None) -> EpochResult:
    """ML-KEM-only epoch. Label H1-MLKEM-REKEY-v1, IKM = SS_MLKEM, no key_ID."""
    if epoch < 1:
        raise ValueError("epoka rekey musi byc >= 1")
    alg = resolve_hash(hash_alg)
    _, digest = hashlib_for(alg)
    events: list = []
    wall0 = time.perf_counter_ns()
    mark = _pool_mark(kem, None)
    ek, ct, ss_c, ss_s, t_pqc = _kem_share(kem)
    eq_resets = getattr(kem.pool, "reset_count", 0)
    reset_tag = eq_resets.to_bytes(4, "big") if eq_resets else b""
    return _finish_epoch(
        label=_MLKEM_REKEY, session_id=_sid(session_id), epoch=epoch, key_id=None, ek=ek, ct=ct,
        ikm_c=ss_c, ikm_s=ss_s, server_key_id=None, server_ek=ek, server_ct=ct, prev_chain=prev_chain_secret,
        alg=alg, digest=digest, audit=audit, events=events, events_from=0, mode="H1-MLKEM", mode_tag=_MLKEM_REKEY,
        qkd_bytes=0, eqrng=_pool_draw(kem, mark), t_kme=0, t_pqc=t_pqc, wall0=wall0, reset_tag=reset_tag,
    )


def _chat(protectors: DirectionalProtectors, n: int, tag: bytes) -> None:
    for i in range(n):
        body = tag + b"c" + bytes([i])
        ct = protectors.c_tx.seal(body, b"c")
        if protectors.c_rx.open(ct, b"c") != body:
            raise RuntimeError("ramka klient->serwer")
        body = tag + b"s" + bytes([i])
        ct = protectors.s_tx.seal(body, b"s")
        if protectors.s_rx.open(ct, b"s") != body:
            raise RuntimeError("ramka serwer->klient")


def _check_handshake(hs: HandshakeResult, *, mode: str, order: tuple, qkd: int, eqrng: int, ikm: int,
                     cert: bool, hello: tuple, digest_len: int) -> None:
    if hs.mode != mode or hs.msg_order != order or hs.with_cert is not cert or hs.client_hello_order != hello:
        raise AssertionError(f"{mode}: tryb lub kolejnosc komunikatow")
    if hs.client_keys != hs.server_keys:
        raise AssertionError(f"{mode}: klucze stron roznia sie")
    if hs.client_keys.client_write.key == hs.client_keys.server_write.key:
        raise AssertionError(f"{mode}: brak separacji kierunkow")
    if hs.handshake_keys.client_write.key == hs.handshake_keys.server_write.key:
        raise AssertionError(f"{mode}: handshake bez separacji kierunkow")
    if hs.handshake_keys.client_write.key == hs.client_keys.client_write.key:
        raise AssertionError(f"{mode}: klucz aplikacyjny rowny kluczowi handshake")
    if hs.total_ns <= 0 or hs.qkd_bytes != qkd or hs.eqrng_draw_B != eqrng or hs.ikm_len != ikm:
        raise AssertionError(
            f"{mode}: total_ns={hs.total_ns} qkd={hs.qkd_bytes} eqrng={hs.eqrng_draw_B} ikm={hs.ikm_len}")
    if len(hs.chain_secret) != digest_len:
        raise AssertionError(f"{mode}: chain_secret {len(hs.chain_secret)} B")
    if hs.protectors.c_tx.seq != 0 or hs.protectors.s_tx.seq != 0:
        raise AssertionError(f"{mode}: seq aplikacji nie startuje od 0")


def smoke_session(data_dir: Path | None = None) -> dict:
    """In-process checks for the new session variants. Does not replace verification tests 1-19."""
    from cryptography.exceptions import InvalidTag

    from .pqc_kem import ClassicalA2, EQRNGPool, PQC_KEM, PQC_SIG

    root = Path(__file__).resolve().parents[1]
    data = Path(data_dir) if data_dir is not None else root / "Data"
    link = QKDLink.from_data_dir(data, "smoke-session")
    pool = EQRNGPool(data)
    kem768 = PQC_KEM("ML-KEM-768", pool)
    kem1024 = PQC_KEM("ML-KEM-1024", pool)
    dsa65 = PQC_SIG("ML-DSA-65", pool)
    dsa87 = PQC_SIG("ML-DSA-87", pool)
    pk65, _ = dsa65.keygen()
    pk87, _ = dsa87.keygen()
    audit = NonceAuditLog()
    sid = b"H2-session-smoke-v1"
    order_plain = ("EncryptedExtensions", "ServerFinished")
    order_cert = ("EncryptedExtensions", "Certificate", "CertificateVerify", "ServerFinished")
    hello_hyb = ("random", "key_share", "psk_key_exchange_modes", "pre_shared_key")
    hello_ke = ("random", "key_share")

    def flip(buf: bytes) -> bytes:
        raw = bytearray(buf)
        raw[0] ^= 0x01
        return bytes(raw)

    def flip_id(kid: str) -> str:
        raw = bytearray(kid.encode("ascii"))
        raw[0] ^= 0x01
        return raw.decode("ascii")

    def drain(target: QKDLink) -> None:
        while target.keys_remaining:
            number = min(128, target.keys_remaining)
            got = target.kme_a.get_key("SAE-B", number=number)["keys"]
            target.kme_b.get_key_with_key_ids("SAE-A", [item["key_ID"] for item in got])

    l3 = hybrid_qkd_pqc_handshake(link, kem768, audit=audit, session_id=sid)
    _check_handshake(l3, mode="H2-HYB", order=order_plain, qkd=32, eqrng=96, ikm=32, cert=False,
                     hello=hello_hyb, digest_len=48)
    if l3.psk_mode != 0x01 or l3.mode_tag != b"H2-HYB":
        raise AssertionError("H2-HYB: oczekiwano psk_dhe_ke i etykiety H2-HYB")
    _chat(l3.protectors, 4, b"L3")
    chain = l3.chain_secret
    for epoch in range(1, 4):
        ep = rekey_hybrid_qkd_pqc(link, kem768, chain, sid, epoch, audit=audit)
        if ep.mode != "H2-HYB" or ep.label != _HYBRID_REKEY or ep.qkd_bytes != 32 or ep.eqrng_draw_B != 96:
            raise AssertionError(f"rekey epoki {epoch}: qkd={ep.qkd_bytes} eqrng={ep.eqrng_draw_B} label={ep.label}")
        if not ep.qkd_in_ikm or ep.ikm_len != 64 or ep.client_keys == l3.client_keys:
            raise AssertionError(f"rekey epoki {epoch}: IKM lub klucz nie jest nowy")
        if ep.client_keys.client_write.key == ep.client_keys.server_write.key:
            raise AssertionError(f"rekey epoki {epoch}: brak separacji")
        _chat(ep.protectors, 4, b"E" + bytes([epoch]))
        chain = ep.chain_secret

    l5 = hybrid_qkd_pqc_handshake(link, kem1024, audit=audit, session_id=sid)
    _check_handshake(l5, mode="H2-HYB", order=order_plain, qkd=32, eqrng=96, ikm=32, cert=False,
                     hello=hello_hyb, digest_len=48)
    _chat(l5.protectors, 2, b"L5")
    l3d = hybrid_qkd_pqc_handshake(link, kem768, dsa65, with_cert=True, cert_pk=pk65, audit=audit, session_id=sid)
    _check_handshake(l3d, mode="H2-HYB", order=order_cert, qkd=32, eqrng=128, ikm=32, cert=True,
                     hello=hello_hyb, digest_len=48)
    _chat(l3d.protectors, 2, b"L3D")
    l5d = hybrid_qkd_pqc_handshake(link, kem1024, dsa87, with_cert=True, cert_pk=pk87, audit=audit, session_id=sid)
    _check_handshake(l5d, mode="H2-HYB", order=order_cert, qkd=32, eqrng=128, ikm=32, cert=True,
                     hello=hello_hyb, digest_len=48)
    _chat(l5d.protectors, 2, b"L5D")

    h1_l3 = pqc_only_handshake(kem768, dsa65, cert_pk=pk65, audit=audit, session_id=sid)
    _check_handshake(h1_l3, mode="H1-MLKEM", order=order_cert, qkd=0, eqrng=128, ikm=32, cert=True,
                     hello=hello_ke, digest_len=48)
    _chat(h1_l3.protectors, 2, b"H1L3")
    h1_ep = rekey_mlkem_only(kem768, h1_l3.chain_secret, sid, 1, audit=audit)
    if h1_ep.label != _MLKEM_REKEY or h1_ep.qkd_bytes != 0 or h1_ep.eqrng_draw_B != 96 or h1_ep.ikm_len != 32:
        raise AssertionError("rekey ML-KEM: zly IKM lub etykieta")
    _chat(h1_ep.protectors, 2, b"H1E")
    h1_l5 = pqc_only_handshake(kem1024, dsa87, cert_pk=pk87, audit=audit, session_id=sid)
    _check_handshake(h1_l5, mode="H1-MLKEM", order=order_cert, qkd=0, eqrng=128, ikm=32, cert=True,
                     hello=hello_ke, digest_len=48)
    _chat(h1_l5.protectors, 2, b"H1L5")

    off = pool.bytes_used
    a2 = classical_a2_handshake(ClassicalA2(), audit=audit, session_id=sid)
    _check_handshake(a2, mode="A2", order=order_cert, qkd=0, eqrng=0, ikm=32, cert=True,
                     hello=hello_ke, digest_len=48)
    if pool.bytes_used != off:
        raise AssertionError("A2 pobral bajty z puli EQRNG")
    if a2.hash_alg != "sha384":
        raise AssertionError(f"A2 hash {a2.hash_alg}")
    _chat(a2.protectors, 2, b"A2")
    if audit.duplicates != 0 or audit.records < 2:
        raise AssertionError(f"NonceAuditLog duplicates={audit.duplicates} records={audit.records}")

    try:
        hybrid_qkd_pqc_handshake(link, kem768, tamper_server_psk=flip, session_id=sid)
        raise AssertionError("flip SS_QKD nie odrzucil bindera")
    except BinderVerificationError:
        pass
    try:
        hybrid_qkd_pqc_handshake(link, kem768, tamper_ct=flip, session_id=sid)
        raise AssertionError("flip ct nie odrzucil lotu serwera")
    except (InvalidTag, FinishedVerificationError):
        pass
    base = hybrid_qkd_pqc_handshake(link, kem768, session_id=sid)
    try:
        rekey_hybrid_qkd_pqc(link, kem768, base.chain_secret, sid, 1, tamper_server_ek=flip)
        raise AssertionError("flip ek nie odrzucil KeyConfirm")
    except KeyConfirmError:
        pass
    try:
        rekey_hybrid_qkd_pqc(link, kem768, base.chain_secret, sid, 1, tamper_server_key_id=flip_id)
        raise AssertionError("flip key_ID nie odrzucil KeyConfirm")
    except KeyConfirmError:
        pass

    alarm = link.copy("smoke-qber")
    alarm.set_qber_alarm(True, "test QBER")
    left = alarm.keys_remaining
    off = pool.bytes_used
    try:
        hybrid_qkd_pqc_handshake(alarm, kem768, policy=QKDDegradationPolicy.FAIL_CLOSED, session_id=sid)
        raise AssertionError("FAIL_CLOSED nie podniosl QBERAlarmError")
    except QBERAlarmError:
        pass
    if alarm.keys_remaining != left or pool.bytes_used != off:
        raise AssertionError("alarm QBER skonsumowal klucz albo entropie")
    fb_hs = hybrid_qkd_pqc_handshake(
        alarm, kem768, dsa65, cert_pk=pk65, policy=QKDDegradationPolicy.FALLBACK_PQC, session_id=sid)
    if (fb_hs.mode != "PQC_ONLY_FALLBACK" or fb_hs.mode_tag != _FALLBACK_REKEY or fb_hs.qkd_bytes != 0
            or fb_hs.eqrng_draw_B < 128 or fb_hs.with_cert is not True or fb_hs.key_ID is not None):
        raise AssertionError("fallback handshake po QBER")
    if not any(ev["reason"] == "QBERAlarmError" and ev["new_mode"] == "PQC_ONLY_FALLBACK" for ev in fb_hs.audit_events):
        raise AssertionError("brak zdarzenia audytu dla fallbacku handshake")

    empty = link.copy("smoke-empty")
    drain(empty)
    try:
        hybrid_qkd_pqc_handshake(empty, kem768, policy=QKDDegradationPolicy.FAIL_CLOSED, session_id=sid)
        raise AssertionError("FAIL_CLOSED nie podniosl KeyExhaustedError")
    except KeyExhaustedError:
        pass
    fb_empty = hybrid_qkd_pqc_handshake(
        empty, kem768, dsa65, cert_pk=pk65, policy=QKDDegradationPolicy.FALLBACK_PQC, session_id=sid)
    if fb_empty.mode != "PQC_ONLY_FALLBACK" or fb_empty.qkd_bytes != 0:
        raise AssertionError("fallback handshake po wyczerpaniu KMS")

    live = link.copy("smoke-rekey-qber")
    started = hybrid_qkd_pqc_handshake(live, kem768, session_id=sid)
    live.set_qber_alarm(True, "test QBER rekey")
    try:
        rekey_hybrid_qkd_pqc(live, kem768, started.chain_secret, sid, 1, policy=QKDDegradationPolicy.FAIL_CLOSED)
        raise AssertionError("rekey FAIL_CLOSED nie podniosl QBERAlarmError")
    except QBERAlarmError:
        pass
    fb_ep = rekey_hybrid_qkd_pqc(
        live, kem768, started.chain_secret, sid, 1, policy=QKDDegradationPolicy.FALLBACK_PQC)
    if (fb_ep.mode != "PQC_ONLY_FALLBACK" or fb_ep.label != _FALLBACK_REKEY or fb_ep.mode_tag != _FALLBACK_REKEY
            or fb_ep.key_ID is not None or fb_ep.qkd_bytes != 0 or fb_ep.eqrng_draw_B != 96 or fb_ep.ikm_len != 32
            or fb_ep.qkd_in_ikm):
        raise AssertionError(
            f"fallback rekey: label={fb_ep.label!r} qkd={fb_ep.qkd_bytes} eq={fb_ep.eqrng_draw_B} ikm={fb_ep.ikm_len}")
    if fb_ep.client_keys != fb_ep.server_keys or fb_ep.client_keys.client_write.key == fb_ep.client_keys.server_write.key:
        raise AssertionError("fallback rekey: klucze")
    if not any(ev["new_mode"] == "PQC_ONLY_FALLBACK" and ev["reason"] == "QBERAlarmError" for ev in fb_ep.audit_events):
        raise AssertionError("brak zdarzenia audytu dla fallbacku epoki")

    spent = link.copy("smoke-rekey-empty")
    started = hybrid_qkd_pqc_handshake(spent, kem768, session_id=sid)
    drain(spent)
    try:
        rekey_hybrid_qkd_pqc(spent, kem768, started.chain_secret, sid, 1, policy=QKDDegradationPolicy.FAIL_CLOSED)
        raise AssertionError("rekey FAIL_CLOSED nie podniosl KeyExhaustedError")
    except KeyExhaustedError:
        pass
    fb_spent = rekey_hybrid_qkd_pqc(
        spent, kem768, started.chain_secret, sid, 1, policy=QKDDegradationPolicy.FALLBACK_PQC)
    if fb_spent.label != _FALLBACK_REKEY or fb_spent.qkd_in_ikm or fb_spent.qkd_bytes != 0:
        raise AssertionError("fallback rekey po wyczerpaniu KMS uzyl sekretu QKD")

    synced = link.copy("smoke-sync")
    removed = synced.inject_sync_fault(1)
    hs_sync = hybrid_qkd_pqc_handshake(synced, kem768, audit=audit, session_id=sid)
    if hs_sync.mode != "H2-HYB" or hs_sync.key_ID in removed or hs_sync.client_keys != hs_sync.server_keys:
        raise AssertionError("resynchronizacja po inject_sync_fault(1) nie ustalila H2-HYB")
    if not any(ev["reason"] == "UnknownKeyIDError" for ev in hs_sync.audit_events):
        raise AssertionError("brak wpisu audytu o utracie synchronizacji")
    _chat(hs_sync.protectors, 2, b"SYNC")

    closed = link.copy("smoke-sync-closed")
    closed.inject_sync_fault(3)
    try:
        hybrid_qkd_pqc_handshake(closed, kem768, policy=QKDDegradationPolicy.FAIL_CLOSED, max_sync_retries=3)
        raise AssertionError("wyczerpanie resynchronizacji nie podnioslo KeySyncError")
    except KeySyncError:
        pass
    opened = link.copy("smoke-sync-fb")
    opened.inject_sync_fault(3)
    fb_sync = hybrid_qkd_pqc_handshake(
        opened, kem768, dsa65, cert_pk=pk65, policy=QKDDegradationPolicy.FALLBACK_PQC, max_sync_retries=3,
        session_id=sid)
    if fb_sync.mode != "PQC_ONLY_FALLBACK" or not any(str(ev["reason"]).startswith("sync_exhausted") for ev in fb_sync.audit_events):
        raise AssertionError("fallback po wyczerpaniu resynchronizacji")

    if audit.duplicates != 0:
        raise AssertionError(f"NonceAuditLog duplicates={audit.duplicates} po calej sesji")
    summary = {
        "ok": True,
        "variants": ["H2-HYB-L3", "H2-HYB-L5", "H2-HYB-L3+DSA", "H2-HYB-L5+DSA", "H1-MLKEM-L3", "H1-MLKEM-L5", "A2"],
        "audit_records": audit.records,
        "audit_duplicates": audit.duplicates,
        "h2_l3_total_us": l3.total_ns / 1e3,
        "h2_l3_dsa_eqrng_B": l3d.eqrng_draw_B,
        "h2_l3_eqrng_B": l3.eqrng_draw_B,
        "fallback_label": fb_ep.label.decode("ascii"),
        "resync_key_ID": hs_sync.key_ID,
    }
    log.info(
        "smoke session OK: warianty %s, audit records=%d duplicates=%d, H2-HYB-L3 %.1f us",
        ",".join(summary["variants"]), audit.records, audit.duplicates, summary["h2_l3_total_us"],
    )
    return summary
