"""Pomocnicze funkcje pomiarowe i prymitywy TLS przeniesione z Hybrydy 1.

Pakiet `hybrid1` nie jest importowany: `crypto_schemes.py` wymaga `oqs`, ktorego ten modul nie uzywa.
Harmonogram kluczy domyslnie uzywa SHA-384 (`TLS_AES_256_GCM_SHA384`); SHA-256 jest jawnym `hash_alg`.
"""

from __future__ import annotations

import csv
import ctypes
import gc
import hashlib
import json
import logging
import math
import platform
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

log = logging.getLogger("hybrid2.h1")


# =====================================================================================================
# Hybryda 1/hybrid1/benchmarks.py
# =====================================================================================================

# Źródło: Hybryda 1/hybrid1/benchmarks.py (bez zmian)
MB = 1024 * 1024
RECORD_16K = 16 * 1024
SMART_GRID_FRAME = 160
SMART_GRID_LIMIT_US = 3000.0
SMART_GRID_RATE_HZ = 1000


# Źródło: Hybryda 1/hybrid1/benchmarks.py (bez zmian)
def pin_to_performance_core() -> dict:
    """Windows: przypina proces do jednego rdzenia o najwyzszej klasie wydajnosci (rdzen P) i podnosi priorytet."""
    info = {"pinned": False}
    if platform.system() != "Windows":
        return info
    k32 = ctypes.windll.kernel32
    length = ctypes.c_ulong(0)
    k32.GetLogicalProcessorInformationEx(0, None, ctypes.byref(length))
    buf = ctypes.create_string_buffer(length.value)
    if not k32.GetLogicalProcessorInformationEx(0, buf, ctypes.byref(length)):
        return info
    cores, off, raw = [], 0, buf.raw
    while off < length.value:
        size = int.from_bytes(raw[off + 4:off + 8], "little")
        eff_class = raw[off + 9]
        mask = int.from_bytes(raw[off + 32:off + 40], "little")
        group = int.from_bytes(raw[off + 40:off + 42], "little")
        if group == 0:
            cores.append((eff_class, mask))
        off += size
    if not cores:
        return info
    top = max(c[0] for c in cores)
    perf = [m for e, m in cores if e == top]
    chosen = perf[-1] & -perf[-1]
    proc = k32.GetCurrentProcess()
    k32.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    ok = bool(k32.SetProcessAffinityMask(proc, chosen))
    k32.SetPriorityClass(proc, 0x00000080)
    # PROCESS_POWER_THROTTLING_STATE {Version=1, ControlMask=EXECUTION_SPEED, StateMask=0}: wylacza EcoQoS
    throttling = (ctypes.c_ulong * 3)(1, 0x1, 0x0)
    k32.SetProcessInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    ecoqos_off = bool(k32.SetProcessInformation(proc, 4, ctypes.byref(throttling), ctypes.sizeof(throttling)))
    info.update({
        "ecoqos_disabled": ecoqos_off,
        "pinned": ok,
        "affinity_mask": hex(chosen),
        "logical_cpu": chosen.bit_length() - 1,
        "efficiency_classes": sorted({c[0] for c in cores}),
        "n_cores_top_class": len(perf),
        "n_cores_total": len(cores),
        "priority": "HIGH_PRIORITY_CLASS",
    })
    log.info("Przypieto proces do logicznego CPU %d (klasa wydajnosci %d; rdzeni P: %d z %d)",
             info["logical_cpu"], top, len(perf), len(cores))
    return info


# Źródło: Hybryda 1/hybrid1/benchmarks.py (bez zmian)
def summarize(ns: np.ndarray) -> dict:
    us = ns.astype(np.float64) / 1e3
    return {
        "n": int(us.size),
        "mean_us": float(us.mean()),
        "median_us": float(np.median(us)),
        "std_us": float(us.std(ddof=1)) if us.size > 1 else 0.0,
        "p95_us": float(np.percentile(us, 95)),
        "p99_us": float(np.percentile(us, 99)),
        "p99_9_us": float(np.percentile(us, 99.9)),
        "min_us": float(us.min()),
        "max_us": float(us.max()),
        "mean_ms": float(us.mean() / 1e3),
        "median_ms": float(np.median(us) / 1e3),
        "p95_ms": float(np.percentile(us, 95) / 1e3),
        "p99_ms": float(np.percentile(us, 99) / 1e3),
        "p99_9_ms": float(np.percentile(us, 99.9) / 1e3),
        "max_ms": float(us.max() / 1e3),
        "source": "measured",
    }


# Źródło: Hybryda 1/hybrid1/benchmarks.py (bez zmian)
@contextmanager
def quiet_measurement_window():
    """Na czas okna perf_counter podnosi poziom plikow logu do WARNING.

    Powtorne resety buforow zapisuja sie przez log.debug, ale wolaja je haki `before`
    zanim wystartuje stoper. Ten kontekst ich nie obejmuje i w finally wraca DEBUG.
    """
    touched = []
    for handler in logging.getLogger().handlers:
        if isinstance(handler, logging.FileHandler) and handler.level < logging.WARNING:
            touched.append((handler, handler.level))
            handler.setLevel(logging.WARNING)
    try:
        yield
    finally:
        for handler, level in touched:
            handler.setLevel(level)


def measure_ns(fn: Callable[[], object], n: int, warmup: int,
               before: Callable[[], None] | None = None) -> np.ndarray:
    """Czas pojedynczego wywolania fn (perf_counter_ns); `before` wykonywane poza oknem pomiaru."""
    for _ in range(warmup):
        if before:
            before()
        with quiet_measurement_window():
            fn()
    out = np.empty(n, dtype=np.int64)
    pc = time.perf_counter_ns
    gc_was = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for i in range(n):
            if before:
                before()
            with quiet_measurement_window():
                t0 = pc()
                fn()
                out[i] = pc() - t0
    finally:
        if gc_was:
            gc.enable()
    return out


# =====================================================================================================
# Hybryda 1/hybrid1/crypto_schemes.py
# =====================================================================================================

_SHA256 = hashes.SHA256()
_SHA384 = hashes.SHA384()


def resolve_hash(hash_alg=None):
    """Canonical SHA-384 (default) or SHA-256. Accepts a name or a cryptography hash object."""
    if hash_alg is None:
        return _SHA384
    if isinstance(hash_alg, str):
        key = hash_alg.lower().replace("-", "").replace("_", "")
        if key == "sha384":
            return _SHA384
        if key == "sha256":
            return _SHA256
        raise ValueError(f"nieobslugiwany skrot: {hash_alg}")
    name = getattr(hash_alg, "name", "")
    if name == "sha384":
        return _SHA384
    if name == "sha256":
        return _SHA256
    raise ValueError(f"nieobslugiwany skrot: {name or type(hash_alg).__name__}")


def hashlib_for(hash_alg):
    alg = resolve_hash(hash_alg)
    return alg, getattr(hashlib, alg.name)


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int, hash_alg=None) -> bytes:
    """HKDF-Expand-Label (RFC 8446 7.1). `hash_alg` defaults to SHA-384; pass `_SHA256` for the old schedule."""
    alg = resolve_hash(hash_alg)
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return HKDFExpand(alg, length, info).derive(secret)


@dataclass(frozen=True)
class TrafficKeys:
    key: bytes
    iv: bytes
    finished_key: bytes


def tls13_traffic_keys(shared_secret: bytes, transcript_hash: bytes,
                       label: bytes = b"s hs traffic", hash_alg=None) -> TrafficKeys:
    """HKDF (default SHA-384): shared secret -> AES-256-GCM key, IV and Finished key of length Hash.length."""
    alg, fn = hashlib_for(hash_alg)
    length = alg.digest_size
    early = HKDF.extract(alg, b"\x00" * length, b"\x00" * length)
    derived = hkdf_expand_label(early, b"derived", fn(b"").digest(), length, alg)
    handshake_secret = HKDF.extract(alg, derived, shared_secret)
    traffic = hkdf_expand_label(handshake_secret, label, transcript_hash, length, alg)
    return TrafficKeys(
        key=hkdf_expand_label(traffic, b"key", b"", 32, alg),
        iv=hkdf_expand_label(traffic, b"iv", b"", 12, alg),
        finished_key=hkdf_expand_label(traffic, b"finished", b"", length, alg),
    )


class NonceAuditLog:
    """Pairs (SHA-256(key), nonce) used in AES-GCM. `duplicates` counts any key-nonce reuse."""

    MAX_LOGGED_ERRORS = 10

    def __init__(self) -> None:
        self._seen: set[tuple[bytes, bytes]] = set()
        self.duplicates = 0
        self.records = 0

    @property
    def unique_records(self) -> int:
        return len(self._seen)

    def _record_token(self, token: tuple[bytes, bytes]) -> None:
        self.records += 1
        if token in self._seen:
            self.duplicates += 1
            if self.duplicates <= self.MAX_LOGGED_ERRORS:
                log.error("powtorzenie pary (klucz, nonce) w AES-GCM (rekord %d, duplikat #%d)",
                          self.records, self.duplicates)
        else:
            self._seen.add(token)

    def observe(self, key: bytes, nonce: bytes) -> None:
        self._record_token((hashlib.sha256(key).digest(), bytes(nonce)))

    def observe_span(self, key: bytes, iv: int, count: int, start_seq: int = 0) -> None:
        """Register `count` sequential TLS 1.3 nonces `(iv ^ seq)` for one key outside timed loops."""
        if count <= 0:
            return
        key_hash = hashlib.sha256(key).digest()
        seen = self._seen
        for seq in range(start_seq, start_seq + count):
            token = (key_hash, (iv ^ seq).to_bytes(12, "big"))
            self.records += 1
            if token in seen:
                self.duplicates += 1
                if self.duplicates <= self.MAX_LOGGED_ERRORS:
                    log.error("powtorzenie pary (klucz, nonce) w AES-GCM (rekord %d, duplikat #%d)",
                              self.records, self.duplicates)
            else:
                seen.add(token)

    def summary(self) -> dict:
        return {
            "pairs_total": self.records,
            "unique_pairs": len(self._seen),
            "duplicates": self.duplicates,
            "passed": self.duplicates == 0,
        }


class RecordProtector:
    """AES-256-GCM, nonce = IV XOR sequence number (RFC 8446 5.3). One direction per instance."""

    MAX_SEQ = 2 ** 64 - 1

    def __init__(self, keys: TrafficKeys, audit: NonceAuditLog | None = None):
        self.keys = keys
        self.audit = audit
        self.aead = AESGCM(keys.key)
        self._iv = int.from_bytes(keys.iv, "big")
        self.seq = 0

    def nonce(self, seq: int) -> bytes:
        if seq < 0 or seq > self.MAX_SEQ:
            raise OverflowError("wyczerpany lub niepoprawny licznik rekordow - wymagany rekeying")
        return (self._iv ^ seq).to_bytes(12, "big")

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = self.nonce(self.seq)
        if self.audit is not None:
            self.audit.observe(self.keys.key, nonce)
        ct = self.aead.encrypt(nonce, plaintext, aad)
        self.seq += 1
        return ct

    def open(self, ciphertext: bytes, aad: bytes = b"", seq: int | None = None) -> bytes:
        use = self.seq if seq is None else seq
        pt = self.aead.decrypt(self.nonce(use), ciphertext, aad)
        if seq is None:
            self.seq += 1
        return pt


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
def tls_record_aad(length: int) -> bytes:
    return b"\x17\x03\x03" + length.to_bytes(2, "big")


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian logiki; pula: dowolny obiekt z snapshot()/read())
class OTPCipher:
    """Wariant E: szyfr jednorazowy, klucz pobierany 1:1 z puli (wektorowy XOR numpy)."""

    def __init__(self, pool):
        self.pool = pool

    def encrypt(self, plaintext: bytes) -> tuple[bytes, int]:
        offset = self.pool.snapshot()
        key = self.pool.read(len(plaintext))
        ct = np.bitwise_xor(np.frombuffer(plaintext, np.uint8), np.frombuffer(key, np.uint8)).tobytes()
        return ct, offset

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        return np.bitwise_xor(np.frombuffer(ciphertext, np.uint8), np.frombuffer(key, np.uint8)).tobytes()


# =====================================================================================================
# Hybryda 1/hybrid1/network_model.py
# =====================================================================================================

# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
KB, MB, GB = 1024, 1024 ** 2, 1024 ** 3

MTU = 1500
MSS = 1460
TCPIP_HDR = MTU - MSS
INITCWND_SEG = 10
INITCWND_B = INITCWND_SEG * MSS
RTO_MIN_S = 0.200
LOSS_RATES = (0.0, 0.01, 0.03, 0.05, 0.10)
DATA_SIZES = (250, KB, 10 * KB, 50 * KB, 200 * KB, MB, 10 * MB, 100 * MB)
LINKS = (
    {"name": "1 Mb/s (RTT 20 ms)", "bw_bps": 1e6, "rtt_s": 0.020, "role": "waskopasmowe / literatura"},
    {"name": "100 Mb/s (RTT 10 ms)", "bw_bps": 100e6, "rtt_s": 0.010, "role": "telemedycyna / WAN"},
    {"name": "1 Gb/s (RTT 2 ms)", "bw_bps": 1e9, "rtt_s": 0.002, "role": "siec miejska / literatura"},
    {"name": "10 Gb/s (RTT 1 ms)", "bw_bps": 10e9, "rtt_s": 0.001, "role": "DCI"},
)

# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
TLS_ASSUMPTIONS = {
    "record_header_B": 5,
    "aead_overhead_B": 17,
    "handshake_header_B": 4,
    "max_record_plaintext_B": 16384,
    "client_hello_base_B": 175,
    "server_hello_base_B": 88,
    "change_cipher_spec_B": 6,
    "encrypted_extensions_B": 16,
    "finished_body_B": 48,  # TLS_AES_256_GCM_SHA384 -> HMAC-SHA384 (48 B); jak w Hybrydzie 1
    "certificate_verify_framing_B": 4,
    "cached_certificate_ref_B": 40,
    "certificate_msg_framing_B": 4,
    "certificate_entry_framing_B": 5,
    "x509_leaf_tbs_base_B": 450,
    "x509_intermediate_tbs_base_B": 350,
    "x509_sigalg_and_der_framing_B": 43,
    "tcp_ip_header_B": TCPIP_HDR,
    "mss_B": MSS,
    "initcwnd_segments": INITCWND_SEG,
    "rto_min_s": RTO_MIN_S,
    "rtt_timeline": {
        "step_1_tcp_3whs_rtt": 1.0,
        "step_2_tls13_hello_and_server_flight_rtt": "1.0 + extra_rtt (gdy lot serwera > initcwnd = 14 600 B)",
        "step_3_client_finished_and_request_rtt": (
            "1.0 RTT w transfer_time_s (0.5 RTT wyslanie Finished+Request + 0.5 RTT odbior pierwszego okna danych); "
            "lacznie bez przekroczenia initcwnd: 3.0 RTT od SYN do odbioru pierwszego okna odpowiedzi "
            "(2.5 RTT do rozpoczecia nadawania odpowiedzi przez serwer przy piggybackingu Request z ClientFinished)."
        ),
    },
    "loss_models": {
        "handshake_only": (
            "Wariant referencyjny (porownywalny z ocena promotora): kara oczekiwana P_loss * max(RTO_min, 2*RTT) "
            "naliczana wylacznie dla segmentow handshake; faza danych bez strat."
        ),
        "handshake_plus_padhye_data_loss": (
            "Wariant realistyczny dla p > 0: faza danych ograniczona stacjonarna przepustowoscia TCP Reno/Padhye "
            "(SIGCOMM '98, z uwzglednieniem timeoutow RTO_min)."
        ),
    },
    "notes": [
        "Scenariusz I: ClientHello/ServerHello z udzialami KEM, EncryptedExtensions, odwolanie do "
        "zbuforowanego certyfikatu (RFC 7924, 40 B), CertificateVerify (1 podpis), Finished x2 (SHA-384, 48 B).",
        "Scenariusz II: prywatne PKI komunikacji krytycznej — komunikat Certificate zawiera lancuch "
        "X.509 v3 (leaf + intermediate) oraz czas weryfikacji 2 certyfikatow.",
        "Liczba segmentow TCP: suma osobnych lotow (ClientHello, lot serwera, Finished klienta).",
        "finished_body_B = 48 to domyslne cialo Finished dla TLS_AES_256_GCM_SHA384. "
        "psk_message_sizes(hash_alg) bierze binder i Finished z dlugosci skrotu: "
        "SHA-384 daje handshake H2-QKD 568 B, SHA-256 daje 520 B.",
        "Funkcje straty Padhye sa opisane w loss_models; ich implementacja jest w Hybrydzie 1 "
        "(network_model.transfer_time_with_loss_s) i nie zostala jeszcze przeniesiona do tego modulu.",
    ],
}


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
def _records_overhead(plaintext: float) -> float:
    a = TLS_ASSUMPTIONS
    n = max(1, math.ceil(plaintext / a["max_record_plaintext_B"]))
    return n * (a["record_header_B"] + a["aead_overhead_B"])


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
def tcp_profile(hb: dict) -> dict:
    n_total = (math.ceil(hb["client_hello_B"] / MSS) + math.ceil(hb["server_flight_B"] / MSS)
               + math.ceil(hb["client_finished_B"] / MSS))
    n_server = math.ceil(hb["server_flight_B"] / MSS)
    rounds, sent, cwnd = 0, 0, INITCWND_SEG
    while sent < n_server:
        sent += cwnd
        cwnd *= 2
        rounds += 1
    return {"segments_total": n_total, "segments_server_flight": n_server,
            "exceeds_initcwnd": hb["server_flight_B"] > INITCWND_B, "extra_rtt": rounds - 1}


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
def p_loss(n_segments: int, p: float) -> float:
    return 1.0 - (1.0 - p) ** n_segments


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
def data_wire_bytes(size: int) -> float:
    records = max(1, math.ceil(size / TLS_ASSUMPTIONS["max_record_plaintext_B"]))
    payload = size + records * 22
    return payload + math.ceil(payload / MSS) * TCPIP_HDR


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
def transfer_time_s(size: int, bw: float, rtt: float) -> float:
    """Zadanie + odpowiedz (1 RTT) oraz slow start TCP od initcwnd do zapelnienia BDP."""
    remaining = data_wire_bytes(size)
    bdp_B = bw * rtt / 8
    t, cwnd = rtt, INITCWND_SEG
    while True:
        burst_B = cwnd * MTU
        if burst_B >= bdp_B or remaining <= burst_B:
            return t + remaining * 8 / bw
        remaining -= burst_B
        t += rtt
        cwnd *= 2


# Źródło: Hybryda 1/hybrid1/network_model.py (bez zmian)
AES_GCM_KEY_LIMIT_RECORDS = 2 ** 24.5


# =====================================================================================================
# Hybryda 1/hybrid1/reporting.py
# =====================================================================================================

# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
DPI = 300


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _cpuid_flags() -> dict:
    """Flagi CPU przez instrukcje CPUID (Windows x86-64, kod maszynowy w pamieci wykonywalnej)."""
    if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
        return {}
    from ctypes import wintypes
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    code = bytes([0x53, 0x89, 0xC8, 0x89, 0xD1, 0x0F, 0xA2, 0x41, 0x89, 0x00, 0x41, 0x89, 0x58, 0x04,
                  0x41, 0x89, 0x48, 0x08, 0x41, 0x89, 0x50, 0x0C, 0x5B, 0xC3])
    mem = k32.VirtualAlloc(None, len(code), 0x3000, 0x40)
    if not mem:
        return {}
    try:
        ctypes.memmove(mem, code, len(code))
        fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32 * 4))(mem)

        def cpuid(leaf, sub=0):
            regs = (ctypes.c_uint32 * 4)()
            fn(leaf, sub, ctypes.byref(regs))
            return tuple(regs)

        brand = b"".join(b"".join(r.to_bytes(4, "little") for r in cpuid(l))
                         for l in (0x80000002, 0x80000003, 0x80000004)).decode(errors="ignore").strip("\x00 ")
        _, _, c1, _ = cpuid(1)
        _, b7, c7, _ = cpuid(7)
        return {
            "brand": brand,
            "AES-NI": bool(c1 >> 25 & 1), "PCLMULQDQ": bool(c1 >> 1 & 1), "AVX": bool(c1 >> 28 & 1),
            "AVX2": bool(b7 >> 5 & 1), "BMI2": bool(b7 >> 8 & 1), "SHA-NI": bool(b7 >> 29 & 1),
            "VAES": bool(c7 >> 9 & 1), "VPCLMULQDQ": bool(c7 >> 10 & 1), "AVX-512F": bool(b7 >> 16 & 1),
        }
    finally:
        k32.VirtualFree(mem, 0, 0x8000)


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def fmt_pl(x, nd: int = 1) -> str:
    """Polski format liczb dla LaTeX: przecinek dziesietny, cienka spacja tysiecy."""
    if x is None or (isinstance(x, float) and not math.isfinite(x)):
        return "--"
    s = f"{x:,.{nd}f}"
    return s.replace(",", "\\,").replace(".", "{,}")


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def fmt_bytes_pl(b: float) -> str:
    for unit, div in (("PiB", 1024 ** 5), ("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if b >= div:
            return f"{b / div:.2f}".replace(".", ",") + f" {unit}"
    return f"{b:.0f} B"


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _tex(s: str) -> str:
    return (str(s).replace("\\", "\\textbackslash{}").replace("&", "\\&").replace("%", "\\%")
            .replace("_", "\\_").replace("#", "\\#").replace("µ", "$\\mu$"))


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
    if hasattr(o, "__dict__"):
        return o.__dict__
    return str(o)


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def write_json(results: dict, path: Path) -> None:
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2, default=_json_default), encoding="utf-8")


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def write_csv(rows: list[dict], path: Path) -> None:
    fields: list[str] = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _table(caption: str, label: str, colspec: str, header: list[str], body: list[list[str]], small=True) -> str:
    lines = ["\\begin{table}[htbp]", "\\centering"]
    if small:
        lines.append("\\footnotesize")
    lines += [f"\\caption{{{caption}}}", f"\\label{{{label}}}", f"\\begin{{tabular}}{{{colspec}}}", "\\toprule",
              " & ".join(header) + " \\\\", "\\midrule"]
    lines += [" & ".join(r) + " \\\\" for r in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _setup_mpl():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 9.5, "axes.titlesize": 10.5, "axes.labelsize": 9.5,
        "legend.fontsize": 8.2, "xtick.labelsize": 8.5, "ytick.labelsize": 8.5, "axes.spines.top": False,
        "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.25, "savefig.bbox": "tight",
    })
    return plt


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
def _pl(x: float, nd: int = 1) -> str:
    return f"{x:,.{nd}f}".replace(",", " ").replace(".", ",")


# Źródło: Hybryda 1/hybrid1/reporting.py (bez zmian)
_BIN_UNIT = {"KB": "KiB", "MB": "MiB", "GB": "GiB", "TB": "TiB", "PB": "PiB"}


def canon_size_label(text: str) -> str:
    """Zamienia tymczasowe KB/MB/GB/TB na KiB/MiB/GiB/TiB. Gb/s i Mb/s zostaja dziesietne."""
    if not isinstance(text, str):
        return text
    return re.sub(
        r"(\d+(?:[.,]\d+)?)\s*(KB|MB|GB|TB|PB)\b",
        lambda m: f"{m.group(1)} {_BIN_UNIT[m.group(2)]}",
        text,
    )


def _size_short(b: float) -> str:
    for unit, div in (("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if b >= div:
            v = b / div
            return f"{v:.0f} {unit}" if v == int(v) else f"{v:.1f} {unit}".replace(".", ",")
    return f"{b:.0f} B"
