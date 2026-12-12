"""Kod przeniesiony z Hybrydy 1 (pakiet `hybrid1`) bez zmian logiki.

Pakiet `hybrid1` nie jest importowany bezposrednio: jego `crypto_schemes.py` importuje `oqs` (liboqs),
ktory w Hybrydzie 2 nie jest potrzebny. Usunieto wylacznie importy `oqs` / `hybrid1.*`.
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
import time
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
        "min_us": float(us.min()),
        "max_us": float(us.max()),
        "mean_ms": float(us.mean() / 1e3),
        "median_ms": float(np.median(us) / 1e3),
        "p95_ms": float(np.percentile(us, 95) / 1e3),
        "p99_ms": float(np.percentile(us, 99) / 1e3),
    }


# Źródło: Hybryda 1/hybrid1/benchmarks.py (bez zmian)
def measure_ns(fn: Callable[[], object], n: int, warmup: int,
               before: Callable[[], None] | None = None) -> np.ndarray:
    """Czas pojedynczego wywolania fn (perf_counter_ns); `before` wykonywane poza oknem pomiaru."""
    for _ in range(warmup):
        if before:
            before()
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

# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
_SHA256 = hashes.SHA256()


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return HKDFExpand(_SHA256, length, info).derive(secret)


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
_EARLY_SECRET = HKDF.extract(_SHA256, b"\x00" * 32, b"\x00" * 32)
_DERIVED_SALT = hkdf_expand_label(_EARLY_SECRET, b"derived", hashlib.sha256(b"").digest(), 32)


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
@dataclass(frozen=True)
class TrafficKeys:
    key: bytes
    iv: bytes
    finished_key: bytes


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
def tls13_traffic_keys(shared_secret: bytes, transcript_hash: bytes,
                       label: bytes = b"s hs traffic") -> TrafficKeys:
    """HKDF-SHA256: wspolny sekret (dowolnej dlugosci, np. ss_ML-KEM || ss_X25519) -> klucz i IV AES-256-GCM."""
    handshake_secret = HKDF.extract(_SHA256, _DERIVED_SALT, shared_secret)
    traffic = hkdf_expand_label(handshake_secret, label, transcript_hash, 32)
    return TrafficKeys(
        key=hkdf_expand_label(traffic, b"key", b"", 32),
        iv=hkdf_expand_label(traffic, b"iv", b"", 12),
        finished_key=hkdf_expand_label(traffic, b"finished", b"", 32),
    )


# Źródło: Hybryda 1/hybrid1/crypto_schemes.py (bez zmian)
class RecordProtector:
    """AES-256-GCM z nonce = IV XOR numer sekwencyjny (bez zuzycia entropii na nonce)."""

    MAX_SEQ = 2 ** 64 - 1

    def __init__(self, keys: TrafficKeys):
        self.aead = AESGCM(keys.key)
        self._iv = int.from_bytes(keys.iv, "big")
        self.seq = 0

    def nonce(self, seq: int) -> bytes:
        if seq > self.MAX_SEQ:
            raise OverflowError("wyczerpany licznik rekordow - wymagany rekeying")
        return (self._iv ^ seq).to_bytes(12, "big")

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        ct = self.aead.encrypt(self.nonce(self.seq), plaintext, aad)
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
    "finished_body_B": 32,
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
    "notes": [
        "Scenariusz I: ClientHello/ServerHello z udzialami KEM, EncryptedExtensions, odwolanie do "
        "zbuforowanego certyfikatu (RFC 7924, 40 B), CertificateVerify (1 podpis), Finished x2.",
        "Scenariusz II: prywatne PKI komunikacji krytycznej (bez WebPKI Certificate Transparency, brak "
        "SCT): komunikat Certificate z lancuchem leaf + intermediate, czyli 2 klucze publiczne SPKI i "
        "2 podpisy X.509, plus CertificateVerify - lacznie 3 podpisy. Dla ML-DSA-65 daje to ok. 14-19 KB, "
        "zgodnie z zakresem z literatury.",
        "Wszystkie podpisy w lancuchu (X.509) wykonane algorytmem podpisu danego wariantu; klient "
        "weryfikuje 2 podpisy X.509 ponad zmierzony handshake (kotwica zaufania zainstalowana lokalnie).",
        "Pole bazowe TBS (DN, waznosc, rozszerzenia) kalibrowane na typowym certyfikacie X.509 v3.",
        "Liczba segmentow TCP: suma osobnych lotow (ClientHello, lot serwera, Finished klienta) - "
        "loty nie moga dzielic segmentu.",
        "Czas nadawania: dokladna liczba bajtow na lacze (ostatni segment nie jest dopelniany do MTU).",
        "Strata segmentu w handshake: oczekiwana kara P_loss * RTO_min (brak duplikatow ACK przy "
        "krotkich lotach); w fazie danych straty pominieto (identyczne dla wszystkich wariantow).",
        "Faza danych: zadanie + odpowiedz (1 RTT), TCP slow start od initcwnd do BDP, "
        "rekordy TLS 16 KB (+22 B), naglowki TCP/IP 40 B na segment.",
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
    for unit, div in (("PB", 1024 ** 5), ("TB", 1024 ** 4), ("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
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
def _size_short(b: float) -> str:
    for unit, div in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if b >= div:
            v = b / div
            return f"{v:.0f} {unit}" if v == int(v) else f"{v:.1f} {unit}".replace(".", ",")
    return f"{b:.0f} B"
