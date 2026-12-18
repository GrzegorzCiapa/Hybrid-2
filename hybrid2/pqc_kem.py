"""ML-KEM / ML-DSA fed by the Odra 5 EQRNG pool, plus classical ECDH P-256 + ECDSA P-256.

liboqs randomness is taken from ``EQRNGPool.read_into`` through ``OQS_randombytes_custom_algorithm``
and the system RNG is restored in ``finally``. Pool bytes are fail-closed: ``reset(reason)`` is the
only way to read them again, and every reset is logged and counted.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

import numpy as np
import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

log = logging.getLogger("hybrid2.pqc")

POOL_FILE = "pool_5q.bin"
MANIFEST_FILE = "pool_5q_manifest.json"
ANALYSIS_FILE = "eqrng_5q_analysis.json"
POOL_BYTES = 216_384
POOL_SHA256 = "68d69eba8779f154f19d03fac05ca8173ca148ecc144fec83cb09d9267499f01"
N_STREAMS = 3
BLOCKS_PER_STREAM = 2_254
SHA256_BLOCK_B = 64
SHA256_OUT_B = 32
RATE_TOL_BPS = 0.05
TIME_TOL_S = 0.001

# Campaign B_5q, read from eqrng_5q_analysis.json (full precision, not the rounded labels).
CAMPAIGN_WALL_S = 1149.59
CAMPAIGN_SERVER_S = 1062.288637
CAMPAIGN_RATES_BPS = {
    "wall": 1505.8168564444716,
    "server": 1629.568405145239,
    "eq_only_wall": 3011.633712888943,
    "eq_only_server": 3259.136810290478,
}

# FIPS 203 / FIPS 204 sizes checked against oqs.*.details at construction.
KEM_FIPS = {
    "ML-KEM-768": {"length_public_key": 1184, "length_secret_key": 2400, "length_ciphertext": 1088,
                   "length_shared_secret": 32, "length_keypair_seed": 64},
    "ML-KEM-1024": {"length_public_key": 1568, "length_secret_key": 3168, "length_ciphertext": 1568,
                    "length_shared_secret": 32, "length_keypair_seed": 64},
}
SIG_FIPS = {
    "ML-DSA-65": {"length_public_key": 1952, "length_signature": 3309},
    "ML-DSA-87": {"length_public_key": 2592, "length_signature": 4627},
}
KEM_DRAW_B = {"keygen": 64, "encaps": 32, "decaps": 0}
SIG_DRAW_B = {"keygen": 32, "sign": 32, "verify": 0}

OQS_RAND_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
_native = None
_active_hook: "OQSRandomHook | None" = None


class EntropyExhaustedError(RuntimeError):
    """The EQRNG pool has no unused bytes left for this read."""


def default_data_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "Data"


def _near(name: str, value: float, expected: float, tol: float) -> None:
    if abs(value - expected) > tol:
        raise ValueError(f"{name} = {value} poza {expected} +/- {tol}")


def _assert_details(alg: str, details: dict, expected: dict) -> None:
    for key, want in expected.items():
        got = int(details[key])
        if got != want:
            raise RuntimeError(f"{alg}: oqs.details[{key}] = {got} B, FIPS wymaga {want} B")


@dataclass(frozen=True)
class OpTiming:
    operation: str
    ns: int
    rng_draw_B: int
    rng_calls: tuple[int, ...]


class EQRNGPool:
    """Sequential one-shot pool. Bytes are never reread unless ``reset(reason)`` is called."""

    def __init__(self, data_dir: Path | None = None, *, name: str = "5Q"):
        data_dir = Path(data_dir) if data_dir is not None else default_data_dir()
        raw, manifest, campaign = _load_pool_files(data_dir)
        self._init_buffer(raw, name)
        self.manifest = manifest
        self.campaign = campaign
        self.allow_replay = False
        self._synthetic = False
        log.info(
            "[EQRNG:%s] wczytano %d B, SHA-256 %s..., kampania %s, %.2f bit/s (czas rzeczywisty), "
            "%.2f bit/s (serwer)",
            self.name, self.size, self.sha256[:16], campaign["campaign"],
            campaign["rates_bps"]["wall"], campaign["rates_bps"]["server"],
        )

    @classmethod
    def from_bytes(cls, data: bytes, name: str = "synthetic") -> "EQRNGPool":
        """In-memory pool for exhaustion tests. Not a substitute for pool_5q.bin."""
        pool = cls.__new__(cls)
        pool._init_buffer(bytes(data), name)
        pool.manifest = None
        pool.campaign = None
        pool.allow_replay = False
        pool._synthetic = True
        log.info("[EQRNG:%s] pula testowa w pamieci, %d B", name, pool.size)
        return pool

    def _init_buffer(self, data: bytes, name: str) -> None:
        if not data:
            raise ValueError(f"[EQRNG:{name}] pula jest pusta")
        self.name = name
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self._buf = (ctypes.c_uint8 * self.size).from_buffer_copy(data)
        self._addr = ctypes.addressof(self._buf)
        self._view = memoryview(self._buf).cast("B")
        self._offset = 0
        self.bytes_consumed = 0
        self.calls_count = 0
        self.reset_count = 0
        self._reset_reasons: dict[str, int] = {}

    @property
    def bytes_used(self) -> int:
        return self._offset

    @property
    def bytes_remaining(self) -> int:
        return self.size - self._offset

    def _advance(self, n: int) -> int:
        if n < 0:
            raise ValueError("n musi byc nieujemne")
        if n == 0:
            return self._offset
        if self._offset + n > self.size:
            raise EntropyExhaustedError(
                f"[EQRNG:{self.name}] zadano {n} B, pozostalo {self.bytes_remaining} B "
                f"(zuzyto {self.bytes_consumed} B w {self.calls_count} wywolaniach)"
            )
        start = self._offset
        self._offset += n
        self.bytes_consumed += n
        self.calls_count += 1
        return start

    def read(self, n: int) -> bytes:
        start = self._advance(n)
        return bytes(self._view[start:start + n])

    def read_into(self, address: int, n: int) -> None:
        """Copy the next ``n`` bytes to a C address (liboqs callback path)."""
        start = self._advance(n)
        if n:
            ctypes.memmove(address, self._addr + start, n)

    def reset(self, reason: str, offset: int = 0) -> None:
        """Reread pool bytes. Allowed only as an explicit, logged action outside a measurement window."""
        if not reason:
            raise ValueError("reset wymaga niepustego powodu")
        if not 0 <= offset <= self.size:
            raise ValueError("offset poza pula")
        self.reset_count += 1
        first = reason not in self._reset_reasons
        self._reset_reasons[reason] = self._reset_reasons.get(reason, 0) + 1
        log.log(
            logging.WARNING if first else logging.DEBUG,
            "[EQRNG:%s] RESET offsetu %d -> %d (odtworzenie #%d, powod: %s, #%d). Bajty puli odtwarzane w benchmarku.",
            self.name, self._offset, offset, self.reset_count, reason, self._reset_reasons[reason],
        )
        self._offset = offset

    def stats(self) -> dict:
        out = {
            "name": self.name, "size_bytes": self.size, "sha256": self.sha256,
            "offset": self._offset, "bytes_used": self.bytes_used, "bytes_remaining": self.bytes_remaining,
            "bytes_consumed_total": self.bytes_consumed, "calls_count": self.calls_count,
            "reset_count": self.reset_count, "reset_reasons": dict(self._reset_reasons),
            "synthetic": self._synthetic, "zrodlo": "zmierzone" if not self._synthetic else "symulacja",
        }
        if self.campaign is not None:
            out["campaign"] = self.campaign
        if self.manifest is not None:
            out["n_streams"] = len(self.manifest["streams"])
            out["blocks_512"] = [s["blocks_512"] for s in self.manifest["streams"]]
        return out


def _load_pool_files(data_dir: Path) -> tuple[bytes, dict, dict]:
    bin_path = data_dir / POOL_FILE
    man_path = data_dir / MANIFEST_FILE
    ana_path = data_dir / ANALYSIS_FILE
    for path in (bin_path, man_path, ana_path):
        if not path.exists():
            raise FileNotFoundError(f"Brak pliku puli EQRNG: {path}")
    raw = bin_path.read_bytes()
    manifest = json.loads(man_path.read_text(encoding="utf-8"))
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != int(manifest["bytes"]) or len(raw) != POOL_BYTES:
        raise ValueError(f"Rozmiar {bin_path.name} = {len(raw)} B, oczekiwano {POOL_BYTES} B")
    if digest != str(manifest["sha256_of_file"]).lower() or digest != POOL_SHA256:
        raise ValueError(f"SHA-256 {bin_path.name} = {digest}, manifest/referencja sie nie zgadzaja")
    streams = manifest["streams"]
    if len(streams) != N_STREAMS:
        raise ValueError(f"Manifest ma {len(streams)} strumieni, oczekiwano {N_STREAMS}")
    for stream in streams:
        if int(stream["blocks_512"]) != BLOCKS_PER_STREAM or int(stream["output_bytes"]) != BLOCKS_PER_STREAM * SHA256_OUT_B:
            raise ValueError(f"Niespojny strumien {stream.get('stream')}: {stream}")
    if sum(int(s["output_bytes"]) for s in streams) != POOL_BYTES:
        raise ValueError("Suma output_bytes strumieni nie rowna sie rozmiarowi puli")

    analysis = json.loads(ana_path.read_text(encoding="utf-8"))
    pool_meta = analysis["pool"]
    if int(pool_meta["bytes"]) != POOL_BYTES or str(pool_meta["sha256_of_file"]).lower() != POOL_SHA256:
        raise ValueError("eqrng_5q_analysis.json opisuje inna pule niz pool_5q.bin")
    timing = analysis["timing"]
    _near("wall_clock_s", float(timing["wall_clock_s"]), CAMPAIGN_WALL_S, TIME_TOL_S)
    _near("server_execution_total_s", float(timing["server_execution_total_s"]), CAMPAIGN_SERVER_S, TIME_TOL_S)
    rates = {
        "wall": float(timing["rates_wall_clock"]["pool_bits_per_s"]),
        "server": float(timing["rates_server_execution"]["pool_bits_per_s"]),
        "eq_only_wall": float(timing["rates_eq_only_wall_clock"]["pool_bits_per_s"]),
        "eq_only_server": float(timing["rates_eq_only_server_execution"]["pool_bits_per_s"]),
    }
    for key, expected in CAMPAIGN_RATES_BPS.items():
        _near(key, rates[key], expected, RATE_TOL_BPS)
    if abs(float(timing["eq_share_of_shots"]) - 0.5) > 1e-12:
        raise ValueError("Udzial strzalow EQ nie jest 0,5")
    campaign = {
        "campaign": analysis.get("campaign"),
        "zrodlo": "zmierzone",
        "wall_clock_s": float(timing["wall_clock_s"]),
        "server_execution_total_s": float(timing["server_execution_total_s"]),
        "eq_share_of_shots": float(timing["eq_share_of_shots"]),
        "rates_bps": rates,
        "requirement_bits_per_s": float(timing["requirement_bits_per_s"]),
        "coverage_of_894": {
            "wall": float(timing["rates_wall_clock"]["coverage_of_894_bit_s"]),
            "server": float(timing["rates_server_execution"]["coverage_of_894_bit_s"]),
            "eq_only_wall": float(timing["rates_eq_only_wall_clock"]["coverage_of_894_bit_s"]),
            "eq_only_server": float(timing["rates_eq_only_server_execution"]["coverage_of_894_bit_s"]),
        },
        "n_batches": int(timing["n_batches"]),
        "pool_bytes": POOL_BYTES,
        "pool_sha256": POOL_SHA256,
    }
    return raw, manifest, campaign


def liboqs_native() -> ctypes.CDLL:
    """The same liboqs instance liboqs-python uses, so the RNG switch is visible to oqs.*."""
    global _native
    if _native is None:
        from oqs import oqs as oqs_mod

        lib = oqs_mod.native() if hasattr(oqs_mod, "native") else oqs_mod._liboqs
        lib.OQS_randombytes_custom_algorithm.argtypes = [OQS_RAND_CALLBACK]
        lib.OQS_randombytes_custom_algorithm.restype = None
        lib.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
        lib.OQS_randombytes_switch_algorithm.restype = ctypes.c_int
        _native = lib
    return _native


class OQSRandomHook:
    """Active liboqs RNG callback. Failures are stored and re-raised by ``check`` after the C call."""

    def __init__(self, label: str, fill: Callable[[int, int], None], source: EQRNGPool):
        self.label = label
        self.source = source
        self._fill = fill
        self.error: BaseException | None = None
        self.requests: list[int] | None = None
        self.c_callback = OQS_RAND_CALLBACK(self._callback)

    def _callback(self, buf, n: int) -> None:
        address = ctypes.cast(buf, ctypes.c_void_p).value
        try:
            if self.requests is not None:
                self.requests.append(int(n))
            self._fill(address, int(n))
        except BaseException as exc:  # noqa: BLE001
            ctypes.memset(address, 0, int(n))
            if self.error is None:
                self.error = exc

    def check(self) -> None:
        if self.error is None:
            return
        exc, self.error = self.error, None
        if isinstance(exc, EntropyExhaustedError):
            raise EntropyExhaustedError(f"{exc} - wynik liboqs odrzucony (fail-closed)") from exc
        raise RuntimeError(f"Blad callbacku RNG [{self.label}]") from exc

    @contextmanager
    def trace(self) -> Iterator[list[int]]:
        self.requests = []
        try:
            yield self.requests
        finally:
            self.requests = None


@contextmanager
def eqrng_as_oqs_rng(pool: EQRNGPool) -> Iterator[OQSRandomHook]:
    """Point liboqs at ``pool`` and always switch back to the system RNG."""
    global _active_hook
    if _active_hook is not None:
        raise RuntimeError(f"Inny callback RNG liboqs jest juz aktywny: {_active_hook.label}")
    hook = OQSRandomHook(f"EQRNG:{pool.name}", pool.read_into, pool)
    lib = liboqs_native()
    lib.OQS_randombytes_custom_algorithm(hook.c_callback)
    _active_hook = hook
    try:
        yield hook
        hook.check()
    finally:
        _active_hook = None
        rc = lib.OQS_randombytes_switch_algorithm(b"system")
        if rc != 0:
            raise RuntimeError("OQS_randombytes_switch_algorithm('system') nie powiodlo sie")


def _timed(pool: EQRNGPool, operation: str, fn: Callable[[], object]) -> tuple[object, OpTiming]:
    with eqrng_as_oqs_rng(pool) as hook:
        with hook.trace() as req:
            t0 = time.perf_counter_ns()
            try:
                out = fn()
            except Exception:
                hook.check()
                raise
            ns = time.perf_counter_ns() - t0
            calls = tuple(req)
        hook.check()
    timing = OpTiming(operation, ns, sum(calls), calls)
    return out, timing


class PQC_KEM:
    """ML-KEM-768 or ML-KEM-1024. KeyGen draws 64 B and Encaps draws 32 B from the pool."""

    def __init__(self, alg: str, pool: EQRNGPool):
        if alg not in KEM_FIPS:
            raise ValueError(f"Nieobslugiwany KEM: {alg}")
        self.alg = alg
        self.pool = pool
        self._client = oqs.KeyEncapsulation(alg)
        self._server = oqs.KeyEncapsulation(alg)
        self.details = dict(self._client.details)
        _assert_details(alg, self.details, KEM_FIPS[alg])
        self.last = OpTiming("init", 0, 0, ())

    def keygen(self) -> tuple[bytes, OpTiming]:
        ek, self.last = _timed(self.pool, "keygen", self._client.generate_keypair)
        if len(ek) != KEM_FIPS[self.alg]["length_public_key"]:
            raise RuntimeError(f"{self.alg} ek = {len(ek)} B")
        return ek, self.last

    def encaps(self, ek: bytes) -> tuple[bytes, bytes, OpTiming]:
        (ct, ss), self.last = _timed(self.pool, "encaps", lambda: self._server.encap_secret(ek))
        spec = KEM_FIPS[self.alg]
        if len(ct) != spec["length_ciphertext"] or len(ss) != spec["length_shared_secret"]:
            raise RuntimeError(f"{self.alg} ct/ss = {len(ct)}/{len(ss)} B")
        return ct, ss, self.last

    def decaps(self, ct: bytes) -> tuple[bytes, OpTiming]:
        ss, self.last = _timed(self.pool, "decaps", lambda: self._client.decap_secret(ct))
        if len(ss) != KEM_FIPS[self.alg]["length_shared_secret"]:
            raise RuntimeError(f"{self.alg} ss = {len(ss)} B")
        return ss, self.last


class PQC_SIG:
    """ML-DSA-65 or ML-DSA-87. Hedged Sign draws 32 B from the pool."""

    def __init__(self, alg: str, pool: EQRNGPool):
        if alg not in SIG_FIPS:
            raise ValueError(f"Nieobslugiwany podpis: {alg}")
        self.alg = alg
        self.pool = pool
        self._signer = oqs.Signature(alg)
        self._verifier = oqs.Signature(alg)
        self.details = dict(self._signer.details)
        _assert_details(alg, self.details, SIG_FIPS[alg])
        self.last = OpTiming("init", 0, 0, ())

    def keygen(self) -> tuple[bytes, OpTiming]:
        pk, self.last = _timed(self.pool, "keygen", self._signer.generate_keypair)
        if len(pk) != SIG_FIPS[self.alg]["length_public_key"]:
            raise RuntimeError(f"{self.alg} pk = {len(pk)} B")
        return pk, self.last

    def sign(self, message: bytes) -> tuple[bytes, OpTiming]:
        sig, self.last = _timed(self.pool, "sign", lambda: self._signer.sign(message))
        if len(sig) != SIG_FIPS[self.alg]["length_signature"]:
            raise RuntimeError(f"{self.alg} sig = {len(sig)} B")
        return sig, self.last

    def verify(self, message: bytes, sig: bytes, pk: bytes) -> tuple[bool, OpTiming]:
        ok, self.last = _timed(self.pool, "verify", lambda: self._verifier.verify(message, sig, pk))
        return bool(ok), self.last


class ClassicalA2:
    """ECDH P-256 and ECDSA P-256 on cryptography. Randomness is OpenSSL's, not the EQRNG pool."""

    name = "ECDH P-256 + ECDSA P-256"
    curve = ec.SECP256R1()

    def ecdh_roundtrip(self) -> tuple[bytes, OpTiming]:
        t0 = time.perf_counter_ns()
        client = ec.generate_private_key(self.curve)
        server = ec.generate_private_key(self.curve)
        client_pub = client.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        server_pub = server.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        ss_server = server.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, client_pub))
        ss_client = client.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, server_pub))
        ns = time.perf_counter_ns() - t0
        if ss_client != ss_server or len(ss_client) != 32:
            raise RuntimeError("ECDH P-256: strony nie uzgodnily 32 B")
        timing = OpTiming("ecdh", ns, 0, ())
        return ss_client, timing

    def ecdsa_roundtrip(self, message: bytes) -> tuple[bool, OpTiming]:
        t0 = time.perf_counter_ns()
        sk = ec.generate_private_key(self.curve)
        pk = sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        sig = sk.sign(message, ec.ECDSA(hashes.SHA256()))
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(self.curve, pk).verify(sig, message, ec.ECDSA(hashes.SHA256()))
            ok = True
        except InvalidSignature:
            ok = False
        ns = time.perf_counter_ns() - t0
        return ok, OpTiming("ecdsa", ns, 0, ())


def measure_sha256_conditioning(pool: EQRNGPool) -> dict:
    """Time SHA-256 over the campaign geometry: 3 x 2254 blocks of 512 bits -> 216 384 B.

    Raw Odra streams are not in ``Data/``. The timed input is a local buffer of the same block
    count, so this is the CPU cost of the conditioner, not a reconstruction of ``pool_5q.bin``.
    """
    if pool.manifest is None:
        raise ValueError("Kondycjonowanie wymaga puli z manifestem")
    streams = pool.manifest["streams"]
    n_blocks = sum(int(s["blocks_512"]) for s in streams)
    if len(streams) != N_STREAMS or any(int(s["blocks_512"]) != BLOCKS_PER_STREAM for s in streams):
        raise ValueError(f"Liczba blokow {n_blocks} nie jest {N_STREAMS} x {BLOCKS_PER_STREAM}")
    if n_blocks * SHA256_OUT_B != pool.size or pool.size != POOL_BYTES:
        raise ValueError(f"Wyjscie {n_blocks * SHA256_OUT_B} B nie rowna sie puli {pool.size} B")
    blocks = np.random.default_rng(2026).integers(0, 256, size=(n_blocks, SHA256_BLOCK_B), dtype=np.uint8)
    t0 = time.perf_counter_ns()
    out = b"".join(hashlib.sha256(row.tobytes()).digest() for row in blocks)
    ns = time.perf_counter_ns() - t0
    if len(out) != n_blocks * SHA256_OUT_B or len(out) != POOL_BYTES:
        raise RuntimeError(f"Kondycjoner zwrocil {len(out)} B zamiast {POOL_BYTES} B")
    result = {
        "zrodlo": "zmierzone",
        "n_streams": N_STREAMS,
        "blocks_per_stream": BLOCKS_PER_STREAM,
        "n_blocks": n_blocks,
        "input_block_B": SHA256_BLOCK_B,
        "output_B": len(out),
        "pool_B": pool.size,
        "duration_ns": ns,
        "duration_us": ns / 1e3,
        "note": "Czas lokalnego SHA-256 na 3 x 2254 blokach 64 B. Surowe strumienie Odry nie leza w Data/; "
                "geometria blokow pochodzi z manifestu, a wejscie jest lokalnym buforem o tym samym ksztalcie.",
    }
    log.info("  kondycjonowanie SHA-256: %d blokow x %d B -> %d B w %.1f us",
             n_blocks, SHA256_BLOCK_B, len(out), result["duration_us"])
    return result


def smoke_pqc(data_dir: Path | None = None) -> dict:
    """Checks (a)-(e) from Etap 2. Raises on the first failure."""
    log.info("=== smoke pqc_kem ===")
    pool = EQRNGPool(data_dir)
    if pool.sha256 != POOL_SHA256 or pool.size != POOL_BYTES:
        raise RuntimeError("weryfikacja SHA-256 puli nie zgadza sie ze stala referencyjna")
    rates = pool.campaign["rates_bps"]
    log.info("  (a) SHA-256 %s, %d B, predkosci %.2f / %.2f / %.2f / %.2f bit/s",
             pool.sha256[:16], pool.size, rates["wall"], rates["server"],
             rates["eq_only_wall"], rates["eq_only_server"])

    message = b"H2-PQC-SMOKE"
    draws: dict[str, int] = {}

    def rewind(reason: str) -> None:
        if pool.bytes_used:
            pool.reset(reason)

    for alg in ("ML-KEM-768", "ML-KEM-1024"):
        rewind(f"smoke-{alg}-pierwszy")
        kem = PQC_KEM(alg, pool)
        ek1, t_kg = kem.keygen()
        ct1, ss1, t_enc = kem.encaps(ek1)
        ss_back, t_dec = kem.decaps(ct1)
        if ss_back != ss1:
            raise RuntimeError(f"{alg}: decaps != encaps")
        if t_kg.rng_draw_B != KEM_DRAW_B["keygen"] or t_kg.rng_calls != (KEM_DRAW_B["keygen"],):
            raise RuntimeError(f"{alg} KeyGen pobral {t_kg.rng_calls}, oczekiwano (64,)")
        if t_enc.rng_draw_B != KEM_DRAW_B["encaps"] or t_enc.rng_calls != (KEM_DRAW_B["encaps"],):
            raise RuntimeError(f"{alg} Encaps pobral {t_enc.rng_calls}, oczekiwano (32,)")
        if t_dec.rng_draw_B != 0:
            raise RuntimeError(f"{alg} Decaps pobral {t_dec.rng_draw_B} B z puli")
        pool.reset(f"smoke-{alg}-powtorka")
        ek2, _ = kem.keygen()
        ct2, ss2, _ = kem.encaps(ek2)
        if (ek1, ct1, ss1) != (ek2, ct2, ss2):
            raise RuntimeError(f"{alg}: po resecie ek/ct/ss nie sa bitowo identyczne")
        draws[f"{alg}.KeyGen"] = t_kg.rng_draw_B
        draws[f"{alg}.Encaps"] = t_enc.rng_draw_B
        log.info("  (b,c,d) %s KeyGen %d B, Encaps %d B, round-trip i powtorka po resecie OK",
                 alg, t_kg.rng_draw_B, t_enc.rng_draw_B)

    for alg in ("ML-DSA-65", "ML-DSA-87"):
        rewind(f"smoke-{alg}-pierwszy")
        signer = PQC_SIG(alg, pool)
        pk1, t_kg = signer.keygen()
        sig1, t_sig = signer.sign(message)
        ok, t_ver = signer.verify(message, sig1, pk1)
        if not ok:
            raise RuntimeError(f"{alg}: verify odrzucil wlasny podpis")
        if t_kg.rng_calls != (SIG_DRAW_B["keygen"],):
            raise RuntimeError(f"{alg} KeyGen pobral {t_kg.rng_calls}, oczekiwano (32,)")
        if t_sig.rng_calls != (SIG_DRAW_B["sign"],):
            raise RuntimeError(f"{alg} Sign pobral {t_sig.rng_calls}, oczekiwano (32,)")
        if t_ver.rng_draw_B != 0:
            raise RuntimeError(f"{alg} Verify pobral {t_ver.rng_draw_B} B z puli")
        pool.reset(f"smoke-{alg}-powtorka")
        pk2, _ = signer.keygen()
        sig2, _ = signer.sign(message)
        if (pk1, sig1) != (pk2, sig2):
            raise RuntimeError(f"{alg}: po resecie pk/sig nie sa bitowo identyczne")
        draws[f"{alg}.KeyGen"] = t_kg.rng_draw_B
        draws[f"{alg}.Sign"] = t_sig.rng_draw_B
        log.info("  (b,c,d) %s KeyGen %d B, Sign %d B, verify i powtorka po resecie OK",
                 alg, t_kg.rng_draw_B, t_sig.rng_draw_B)

    used = pool.bytes_used
    oqs.KeyEncapsulation("ML-KEM-768").generate_keypair()
    if pool.bytes_used != used:
        raise RuntimeError("Po wyjsciu z haka liboqs nadal czyta pule EQRNG")
    log.info("  hak RNG przywrocony (system); offset puli bez zmiany")

    a2 = ClassicalA2()
    a2.ecdh_roundtrip()
    a2.ecdsa_roundtrip(message)
    ss, t_ecdh = a2.ecdh_roundtrip()
    ok_sig, t_ecdsa = a2.ecdsa_roundtrip(message)
    if len(ss) != 32 or not ok_sig:
        raise RuntimeError("ClassicalA2: round-trip ECDH albo ECDSA nie powiodl sie")
    log.info("  (d) A2 ECDH %d B w %.1f us, ECDSA OK w %.1f us", len(ss), t_ecdh.ns / 1e3, t_ecdsa.ns / 1e3)

    tiny = EQRNGPool.from_bytes(b"\x00" * 40, "wyczerpanie")
    tiny.read(32)
    try:
        tiny.read(16)
    except EntropyExhaustedError:
        pass
    else:
        raise RuntimeError("Pula 40 B nie odrzucila odczytu 16 B")
    if tiny.bytes_used != 32:
        raise RuntimeError("Nieudany odczyt zmienil offset puli")

    conditioning = measure_sha256_conditioning(pool)
    log.info("=== smoke pqc_kem: OK, resetow %d %s ===", pool.reset_count, pool.stats()["reset_reasons"])
    return {
        "pool_sha256": pool.sha256,
        "pool_B": pool.size,
        "rates_bps": rates,
        "draws_B": draws,
        "a2_ecdh_us": t_ecdh.ns / 1e3,
        "a2_ecdsa_us": t_ecdsa.ns / 1e3,
        "conditioning": conditioning,
        "reset_count": pool.reset_count,
        "reset_reasons": pool.stats()["reset_reasons"],
    }
