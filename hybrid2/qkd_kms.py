"""Bufor KMS / KME w stylu ETSI GS QKD 014 v1.1.1 (w procesie, bez HTTP) dla kluczy z Clavis II.

Oba KME (Alicja = master, Bob = slave) laduja ten sam plik klucza: lacze QKD dostarcza identyczny
material na obu koncach, a w pomiarze dostepna jest tylko kopia Boba. Kazdy klucz jest wydawany
dokladnie raz (fail-closed); jedynym wyjatkiem jest jawny, logowany reset() na potrzeby benchmarkow.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import shutil
import uuid
from collections import OrderedDict
from pathlib import Path

log = logging.getLogger("hybrid2.kms")

KEY_FILE = "klucz_qkd_1M.bin"
IDS_FILE = "klucz_qkd_1M_ids.txt"
LOG_FILE = "rawlogs_20261204_klucz"
DATA_FILES = (KEY_FILE, IDS_FILE, LOG_FILE)
KEY_FILE_SHA256 = "66256bfa57ea35631d6d928bf5219374ea43a21914d2ac32553064777d29d8d1"
KEY_SIZE_B = 32
KEY_SIZE_BITS = 8 * KEY_SIZE_B
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "pwr/qkd/clavis2")
MAX_KEY_PER_REQUEST = 128


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ensure_data(data_dir: Path, source_dir: Path | None) -> dict:
    """Kopiuje brakujace pliki z katalogu Clavisa (tylko odczyt zrodla) i porownuje kopie z oryginalami."""
    data_dir.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in DATA_FILES:
        dst = data_dir / name
        src = source_dir / name if source_dir is not None else None
        copied = False
        if not dst.exists():
            if src is None or not src.exists():
                raise SystemExit(f"Brak pliku danych {dst} i brak zrodla do skopiowania ({src})")
            shutil.copy2(src, dst)
            copied = True
            log.info("  skopiowano %s -> %s", src, dst)
        digest = sha256_file(dst)
        same = None
        if src is not None and src.exists():
            same = sha256_file(src) == digest
            if not same:
                log.warning("  %s: kopia w Data\\ rozni sie od oryginalu w %s", name, source_dir)
        out[name] = {"bytes": dst.stat().st_size, "sha256": digest, "copied_now": copied,
                     "identical_to_source": same}
        log.info("  %-24s %8d B  SHA-256 %s...  %s", name, out[name]["bytes"], digest[:16],
                 "zgodna z oryginalem" if same else ("brak oryginalu" if same is None else "ROZNA OD ORYGINALU"))
    return out


def check_key_file(path: Path) -> str:
    """Kontrola SHA-256 pliku klucza przy kazdym starcie; niezgodnosc = przerwanie."""
    digest = sha256_file(path)
    if digest != KEY_FILE_SHA256:
        raise SystemExit(f"SHA-256 pliku {path.name} = {digest}, oczekiwano {KEY_FILE_SHA256} - przerwano")
    log.info("  SHA-256 %s zgodny z wartoscia referencyjna", path.name)
    return digest


def load_key_material(data_dir: Path) -> tuple[bytes, list[tuple[str, str]]]:
    raw = (data_dir / KEY_FILE).read_bytes()
    ids = [tuple(ln.split()) for ln in (data_dir / IDS_FILE).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(raw) % KEY_SIZE_B or len(raw) // KEY_SIZE_B != len(ids):
        raise ValueError(f"Plik klucza ({len(raw)} B) nie odpowiada liczbie KeyID ({len(ids)}) x {KEY_SIZE_B} B")
    return raw, [(a.lower(), b.lower()) for a, b in ids]


def etsi_key_id(hi: str, lo: str) -> str:
    return str(uuid.uuid5(NAMESPACE, f"clavis2:{hi}{lo}"))


# Bledy w stylu ETSI GS QKD 014 (kod HTTP w polu http_status)

class QKDKMSError(RuntimeError):
    http_status = 500


class KeyExhaustedError(QKDKMSError):
    """Bufor KME nie zawiera wystarczajacej liczby kluczy (503)."""
    http_status = 503


class QBERAlarmError(QKDKMSError):
    """Alarm QBER: KME-A wstrzymuje wydawanie kluczy (503)."""
    http_status = 503


class KeySyncError(QKDKMSError):
    """Synchronizacja key_ID nieudana po wyczerpaniu prob (409)."""
    http_status = 409


class UnknownKeyIDError(QKDKMSError):
    http_status = 400


class KeyAlreadyDeliveredError(QKDKMSError):
    http_status = 400


class InvalidSizeError(QKDKMSError):
    http_status = 400


class KME:
    """Jeden Key Management Entity; magazyn kluczy dostepnych (kolejnosc z pliku .bin)."""

    def __init__(self, link: "QKDLink", kme_id: str, sae_id: str, peer_sae_id: str, role: str):
        self.link = link
        self.kme_id = kme_id
        self.sae_id = sae_id
        self.peer_sae_id = peer_sae_id
        self.role = role
        self.available: OrderedDict[str, int] = OrderedDict()
        self.reserved: dict[str, int] = {}

    def _load(self, n: int) -> None:
        self.available = OrderedDict((self.link.key_ids[i], i) for i in range(n))
        self.reserved = {}

    def _check_peer(self, sae: str) -> None:
        if sae != self.peer_sae_id:
            raise UnknownKeyIDError(f"[{self.kme_id}] nieznany SAE_ID {sae!r} (oczekiwano {self.peer_sae_id!r})")

    def get_status(self, sae_id: str) -> dict:
        self._check_peer(sae_id)
        master, slave = ("SAE-A", "SAE-B")
        return {
            "source_KME_ID": self.kme_id, "target_KME_ID": self.link.peer_of(self).kme_id,
            "master_SAE_ID": master, "slave_SAE_ID": slave,
            "key_size": KEY_SIZE_BITS, "stored_key_count": len(self.available),
            "max_key_count": self.link.max_key_count, "max_key_per_request": MAX_KEY_PER_REQUEST,
            "max_key_size": KEY_SIZE_BITS, "min_key_size": KEY_SIZE_BITS, "max_SAE_ID_count": 0,
        }

    def get_key(self, slave_SAE_ID: str, number: int = 1, size: int = KEY_SIZE_BITS) -> dict:
        """Get key (master): zdejmuje klucze z bufora A i rezerwuje je w KME slave'a."""
        if self.role != "master":
            raise QKDKMSError(f"[{self.kme_id}] get_key wywoluje wylacznie master SAE")
        if self.link.qber_alarm:
            reason = self.link.qber_alarm_reason
            raise QBERAlarmError(f"[{self.kme_id}] alarm QBER: wydawanie kluczy wstrzymane"
                                 + (f" ({reason})" if reason else ""))
        self._check_peer(slave_SAE_ID)
        if size != KEY_SIZE_BITS:
            raise InvalidSizeError(f"[{self.kme_id}] rozmiar {size} bit nieobslugiwany (tylko {KEY_SIZE_BITS})")
        if not 1 <= number <= MAX_KEY_PER_REQUEST:
            raise QKDKMSError(f"[{self.kme_id}] number={number} poza zakresem 1..{MAX_KEY_PER_REQUEST}")
        if len(self.available) < number:
            raise KeyExhaustedError(
                f"[{self.kme_id}] bufor KMS wyczerpany: zadano {number}, dostepnych {len(self.available)} "
                f"(wydano {self.link.delivered_count}, resetow {self.link.reset_count})")
        keys = []
        peer = self.link.peer_of(self)
        raw = self.link.raw
        for _ in range(number):
            kid, idx = self.available.popitem(last=False)
            if kid not in peer.available:
                self.link.sync_discarded.append(kid)
                raise UnknownKeyIDError(
                    f"[{self.kme_id}] key_ID {kid} niedostepny w {peer.kme_id} (utrata synchronizacji)")
            del peer.available[kid]
            peer.reserved[kid] = idx
            self.link.pending[kid] = idx
            keys.append({"key_ID": kid,
                         "key": base64.b64encode(raw[idx * KEY_SIZE_B:(idx + 1) * KEY_SIZE_B]).decode("ascii")})
        return {"keys": keys}

    def get_key_with_key_ids(self, master_SAE_ID: str, key_IDs: list) -> dict:
        """Get key with key IDs (slave): klucze zarezerwowane przez mastera; po wydaniu usuwane z obu KME."""
        if self.role != "slave":
            raise QKDKMSError(f"[{self.kme_id}] get_key_with_key_ids wywoluje wylacznie slave SAE")
        self._check_peer(master_SAE_ID)
        ids = [k["key_ID"] if isinstance(k, dict) else k for k in key_IDs]
        for kid in ids:
            if kid in self.link.delivered:
                raise KeyAlreadyDeliveredError(f"[{self.kme_id}] klucz {kid} zostal juz wydany obu stronom")
            if kid not in self.reserved:
                raise UnknownKeyIDError(f"[{self.kme_id}] nieznany lub niezarezerwowany key_ID {kid}")
        raw = self.link.raw
        keys = []
        for kid in ids:
            idx = self.reserved.pop(kid)
            del self.link.pending[kid]
            self.link.delivered.add(kid)
            keys.append({"key_ID": kid,
                         "key": base64.b64encode(raw[idx * KEY_SIZE_B:(idx + 1) * KEY_SIZE_B]).decode("ascii")})
        return {"keys": keys}


class QKDLink:
    """Lacze QKD: wspolny obiekt trzymajacy KME-A (master) i KME-B (slave) oraz rejestr wydanych kluczy."""

    def __init__(self, raw: bytes, ids: list[tuple[str, str]], name: str = "Clavis II",
                 max_key_count: int | None = None):
        if len(raw) != KEY_SIZE_B * len(ids):
            raise ValueError("liczba kluczy nie odpowiada liczbie KeyID")
        self.name = name
        self.raw = bytes(raw)
        self.clavis_ids = [f"{hi}{lo}" for hi, lo in ids]
        self.key_ids = [etsi_key_id(hi, lo) for hi, lo in ids]
        if len(set(self.key_ids)) != len(self.key_ids):
            raise ValueError("kolizja key_ID (UUIDv5) - KeyID Clavisa nie sa unikalne")
        self.index_of = {k: i for i, k in enumerate(self.key_ids)}
        self.n_keys = len(ids)
        self.max_key_count = max_key_count if max_key_count is not None else self.n_keys
        self.kme_a = KME(self, "KME-A", "SAE-A", "SAE-B", "master")
        self.kme_b = KME(self, "KME-B", "SAE-B", "SAE-A", "slave")
        self.pending: dict[str, int] = {}
        self.delivered: set[str] = set()
        self.delivered_count = 0
        self.reset_count = 0
        self._reset_reasons: dict[str, int] = {}
        self.qber_alarm = False
        self.qber_alarm_reason = ""
        self.sync_faults_injected = 0
        self.sync_discarded: list[str] = []
        self._fill()
        log.info("[KMS:%s] wczytano %d kluczy x %d B (SHA-256 %s...)", name, self.n_keys, KEY_SIZE_B,
                 hashlib.sha256(self.raw).hexdigest()[:16])

    @classmethod
    def from_data_dir(cls, data_dir: Path, name: str = "Clavis II") -> "QKDLink":
        raw, ids = load_key_material(data_dir)
        return cls(raw, ids, name)

    def copy(self, name: str) -> "QKDLink":
        hi_lo = [(c[:8], c[8:]) for c in self.clavis_ids]
        return QKDLink(self.raw, hi_lo, name, self.max_key_count)

    def _fill(self) -> None:
        self.kme_a._load(self.n_keys)
        self.kme_b._load(self.n_keys)
        self.pending = {}
        self.delivered_count += len(self.delivered)
        self.delivered = set()

    def peer_of(self, kme: KME) -> KME:
        return self.kme_b if kme is self.kme_a else self.kme_a

    def clavis_key_id(self, key_ID: str) -> str:
        return self.clavis_ids[self.index_of[key_ID]]

    @property
    def keys_remaining(self) -> int:
        return len(self.kme_a.available)

    def set_qber_alarm(self, active: bool, reason: str = "") -> None:
        """Block KME-A.get_key while the QBER alarm is active."""
        self.qber_alarm = bool(active)
        self.qber_alarm_reason = reason if active else ""
        if active:
            log.warning("[KMS:%s] ALARM QBER: wydawanie kluczy wstrzymane (%s)", self.name, reason or "brak opisu")
        else:
            log.info("[KMS:%s] alarm QBER wylaczony", self.name)

    def inject_sync_fault(self, count: int = 1) -> list[str]:
        """Drop the next `count` key_IDs from KME-B only, so the following get_key calls lose sync."""
        if count < 1:
            raise ValueError("count musi byc dodatnie")
        pending = list(self.kme_a.available.keys())
        if count > len(pending):
            raise ValueError(f"count={count} przekracza liczbe kluczy dostepnych w KME-A ({len(pending)})")
        removed = []
        for kid in pending[:count]:
            if kid not in self.kme_b.available:
                raise UnknownKeyIDError(f"[KME-B] key_ID {kid} nie lezy w dostepnych (nie mozna wstrzyknac usterki)")
            del self.kme_b.available[kid]
            removed.append(kid)
        self.sync_faults_injected += len(removed)
        log.warning("[KMS:%s] wstrzyknieto utrate synchronizacji: usunieto %d kolejnych key_ID po stronie KME-B",
                    self.name, len(removed))
        return removed

    def reset(self, reason: str) -> None:
        """Ponowne zaladowanie wszystkich kluczy. Wylacznie benchmarki wydajnosci; kazdy reset logowany."""
        self.reset_count += 1
        first = reason not in self._reset_reasons
        self._reset_reasons[reason] = self._reset_reasons.get(reason, 0) + 1
        log.log(logging.WARNING if first else logging.DEBUG,
                "[KMS:%s] RESET bufora (odtworzenie #%d): pozostalo %d z %d kluczy (powod: %s, #%d). "
                "Wyprowadzenie klucza ruchu uwzglednia licznik odtworzen (nowy klucz i IV) - tryb tylko benchmarkowy.",
                self.name, self.reset_count, self.keys_remaining, self.n_keys, reason, self._reset_reasons[reason])
        self._fill()

    def stats(self) -> dict:
        return {
            "name": self.name, "n_keys": self.n_keys, "key_size_B": KEY_SIZE_B,
            "keys_delivered_total": self.delivered_count + len(self.delivered),
            "keys_delivered_since_reset": len(self.delivered), "keys_pending": len(self.pending),
            "keys_remaining": self.keys_remaining, "reset_count": self.reset_count,
            "reset_reasons": dict(self._reset_reasons),
            "qber_alarm": self.qber_alarm, "sync_faults_injected": self.sync_faults_injected,
            "sync_discarded": len(self.sync_discarded),
        }


class QKDBytePool:
    """Prosta, sekwencyjna pula bajtow z pliku klucza QKD do wariantu OTP (fail-closed)."""

    def __init__(self, raw: bytes, name: str = "QKD-OTP"):
        self.name = name
        self._buf = bytes(raw)
        self.size = len(self._buf)
        self._offset = 0
        self.bytes_consumed = 0
        self.reset_count = 0
        self._reset_reasons: dict[str, int] = {}

    @property
    def bytes_remaining(self) -> int:
        return self.size - self._offset

    def read(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("n musi byc nieujemne")
        if self._offset + n > self.size:
            raise KeyExhaustedError(f"[{self.name}] zadano {n} B, pozostalo {self.bytes_remaining} B")
        start = self._offset
        self._offset += n
        self.bytes_consumed += n
        return self._buf[start:start + n]

    def peek(self, offset: int, n: int) -> bytes:
        """Podglad bez konsumpcji (kopia odbiorcy / testy)."""
        if offset < 0 or offset + n > self.size:
            raise ValueError("zakres poza pula")
        return self._buf[offset:offset + n]

    def snapshot(self) -> int:
        return self._offset

    def reset(self, offset: int = 0, *, reason: str = "benchmark") -> None:
        if not 0 <= offset <= self.size:
            raise ValueError("offset poza pula")
        self.reset_count += 1
        first = reason not in self._reset_reasons
        self._reset_reasons[reason] = self._reset_reasons.get(reason, 0) + 1
        log.log(logging.WARNING if first else logging.DEBUG,
                "[%s] RESET offsetu %d -> %d (powod: %s, #%d). Bajty klucza beda POWTORNIE uzyte - tryb "
                "niedopuszczalny produkcyjnie.", self.name, self._offset, offset, reason, self._reset_reasons[reason])
        self._offset = offset

    def stats(self) -> dict:
        return {"name": self.name, "size_bytes": self.size, "offset": self._offset,
                "bytes_remaining": self.bytes_remaining, "bytes_consumed_total": self.bytes_consumed,
                "reset_count": self.reset_count, "reset_reasons": dict(self._reset_reasons)}
