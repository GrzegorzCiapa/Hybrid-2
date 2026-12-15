"""Parser logow telemetrii ID Quantique Clavis II (strona Boba) i statystyki sesji QKD z pracy."""

from __future__ import annotations

import datetime as dt
import logging
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

log = logging.getLogger("hybrid2.clavis")

LINE_RE = re.compile(r"^(\S+) - \w+\s+- (\d+) (\S+)\s*(.*)$")
TIME_FMT = "%Y-%m-%d-%H:%M:%S"
SESSION_START_VALUE = "QKDSequence"
PAPER_SESSION_CYCLES = 8

CYCLE_FIELDS = (
    "SIFTING_BITS_BEFORE_BB84", "SIFTING_BITS_AFTER_BB84", "SIFTING_TIME_BB84",
    "CASCADE_NUMBER_BITS_DISCLOSED", "CASCADE_NUMBER_ERRORS_CORRECTED", "CASCADE_NUMBER_COMMUNICATIONS",
    "CASCADE_PARALLEL_TIME", "PRIVACY_AMPLIFICATION_QBER", "PRIVACY_AMPLIFICATION_INFO_ALICE_EVE",
    "PRIVACY_AMPLIFICATION_TIME", "AUTHENTICATION_TIME", "DISTILLATION_TIME", "DISTILLATION_SECRET_BITS",
)
SESSION_FIELDS = (
    "SECRET_KEY_RATE", "RAW_KEY_EXCHANGE_RATE", "RAW_KEY_EXCHANGE_GATE_COUNT", "RAW_KEY_EXCHANGE_D1_COUNT",
    "RAW_KEY_EXCHANGE_D2_COUNT", "LASER_POWER", "NOISE_RESULTS_D1", "NOISE_RESULTS_D2",
    "LINE_LENGTH_MEASUREMENT_RESULTS", "VISIBILITY_S1_RESULTS", "VISIBILITY_S2_RESULTS",
    "VISIBILITY_S3_RESULTS", "VISIBILITY_S4_RESULTS", "BOB_DETECTOR_COOL_TEMPERATURE",
)

# Wartosci kontrolne sesji 2026-12-04 17:38:04 -> 19:03:31. Wylacznie do asercji, nie jako wyniki.
CONTROL = {
    "cycles": 8,
    "sum_sifted_bits": 6_217_948,
    "sum_secret_bits": 2_310_633,
    "session_time_s": (5127.0, 0.0),
    "skr_device_bps": (423.11, 0.05),
    "skr_effective_bps": (450.68, 0.05),
    "skr_sample_bps": (204.82, 0.05),
    "qber_mean_pct": (1.5335, 0.001),
    "qber_weighted_pct": (1.5155, 0.001),
}


@dataclass(frozen=True)
class Event:
    time: dt.datetime
    code: int
    name: str
    value: float | str | None


@dataclass
class Cycle:
    index: int
    t_start: dt.datetime
    t_end: dt.datetime | None = None
    result: str | None = None
    fields: dict = field(default_factory=dict)


@dataclass
class Session:
    index: int
    t_start: dt.datetime
    start_value: str
    cycles: list[Cycle] = field(default_factory=list)
    series: dict = field(default_factory=dict)
    t_last_event: dt.datetime | None = None

    @property
    def succeeded(self) -> list[Cycle]:
        return [c for c in self.cycles if c.result == "Succeeded"]


def _value(raw: str) -> float | str | None:
    s = raw.strip()
    if s.lower() in ("-nan", "nan", "+nan"):
        return None
    try:
        v = float(s)
    except ValueError:
        return s
    return None if math.isnan(v) else v


def parse_log(path: Path) -> list[Event]:
    events, skipped = [], 0
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE_RE.match(line)
        if not m:
            skipped += 1
            continue
        try:
            t = dt.datetime.strptime(m.group(1), TIME_FMT)
        except ValueError:
            skipped += 1
            continue
        events.append(Event(t, int(m.group(2)), m.group(3), _value(m.group(4))))
    log.info("  log %s: %d zdarzen, %d linii pominietych (format)", Path(path).name, len(events), skipped)
    return events


def extract_sessions(events: list[Event]) -> list[Session]:
    """Sesje od SOFTWARE_START QKDSequence do nastepnego SOFTWARE_START lub konca pliku."""
    sessions: list[Session] = []
    cur: Session | None = None
    cyc: Cycle | None = None
    for e in events:
        if e.name == "SOFTWARE_START":
            if cur is not None and cyc is not None:
                cur.cycles.append(cyc)
            cyc = None
            cur = None
            if e.value == SESSION_START_VALUE:
                cur = Session(len(sessions), e.time, str(e.value))
                sessions.append(cur)
            continue
        if cur is None:
            continue
        cur.t_last_event = e.time
        if e.name == "DISTILLATION_START":
            if cyc is not None:
                cur.cycles.append(cyc)
            cyc = Cycle(len(cur.cycles), e.time)
        elif e.name == "DISTILLATION_RESULT" and cyc is not None:
            cyc.t_end, cyc.result = e.time, str(e.value)
            cur.cycles.append(cyc)
            cyc = None
        elif cyc is not None and e.name in CYCLE_FIELDS:
            cyc.fields[e.name] = e.value
        if e.name in SESSION_FIELDS:
            cur.series.setdefault(e.name, []).append((e.time, e.value))
    if cur is not None and cyc is not None:
        cur.cycles.append(cyc)
    log.info("  sesji %s: %d (udanych cykli: %s)", SESSION_START_VALUE, len(sessions),
             [len(s.succeeded) for s in sessions])
    return sessions


def _session_sums(s: Session) -> tuple[int, int, float, float]:
    cyc = s.succeeded
    sifted = int(sum(c.fields["SIFTING_BITS_AFTER_BB84"] for c in cyc))
    secret = int(sum(c.fields["DISTILLATION_SECRET_BITS"] for c in cyc))
    qber = 100 * float(np.mean([c.fields["PRIVACY_AMPLIFICATION_QBER"] for c in cyc]))
    skr = [v for _, v in s.series.get("SECRET_KEY_RATE", []) if v is not None]
    return sifted, secret, qber, float(np.mean(skr)) if skr else float("nan")


def select_paper_session(sessions: list[Session]) -> Session:
    """Ostatnia sesja QKDSequence z 8 udanymi cyklami; asercje zgodnosci z wartosciami kontrolnymi."""
    cand = [s for s in sessions if len(s.succeeded) == PAPER_SESSION_CYCLES]
    if not cand:
        raise SystemExit(f"Brak sesji {SESSION_START_VALUE} z {PAPER_SESSION_CYCLES} udanymi cyklami w logu")
    s = cand[-1]
    sifted, secret, qber, skr = _session_sums(s)
    c = CONTROL
    problems = []
    if len(s.cycles) != c["cycles"] or len(s.succeeded) != c["cycles"]:
        problems.append(f"cykli {len(s.succeeded)}/{len(s.cycles)} (oczekiwano {c['cycles']} udanych)")
    if sifted != c["sum_sifted_bits"]:
        problems.append(f"suma bitow przesianych {sifted} != {c['sum_sifted_bits']}")
    if secret != c["sum_secret_bits"]:
        problems.append(f"suma bitow tajnych {secret} != {c['sum_secret_bits']}")
    if abs(skr - c["skr_device_bps"][0]) > c["skr_device_bps"][1]:
        problems.append(f"srednia SECRET_KEY_RATE {skr:.2f} bit/s poza {c['skr_device_bps']}")
    if abs(qber - c["qber_mean_pct"][0]) > c["qber_mean_pct"][1]:
        problems.append(f"sredni QBER {qber:.4f}% poza {c['qber_mean_pct']}")
    session_s = (s.succeeded[-1].t_end - s.t_start).total_seconds()
    if abs(session_s - c["session_time_s"][0]) > c["session_time_s"][1]:
        problems.append(f"czas sesji {session_s:.1f} s poza {c['session_time_s']}")
    skr_eff = secret / session_s
    if abs(skr_eff - c["skr_effective_bps"][0]) > c["skr_effective_bps"][1]:
        problems.append(f"SKR efektywny {skr_eff:.2f} bit/s poza {c['skr_effective_bps']}")
    weights = [cyc.fields["SIFTING_BITS_AFTER_BB84"] for cyc in s.succeeded]
    q_vals = [cyc.fields["PRIVACY_AMPLIFICATION_QBER"] for cyc in s.succeeded]
    q_weighted = 100.0 * sum(qi * ni for qi, ni in zip(q_vals, weights)) / sum(weights)
    if abs(q_weighted - c["qber_weighted_pct"][0]) > c["qber_weighted_pct"][1]:
        problems.append(f"QBER wazony {q_weighted:.4f}% poza {c['qber_weighted_pct']}")
    if problems:
        raise SystemExit("Sesja z logu niezgodna z wartosciami kontrolnymi: " + "; ".join(problems))
    log.info("  wybrana sesja #%d: start %s, %d udanych cykli; sumy przesiane/tajne %d / %d - zgodne z kontrola",
             s.index, s.t_start, len(s.succeeded), sifted, secret)
    return s


def h2(p: float | np.ndarray) -> float | np.ndarray:
    """Binarna entropia Shannona [bit]."""
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-300, 1 - 1e-16)
    out = -p * np.log2(p) - (1 - p) * np.log2(1 - p)
    return float(out) if out.ndim == 0 else out


def _series_values(s: Session, name: str) -> list[float]:
    return [v for _, v in s.series.get(name, []) if isinstance(v, float)]


def _stat(vals: list[float]) -> dict | None:
    if not vals:
        return None
    a = np.asarray(vals, dtype=np.float64)
    return {"n": int(a.size), "mean": float(a.mean()), "min": float(a.min()), "max": float(a.max()),
            "first": float(a[0]), "last": float(a[-1])}


def cycle_rows(s: Session) -> list[dict]:
    rows = []
    for i, c in enumerate(s.succeeded):
        f = c.fields
        n_sift = f["SIFTING_BITS_AFTER_BB84"]
        q = f["PRIVACY_AMPLIFICATION_QBER"]
        rows.append({
            "cycle": i + 1,
            "t_start": c.t_start.isoformat(sep=" "), "t_end": c.t_end.isoformat(sep=" "),
            "t_start_from_session_s": (c.t_start - s.t_start).total_seconds(),
            "t_end_from_session_s": (c.t_end - s.t_start).total_seconds(),
            "result": c.result,
            "raw_bits": int(f["SIFTING_BITS_BEFORE_BB84"]), "sifted_bits": int(n_sift),
            "disclosed_bits": int(f["CASCADE_NUMBER_BITS_DISCLOSED"]),
            "errors_corrected": int(f["CASCADE_NUMBER_ERRORS_CORRECTED"]),
            "cascade_communications": int(f["CASCADE_NUMBER_COMMUNICATIONS"]),
            "secret_bits": int(f["DISTILLATION_SECRET_BITS"]),
            "qber": q, "qber_pct": 100 * q, "h_qber": h2(q),
            "f_EC": f["CASCADE_NUMBER_BITS_DISCLOSED"] / (n_sift * h2(q)),
            "r_secret_fraction": f["DISTILLATION_SECRET_BITS"] / n_sift,
            "info_alice_eve": f["PRIVACY_AMPLIFICATION_INFO_ALICE_EVE"],
            "sifting_time_s": f["SIFTING_TIME_BB84"] / 1e6, "cascade_time_s": f["CASCADE_PARALLEL_TIME"] / 1e6,
            "pa_time_s": f["PRIVACY_AMPLIFICATION_TIME"] / 1e6, "auth_time_s": f["AUTHENTICATION_TIME"] / 1e6,
            "distillation_time_s": f["DISTILLATION_TIME"] / 1e6,
            "zrodlo": "zmierzone",
        })
    return rows


def session_stats(s: Session, key_file_bits: int) -> dict:
    rows = cycle_rows(s)
    cyc = s.succeeded
    n_sift = np.array([r["sifted_bits"] for r in rows], np.float64)
    secret = np.array([r["secret_bits"] for r in rows], np.float64)
    disclosed = np.array([r["disclosed_bits"] for r in rows], np.float64)
    q = np.array([r["qber"] for r in rows], np.float64)
    f_ec = np.array([r["f_EC"] for r in rows], np.float64)
    r_frac = np.array([r["r_secret_fraction"] for r in rows], np.float64)

    t_end_result = cyc[-1].t_end
    t_end_start = cyc[-1].t_start
    session_s = (t_end_result - s.t_start).total_seconds()
    session_s_to_last_start = (t_end_start - s.t_start).total_seconds()
    starts = [c.t_start for c in cyc]
    intervals = [(b - a).total_seconds() for a, b in zip(starts, starts[1:])]
    skr_dev = _series_values(s, "SECRET_KEY_RATE")

    ll = _series_values(s, "LINE_LENGTH_MEASUREMENT_RESULTS")
    ll_km = [v / 1000 if v > 100 else v for v in ll]
    calib = {name: _stat(_series_values(s, name)) for name in (
        "LASER_POWER", "NOISE_RESULTS_D1", "NOISE_RESULTS_D2", "VISIBILITY_S1_RESULTS", "VISIBILITY_S2_RESULTS",
        "VISIBILITY_S3_RESULTS", "VISIBILITY_S4_RESULTS", "BOB_DETECTOR_COOL_TEMPERATURE",
        "RAW_KEY_EXCHANGE_RATE", "RAW_KEY_EXCHANGE_GATE_COUNT", "RAW_KEY_EXCHANGE_D1_COUNT",
        "RAW_KEY_EXCHANGE_D2_COUNT")}
    calib["LINE_LENGTH_km"] = _stat(ll_km)
    calib["LINE_LENGTH_raw_values"] = ll

    sum_secret = float(secret.sum())
    sum_sifted = float(n_sift.sum())
    stats = {
        "zrodlo": "zmierzone",
        "session_index": s.index,
        "session_start": s.t_start.isoformat(sep=" "),
        "last_distillation_start": t_end_start.isoformat(sep=" "),
        "last_distillation_result": t_end_result.isoformat(sep=" "),
        "n_cycles": len(cyc), "n_cycles_total": len(s.cycles),
        "sum_raw_bits": int(sum(r["raw_bits"] for r in rows)),
        "sum_sifted_bits": int(sum_sifted), "sum_secret_bits": int(sum_secret),
        "sum_disclosed_bits": int(disclosed.sum()),
        "sum_errors_corrected": int(sum(r["errors_corrected"] for r in rows)),
        "qber_mean": float(q.mean()), "qber_min": float(q.min()), "qber_max": float(q.max()),
        "qber_std": float(q.std(ddof=1)), "qber_std_ddof0": float(q.std(ddof=0)),
        "qber_weighted_mean": float((q * n_sift).sum() / n_sift.sum()),
        "qber_weighted_std": float(np.sqrt(((q - (q * n_sift).sum() / n_sift.sum()) ** 2 * n_sift).sum()
                                           / n_sift.sum())),
        "qber_from_errors_corrected": float(sum(r["errors_corrected"] for r in rows) / sum_sifted),
        "qber_per_cycle": q.tolist(),
        "f_EC_per_cycle": f_ec.tolist(), "f_EC_mean": float(f_ec.mean()),
        "f_EC_weighted": float(disclosed.sum() / (n_sift * h2(q)).sum()),
        "r_per_cycle": r_frac.tolist(), "r_mean": float(r_frac.mean()),
        "r_weighted": sum_secret / sum_sifted,
        "n_sift_per_cycle": n_sift.astype(int).tolist(), "n_sift_median": float(np.median(n_sift)),
        "skr_device_values_bps": skr_dev, "skr_device_n": len(skr_dev),
        "SKR_urzadzenie_bps": float(np.mean(skr_dev)),
        "session_time_s": session_s,
        "session_time_min": session_s / 60,
        "SKR_efektywny_bps": sum_secret / session_s,
        "R_sift_bps": sum_sifted / session_s,
        "session_time_to_last_start_s": session_s_to_last_start,
        "SKR_efektywny_to_last_start_bps": sum_secret / session_s_to_last_start,
        "cycle_interval_mean_s": float(np.mean(intervals)) if intervals else None,
        "cycle_interval_min_s": float(np.min(intervals)) if intervals else None,
        "cycle_interval_max_s": float(np.max(intervals)) if intervals else None,
        "first_cycle_end_from_start_s": (cyc[0].t_end - s.t_start).total_seconds(),
        "sifting_time_mean_s": float(np.mean([r["sifting_time_s"] for r in rows])),
        "cascade_time_mean_s": float(np.mean([r["cascade_time_s"] for r in rows])),
        "pa_time_mean_s": float(np.mean([r["pa_time_s"] for r in rows])),
        "auth_time_mean_s": float(np.mean([r["auth_time_s"] for r in rows])),
        "distillation_time_mean_s": float(np.mean([r["distillation_time_s"] for r in rows])),
        "info_alice_eve_values": sorted({r["info_alice_eve"] for r in rows}),
        "calibration": calib,
        "key_file_bits": key_file_bits,
        "udzial_puli": key_file_bits / sum_secret,
        "SKR_probka_plik_bps": key_file_bits / session_s,
    }
    sample = stats["SKR_probka_plik_bps"]
    exp_sample, tol_sample = CONTROL["skr_sample_bps"]
    if abs(sample - exp_sample) > tol_sample:
        raise SystemExit(f"SKR probki pliku {sample:.4f} bit/s poza {exp_sample} +/- {tol_sample}")
    log.info("  cykle %d | przesiane %d | tajne %d | QBER sr. %.3f%% (min %.3f, max %.3f, sigma %.3f p.p.)",
             stats["n_cycles"], stats["sum_sifted_bits"], stats["sum_secret_bits"], 100 * stats["qber_mean"],
             100 * stats["qber_min"], 100 * stats["qber_max"], 100 * stats["qber_std"])
    log.info("  f_EC sr. %.3f (wazony %.3f, cykle %.3f-%.3f) | r wazony %.4f (cykle %.3f-%.3f)",
             stats["f_EC_mean"], stats["f_EC_weighted"], f_ec.min(), f_ec.max(), stats["r_weighted"],
             r_frac.min(), r_frac.max())
    log.info("  SKR urzadzenie %.2f bit/s (%d wartosci) | SKR efektywny %.2f bit/s | SKR probka %.2f bit/s | "
             "sesja %.0f s = %.2f min | R_sift %.1f bit/s | udzial puli %.4f",
             stats["SKR_urzadzenie_bps"], len(skr_dev), stats["SKR_efektywny_bps"], stats["SKR_probka_plik_bps"],
             session_s, session_s / 60, stats["R_sift_bps"], stats["udzial_puli"])
    log.info("  QBER sredni %.4f%% | QBER wazony %.4f%%", 100 * stats["qber_mean"], 100 * stats["qber_weighted_mean"])
    log.info("  (wariant do ostatniego DISTILLATION_START: %.0f s, SKR efektywny %.1f bit/s)",
             session_s_to_last_start, stats["SKR_efektywny_to_last_start_bps"])
    return stats


def cycle_trace(s: Session) -> list[tuple[float, int]]:
    """(czas zakonczenia cyklu od startu sesji [s], bity tajne) dla kazdego udanego cyklu."""
    return [((c.t_end - s.t_start).total_seconds(), int(c.fields["DISTILLATION_SECRET_BITS"])) for c in s.succeeded]


def analyze_ids(path: Path) -> dict:
    """Plik KeyID: unikalnosc i bloki destylacji (dodatni skok ID = nowy cykl, jak w qkd_stage2.py)."""
    lines = [ln.split() for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    pairs = [(a.lower(), b.lower()) for a, b in lines]
    vals = [(int(a, 16) << 32) | int(b, 16) for a, b in pairs]
    blocks, start = [], 0
    for i in range(1, len(vals)):
        if vals[i] > vals[i - 1]:
            blocks.append((start, i))
            start = i
    blocks.append((start, len(vals)))
    steps = {}
    for a, b in zip(vals, vals[1:]):
        if b < a:
            steps[a - b] = steps.get(a - b, 0) + 1
    return {
        "n_rows": len(pairs), "n_unique": len(set(vals)), "duplicates": len(vals) - len(set(vals)),
        "cycles": [{"cycle": k + 1, "packets": e - s, "id_first_hex": hex(vals[s]), "id_last_hex": hex(vals[e - 1])}
                   for k, (s, e) in enumerate(blocks)],
        "descending_steps": {str(k): v for k, v in sorted(steps.items())},
        "pairs": pairs,
    }


def analyze_clavis(data_dir: Path, log_file: str, ids_file: str, key_file_bits: int) -> tuple[dict, Session]:
    events = parse_log(data_dir / log_file)
    sessions = extract_sessions(events)
    s = select_paper_session(sessions)
    stats = session_stats(s, key_file_bits)
    ids = analyze_ids(data_dir / ids_file)
    log.info("  plik ID: %d wierszy, %d unikalnych, %d duplikatow, %d blokow: %s", ids["n_rows"], ids["n_unique"],
             ids["duplicates"], len(ids["cycles"]), [c["packets"] for c in ids["cycles"]])
    clavis = {
        "zrodlo": "zmierzone",
        "n_events": len(events),
        "sessions": [{"index": x.index, "start": x.t_start.isoformat(sep=" "), "cycles_total": len(x.cycles),
                      "cycles_succeeded": len(x.succeeded)} for x in sessions],
        "stats": stats,
        "cycles": cycle_rows(s),
        "trace": cycle_trace(s),
        "key_ids": {k: v for k, v in ids.items() if k != "pairs"},
    }
    return clavis, s
