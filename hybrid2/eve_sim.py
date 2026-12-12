"""Podsluch Ewy (przechwyc-i-wyslij na ulamku f impulsow): model QBER/SKR(f) skalibrowany do Clavis II,
Monte Carlo BB84 na poziomie impulsow oraz wykrywalnosc ataku w jednym cyklu destylacji."""

from __future__ import annotations

import logging
import math

import numpy as np
from scipy.stats import norm

from .clavis_log import h2

log = logging.getLogger("hybrid2.eve")

F_GRID = (0.0, 0.0025, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5, 0.75, 1.0)
F_GRID_QUICK = F_GRID[::2] + (1.0,)
DETECTION_SIGMAS = 3.0
P_DETECT_TARGET = 0.99
MC_CYCLES = 10_000
WILSON_Z95 = 1.959963984540054
Z99 = 2.5758293035489004

EVE_ASSUMPTIONS = {
    "attack": "przechwyc-i-wyslij na ulamku f impulsow (Ewa mierzy w losowej bazie i wysyla stan zgodny z wynikiem)",
    "detection_sigmas": DETECTION_SIGMAS,
    "p_detect_target": P_DETECT_TARGET,
    "mc_cycles_per_point": MC_CYCLES,
    "notes": [
        "Q(f) = Q0 + (1 - 2 Q0) f / 4; I_E(f) = f / 2 (informacja Ewy o bitach przesianych).",
        "Q0 = sredni QBER wazony n_sift; sigma_cykl = odchylenie standardowe QBER miedzy cyklami (ddof = 1).",
        "MC: szum kanalu/urzadzenia jako odwrocenie bitu Boba z prawdopodobienstwem Q0 (kalibracja); "
        "nie modeluje stanow wieloimpulsowych WCP (atak PNS), atakow na detektory ani na kanal klasyczny.",
        "r_SP(Q) = max(0, 1 - 2 h(Q)) (Shor-Preskill, asymptotycznie); r_kal(Q) = max(0, 1 - (1 + f_EC) h(Q) - delta), "
        "delta dobrane tak, by r_kal(Q0) = r_zmierz (staly narzut Clavisa: skonczony blok, impulsy wielofotonowe, "
        "margines bezpieczenstwa). Ekstrapolacja poza zakres QBER cykli (ok. 1,4-1,6%) jest przyblizeniem.",
        "Wykrywanie: QBER szacowany raz na cykl; alarm gdy Q_obs > Q_alarm = Q0 + 3 sigma_tot, "
        "sigma_tot^2 = sigma_cykl^2 + Q0 (1 - Q0) / n_cykl; klucz z cyklu z alarmem odrzucany (fail-closed).",
    ],
}


def eve_params(stats: dict) -> dict:
    q0 = stats["qber_weighted_mean"]
    return {
        "Q0": q0, "Q0_unweighted": stats["qber_mean"], "sigma_cykl": stats["qber_std"],
        "f_EC": stats["f_EC_weighted"], "r_zmierz": stats["r_weighted"], "R_sift_bps": stats["R_sift_bps"],
        "n_cykl": stats["n_sift_median"], "qber_min": stats["qber_min"], "qber_max": stats["qber_max"],
        "SKR_urzadzenie_bps": stats["SKR_urzadzenie_bps"], "SKR_efektywny_bps": stats["SKR_efektywny_bps"],
        "cycle_interval_mean_s": stats["cycle_interval_mean_s"],
        "secret_bits_per_cycle_mean": stats["sum_secret_bits"] / stats["n_cycles"],
    }


# (a) Model analityczny

def q_model(f, q0: float):
    return q0 + (1 - 2 * q0) * np.asarray(f, dtype=np.float64) / 4


def f_for_q(q: float, q0: float) -> float:
    return 4 * (q - q0) / (1 - 2 * q0)


# (b) Monte Carlo BB84 na poziomie impulsow

def wilson(k: int, n: int, z: float = WILSON_Z95) -> tuple[float, float]:
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return c - h, c + h


def mc_bb84(f: float, q0: float, n_pulses: int, rng: np.random.Generator) -> dict:
    a_bit = rng.integers(0, 2, n_pulses, dtype=np.uint8)
    a_basis = rng.integers(0, 2, n_pulses, dtype=np.uint8)
    b_basis = rng.integers(0, 2, n_pulses, dtype=np.uint8)
    intercept = rng.random(n_pulses) < f
    e_basis = rng.integers(0, 2, n_pulses, dtype=np.uint8)
    e_match = e_basis == a_basis
    e_result = np.where(e_match, a_bit, rng.integers(0, 2, n_pulses, dtype=np.uint8))
    state_bit = np.where(intercept, e_result, a_bit)
    state_basis = np.where(intercept, e_basis, a_basis)
    b_bit = np.where(b_basis == state_basis, state_bit, rng.integers(0, 2, n_pulses, dtype=np.uint8))
    b_bit ^= (rng.random(n_pulses) < q0).astype(np.uint8)
    sift = a_basis == b_basis
    n_sift = int(sift.sum())
    errors = int((b_bit[sift] != a_bit[sift]).sum())
    eve_known = int((intercept & e_match & sift).sum())
    lo, hi = wilson(errors, n_sift)
    return {"n_pulses": n_pulses, "n_sift": n_sift, "errors": errors, "Q_mc": errors / n_sift,
            "Q_ci95_lo": lo, "Q_ci95_hi": hi, "I_E_mc": eve_known / n_sift,
            "intercepted_frac": float(intercept.mean())}


def mc_consistency(q0: float, n_pulses: int, seed: int) -> dict:
    """Test 18: f = 0 i f = 1 - QBER z MC w 99% CI wokol wartosci modelu."""
    rng = np.random.default_rng(seed)
    out = {}
    for f in (0.0, 1.0):
        r = mc_bb84(f, q0, n_pulses, rng)
        q_th = float(q_model(f, q0))
        half = Z99 * math.sqrt(q_th * (1 - q_th) / r["n_sift"])
        out[f] = {"Q_mc": r["Q_mc"], "Q_model": q_th, "ci99_half": half, "inside": abs(r["Q_mc"] - q_th) <= half}
    return out


# (c) Model SKR(Q)

def r_sp(q):
    return np.maximum(0.0, 1 - 2 * h2(np.asarray(q, dtype=np.float64)))


def r_kal(q, f_ec: float, delta: float):
    return np.maximum(0.0, 1 - (1 + f_ec) * h2(np.asarray(q, dtype=np.float64)) - delta)


def _bisect(fn, lo: float, hi: float, tol: float = 1e-12) -> float:
    flo = fn(lo)
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        fm = fn(mid)
        if (fm > 0) == (flo > 0):
            lo, flo = mid, fm
        else:
            hi = mid
        if hi - lo < tol:
            break
    return 0.5 * (lo + hi)


# (d) Wykrywalnosc w jednym cyklu

def sigma_obs(q, sigma_cykl: float, n_cykl: float):
    q = np.asarray(q, dtype=np.float64)
    return np.sqrt(sigma_cykl ** 2 + q * (1 - q) / n_cykl)


def p_detect(f, p: dict, q_alarm: float):
    q = q_model(f, p["Q0"])
    return norm.sf((q_alarm - q) / sigma_obs(q, p["sigma_cykl"], p["n_cykl"]))


def p_detect_mc(f: float, p: dict, q_alarm: float, rng: np.random.Generator, n: int = MC_CYCLES) -> float:
    n_cykl = int(round(p["n_cykl"]))
    q_true = np.clip(q_model(f, p["Q0"]) + rng.normal(0.0, p["sigma_cykl"], n), 0.0, 1.0)
    q_obs = rng.binomial(n_cykl, q_true) / n_cykl
    return float((q_obs > q_alarm).mean())


def thresholds(p: dict) -> dict:
    """(c) kalibracja SKR i (d) progi wykrywania dla danego zestawu parametrow."""
    q0 = p["Q0"]
    delta = float(1 - (1 + p["f_EC"]) * h2(q0) - p["r_zmierz"])
    q_kal = _bisect(lambda q: 1 - (1 + p["f_EC"]) * h2(q) - delta, q0, 0.5)
    q_sp = _bisect(lambda q: 1 - 2 * h2(q), 1e-6, 0.5)
    sigma_tot = float(sigma_obs(q0, p["sigma_cykl"], p["n_cykl"]))
    q_alarm = q0 + DETECTION_SIGMAS * sigma_tot
    q_alarm_alt = p["qber_max"]
    return {
        "delta": delta, "Q_kal": q_kal, "f_kal": f_for_q(q_kal, q0), "Q_SP": q_sp, "f_SP": f_for_q(q_sp, q0),
        "sigma_tot": sigma_tot, "Q_alarm": q_alarm, "Q_alarm_alt": q_alarm_alt,
        "f_alarm": _bisect(lambda f: float(p_detect(f, p, q_alarm)) - P_DETECT_TARGET, 0.0, 1.0),
        "f_alarm_alt": _bisect(lambda f: float(p_detect(f, p, q_alarm_alt)) - P_DETECT_TARGET, 0.0, 1.0),
        "Q_alarm_sigma_cykl_only": q0 + DETECTION_SIGMAS * p["sigma_cykl"],
        "Q_f1": float(q_model(1.0, q0)),
    }


def run_eve(stats: dict, seed: int, mc_pulses: int, quick: bool) -> dict:
    p = eve_params(stats)
    q0 = p["Q0"]
    rng = np.random.default_rng(seed)
    grid = F_GRID_QUICK if quick else F_GRID

    th = thresholds(p)
    delta, q_kal, q_sp, f_kal, f_sp = th["delta"], th["Q_kal"], th["Q_SP"], th["f_kal"], th["f_SP"]
    sigma_tot, q_alarm, q_alarm_alt = th["sigma_tot"], th["Q_alarm"], th["Q_alarm_alt"]
    f_alarm, f_alarm_alt = th["f_alarm"], th["f_alarm_alt"]
    skr0_kal = p["R_sift_bps"] * float(r_kal(q0, p["f_EC"], delta))
    skr0_sp = p["R_sift_bps"] * float(r_sp(q0))
    p_unw = dict(p, Q0=p["Q0_unweighted"], f_EC=stats["f_EC_mean"])
    th_unw = thresholds(p_unw)

    log.info("  Q0 (wazony n_sift) = %.4f%% (niewazony %.4f%%), sigma_cykl = %.4f p.p., n_cykl = %.0f, f_EC = %.4f, "
             "r_zmierz = %.4f, R_sift = %.1f bit/s", 100 * q0, 100 * p["Q0_unweighted"], 100 * p["sigma_cykl"],
             p["n_cykl"], p["f_EC"], p["r_zmierz"], p["R_sift_bps"])
    log.info("  (a) Q(f) = Q0 + (1-2Q0) f/4: Q(1) = %.3f%%", 100 * float(q_model(1.0, q0)))

    # (b) Monte Carlo
    mc_rows = []
    for f in grid:
        r = mc_bb84(f, q0, mc_pulses, rng)
        q_th = float(q_model(f, q0))
        sd = math.sqrt(q_th * (1 - q_th) / r["n_sift"])
        mc_rows.append({"f": f, **r, "Q_model": q_th, "residual": r["Q_mc"] - q_th, "residual_sigma": (r["Q_mc"] - q_th) / sd,
                        "inside_ci95": r["Q_ci95_lo"] <= q_th <= r["Q_ci95_hi"], "I_E_model": f / 2,
                        "I_E_residual": r["I_E_mc"] - f / 2, "zrodlo": "symulacja"})
        log.info("  (b) MC f=%-6g Q_MC = %.4f%% [%.4f; %.4f]  model %.4f%%  reszta %+.2f sigma  I_E %.4f (model %.4f)",
                 f, 100 * r["Q_mc"], 100 * r["Q_ci95_lo"], 100 * r["Q_ci95_hi"], 100 * q_th,
                 mc_rows[-1]["residual_sigma"], r["I_E_mc"], f / 2)
    log.info("  (c) delta = %.4f, Q_kal = %.3f%% (f_kal = %.4f), prog Shor-Preskill %.3f%% (f_SP = %.4f); "
             "SKR(0): kal %.1f bit/s, SP %.1f bit/s", delta, 100 * q_kal, f_kal, 100 * q_sp, f_sp, skr0_kal, skr0_sp)

    rows = []
    for m in mc_rows:
        f = m["f"]
        q = float(q_model(f, q0))
        rk, rs = float(r_kal(q, p["f_EC"], delta)), float(r_sp(q))
        pd = float(p_detect(f, p, q_alarm))
        pd_mc = p_detect_mc(f, p, q_alarm, rng)
        rows.append({"f": f, "Q_model": q, "Q_mc": m["Q_mc"], "Q_mc_ci95_lo": m["Q_ci95_lo"],
                     "Q_mc_ci95_hi": m["Q_ci95_hi"], "I_E": f / 2, "I_E_mc": m["I_E_mc"],
                     "r_SP": rs, "r_kal": rk, "SKR_SP_bps": p["R_sift_bps"] * rs, "SKR_kal_bps": p["R_sift_bps"] * rk,
                     "SKR_SP_norm": p["R_sift_bps"] * rs / skr0_sp if skr0_sp else None,
                     "SKR_kal_norm": p["R_sift_bps"] * rk / skr0_kal if skr0_kal else None,
                     "P_wykrycia": pd, "P_wykrycia_mc": pd_mc,
                     "P_wykrycia_alt": float(p_detect(f, p, q_alarm_alt)),
                     "zrodlo": "model + symulacja"})
        log.info("  (d) f=%-6g Q %.3f%%  r_kal %.4f  SKR_kal %7.1f bit/s  P_wykrycia %.4f (MC %.4f)",
                 f, 100 * q, rk, rows[-1]["SKR_kal_bps"], pd, pd_mc)

    f_curve = np.concatenate(([0.0], np.logspace(-4, 0, 241)))
    q_curve = q_model(f_curve, q0)
    curve = {"f": f_curve.tolist(), "Q": q_curve.tolist(),
             "SKR_kal_bps": (p["R_sift_bps"] * r_kal(q_curve, p["f_EC"], delta)).tolist(),
             "SKR_SP_bps": (p["R_sift_bps"] * r_sp(q_curve)).tolist(),
             "P_wykrycia": p_detect(f_curve, p, q_alarm).tolist(),
             "P_wykrycia_alt": p_detect(f_curve, p, q_alarm_alt).tolist()}

    summary = {
        "Q0": q0, "Q0_unweighted": p["Q0_unweighted"], "sigma_cykl": p["sigma_cykl"], "n_cykl": p["n_cykl"],
        "sigma_tot": sigma_tot, "Q_alarm": q_alarm, "Q_alarm_alt_max_cykli": q_alarm_alt,
        "f_alarm": f_alarm, "f_alarm_alt": f_alarm_alt, "P_false_alarm": float(p_detect(0.0, p, q_alarm)),
        "delta": delta, "Q_kal": q_kal, "f_kal": f_kal, "Q_SP": q_sp, "f_SP": f_sp, "Q_f1": float(q_model(1.0, q0)),
        "I_E_f_alarm": f_alarm / 2, "SKR0_kal_bps": skr0_kal, "SKR0_SP_bps": skr0_sp,
        "SKR_kal_at_f_alarm_bps": p["R_sift_bps"] * float(r_kal(q_model(f_alarm, q0), p["f_EC"], delta)),
        "detection_delay_max_s": p["cycle_interval_mean_s"],
        "detection_delay_max_min": p["cycle_interval_mean_s"] / 60,
        "discarded_key_bits_per_detection": p["secret_bits_per_cycle_mean"],
        "Q_alarm_sigma_cykl_only": th["Q_alarm_sigma_cykl_only"],
    }
    variant = {"opis": "wariant porownawczy: Q0 niewazony, f_EC sredni niewazony (pozostale parametry bez zmian)",
               "Q0": p_unw["Q0"], "f_EC": p_unw["f_EC"], **th_unw}
    log.info("  wariant porownawczy (Q0 niewazony %.4f%%, f_EC sr. %.4f): delta %.4f, Q_kal %.3f%%, f_kal %.4f, "
             "Q_alarm %.3f%% (bez skladnika dwumianowego %.3f%%), f_alarm %.4f", 100 * p_unw["Q0"], p_unw["f_EC"],
             th_unw["delta"], 100 * th_unw["Q_kal"], th_unw["f_kal"], 100 * th_unw["Q_alarm"],
             100 * th_unw["Q_alarm_sigma_cykl_only"], th_unw["f_alarm"])
    log.info("  (d) sigma_tot = %.4f p.p., Q_alarm = %.3f%% (alt. max cykli %.3f%%), f_alarm = %.4f (alt. %.4f), "
             "P(falszywy alarm) = %.2e, opoznienie wykrycia <= %.1f min", 100 * sigma_tot, 100 * q_alarm,
             100 * q_alarm_alt, f_alarm, f_alarm_alt, summary["P_false_alarm"], summary["detection_delay_max_min"])
    return {"zrodlo": "model + symulacja", "seed": seed, "mc_pulses": mc_pulses, "f_grid": list(grid),
            "params": p, "assumptions": EVE_ASSUMPTIONS, "summary": summary, "variant_unweighted": variant,
            "rows": rows, "mc": mc_rows, "curve": curve}
