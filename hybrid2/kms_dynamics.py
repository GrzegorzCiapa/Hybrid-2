"""Poziom bufora KMS w czasie: doplyw z rzeczywistego sladu cykli Clavisa, zuzycie przez lacze z wymiana klucza
co V bajtow, atak Ewy wykrywany po cyklu destylacji (fail-closed: klucze z cykli z alarmem odrzucane).

H2-HYB dodaje drugi bufor EQRNG (doplyw ciagly z kampanii B_5q) i porownanie FAIL_CLOSED z FALLBACK_PQC.
`compute_initial_stock` liczy zapas kluczy QKD potrzebny na starcie sesji 5127 s.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass

from .h1_common import GB, MB
from .qkd_kms import KEY_SIZE_BITS

log = logging.getLogger("hybrid2.kms_dyn")

DT_S = 1
RECORD_EVERY_S = 10
STATES = ("QKD OK", "ALARM: brak nowych kluczy, praca na zapasie",
          "BUFOR PUSTY: przelaczenie na PQC (Hybryda 1) lub wstrzymanie",
          "FALLBACK_PQC: epoka tylko ML-KEM, bez klucza QKD")
# One hybrid epoch, one direction, no signature: 32 B QKD + 96 B ML-KEM.
QKD_EPOCH_B = 32
EQRNG_EPOCH_B = 96

KMS_ASSUMPTIONS = {
    "dt_s": DT_S,
    "record_every_s": RECORD_EVERY_S,
    "max_key_count": None,
    "notes": [
        "Doplyw: odtwarzanie sladu cykli z logow (koniec cyklu = DISTILLATION_RESULT, od SOFTWARE_START); "
        "do bufora trafia floor(bity_tajne * udzial / 256) kluczy; slad powtarza sie z okresem = czas sesji.",
        "Zuzycie: akumulator bajtow, 1 klucz na kazde przeslane V bajtow (lacze obciazone w 100% lub 30%).",
        "Atak: cykl trwajacy w chwili ataku i wszystkie kolejne sa odrzucane (QBER > Q_alarm); alarm w chwili "
        "zakonczenia pierwszego cyklu po ataku. Wykrycie w pierwszym cyklu zakladane deterministycznie "
        "(P_wykrycia(f_alarm) = 0,99).",
        "Czas wyczerpania: pierwsza chwila, w ktorej bufor osiaga 0 kluczy przy trwajacym zapotrzebowaniu; potem "
        "zapotrzebowanie niezaspokojone kluczami QKD obsluguje rezerwa (PQC) - bufor nie schodzi ponizej 0.",
        "max_key_count bez limitu (parametr): bufor moze rosnac ponad zapas poczatkowy, gdy QKD nadaza.",
        "Zapas poczatkowy: material QKD jest dostepny w chwili DISTILLATION_RESULT. Dziennik Clavisa nie podaje "
        "opoznienia udostepnienia klucza w KMS. Pobor epok od t = 0 co dt = 8V/R.",
        "H2-HYB: drugi bufor eqrng_bytes startuje z rzeczywistej puli pool_5q.bin (216 384 B = 2 254 epoki po 96 B), "
        "doplyw ciagly 1505.82 bit/s (czas rzeczywisty B_5q). Atak Ewy odcina "
        "doplyw QKD; doplyw EQRNG trwa. FAIL_CLOSED zatrzymuje epoke bez pary (klucz QKD, 96 B). "
        "FALLBACK_PQC po pustym buforze QKD bierze samo SS_MLKEM (etykieta H2-PQC-FALLBACK-v1 w sesji).",
    ],
}


@dataclass(frozen=True)
class Scenario:
    name: str
    R_bps: float
    V_B: int
    attack: bool = True
    load: float = 1.0
    udzial: float = 1.0
    group: str = "glowny"
    policy: str = "H2-QKD"
    eqrng_bps: float | None = None


def inflow_events(trace: list[tuple[float, int]], period_s: float, horizon_s: float, udzial: float) -> list[tuple[float, int]]:
    ev = []
    k = 0
    while k * period_s <= horizon_s:
        for t_end, bits in trace:
            t = k * period_s + t_end
            if t <= horizon_s:
                ev.append((t, int(math.floor(bits * udzial / KEY_SIZE_BITS))))
        k += 1
    return sorted(ev)


def simulate(trace: list[tuple[float, int]], period_s: float, b0: int, sc: Scenario, attack_s: float | None,
             horizon_s: float, max_key_count: int | None = None, record_every: int = RECORD_EVERY_S,
             policy: str | None = None, eqrng_bps: float | None = None, eqrng_b0: float = 0.0) -> dict:
    policy = policy if policy is not None else sc.policy
    if eqrng_bps is None:
        eqrng_bps = sc.eqrng_bps
    hybrid = policy in ("FAIL_CLOSED", "FALLBACK_PQC")
    if hybrid and not eqrng_bps:
        raise ValueError(f"polityka {policy} wymaga dodatniego doplywu EQRNG")
    events = inflow_events(trace, period_s, horizon_s, sc.udzial)
    t_alarm = None
    if attack_s is not None:
        after = [t for t, _ in events if t >= attack_s]
        t_alarm = after[0] if after else None
    bytes_per_step = sc.R_bps * sc.load * DT_S / 8
    keys, acc = b0, 0.0
    eqrng_bytes = float(eqrng_b0)
    used = inflow_total = discarded = 0
    epochs_hybrid = epochs_fallback = epochs_unsatisfied = 0
    keys_at_attack = None
    t_exhaust = None
    t_fallback = None
    used_at_exhaust = None
    timeline = []
    ei = 0
    n_steps = int(round(horizon_s / DT_S))
    for step in range(n_steps + 1):
        t = step * DT_S
        if attack_s is not None and keys_at_attack is None and t >= attack_s:
            keys_at_attack = keys
        while ei < len(events) and events[ei][0] <= t:
            te, n = events[ei]
            if attack_s is not None and te >= attack_s:
                discarded += n
            else:
                keys += n
                inflow_total += n
                if max_key_count is not None:
                    keys = min(keys, max_key_count)
            ei += 1
        if step > 0:
            if hybrid:
                eqrng_bytes += eqrng_bps * DT_S / 8.0
            acc += bytes_per_step
            need = int(acc // sc.V_B)
            acc -= need * sc.V_B
            if not hybrid:
                served = min(need, keys)
                keys -= served
                used += served
                if t_exhaust is None and keys == 0 and need > 0:
                    t_exhaust = t
                    used_at_exhaust = used
            else:
                served = 0
                for _ in range(need):
                    if keys > 0 and eqrng_bytes + 1e-9 >= EQRNG_EPOCH_B:
                        keys -= 1
                        eqrng_bytes -= EQRNG_EPOCH_B
                        epochs_hybrid += 1
                        served += 1
                    elif policy == "FALLBACK_PQC" and eqrng_bytes + 1e-9 >= EQRNG_EPOCH_B:
                        eqrng_bytes -= EQRNG_EPOCH_B
                        epochs_fallback += 1
                        served += 1
                        if t_fallback is None:
                            t_fallback = t
                    else:
                        epochs_unsatisfied += need - served
                        if t_exhaust is None:
                            t_exhaust = t
                            used_at_exhaust = epochs_hybrid + epochs_fallback
                        break
                used = epochs_hybrid
        alarm = t_alarm is not None and t >= t_alarm
        if hybrid and t_fallback is not None and keys == 0 and epochs_unsatisfied == 0:
            state = STATES[3]
        elif keys == 0 and t_exhaust is not None:
            state = STATES[2]
        elif alarm:
            state = STATES[1]
        else:
            state = STATES[0]
        if step % record_every == 0:
            row = {"scenario": sc.name, "t_s": t, "t_h": t / 3600, "keys": keys, "state": state,
                   "inflow_keys_total": inflow_total, "used_keys_total": used}
            if hybrid:
                row["eqrng_B"] = eqrng_bytes
            timeline.append(row)
    use_rate = sc.R_bps * sc.load / (8 * sc.V_B)
    inflow_rate_trace = sum(int(math.floor(b * sc.udzial / KEY_SIZE_BITS)) for _, b in trace) / period_s
    analytic_from_attack = None
    if attack_s is not None and keys_at_attack is not None and (t_exhaust is None or t_exhaust > attack_s):
        analytic_from_attack = attack_s + keys_at_attack / use_rate
    return {
        "scenario": sc.name, "group": sc.group, "R_bps": sc.R_bps, "V_B": sc.V_B, "load": sc.load,
        "udzial": sc.udzial, "attack": attack_s is not None, "attack_s": attack_s, "t_alarm_s": t_alarm,
        "keys_start": b0, "keys_at_attack": keys_at_attack, "keys_end": keys,
        "inflow_keys_total": inflow_total, "discarded_keys": discarded, "used_keys_total": used,
        "use_keys_per_s": use_rate, "inflow_keys_per_s_trace": inflow_rate_trace,
        "analytic_trace_rate_T_wyczerp_s": (b0 / (use_rate - inflow_rate_trace)
                                            if use_rate > inflow_rate_trace else None),
        "t_exhaust_s": t_exhaust, "t_exhaust_h": None if t_exhaust is None else t_exhaust / 3600,
        "t_exhaust_from_attack_s": None if (t_exhaust is None or attack_s is None) else t_exhaust - attack_s,
        "t_exhaust_from_alarm_s": None if (t_exhaust is None or t_alarm is None) else t_exhaust - t_alarm,
        "exhausted_before_attack": bool(t_exhaust is not None and attack_s is not None and t_exhaust < attack_s),
        "protected_volume_B": None if used_at_exhaust is None else used_at_exhaust * sc.V_B,
        "analytic_exhaust_from_attack_s": analytic_from_attack,
        "sim_minus_analytic_from_attack_s": (None if (analytic_from_attack is None or t_exhaust is None)
                                             else t_exhaust - analytic_from_attack),
        "zrodlo": "symulacja",
        "policy": policy,
        "eqrng_bps": eqrng_bps if hybrid else None,
        "eqrng_B_start": eqrng_b0 if hybrid else None,
        "eqrng_B_end": eqrng_bytes if hybrid else None,
        "epochs_hybrid": epochs_hybrid if hybrid else None,
        "epochs_pqc_fallback": epochs_fallback if hybrid else None,
        "epochs_unsatisfied": epochs_unsatisfied if hybrid else None,
        "t_fallback_s": t_fallback,
        "timeline": timeline,
    }


def compute_initial_stock(trace: list[tuple[float, int]], session_s: float = 5127.0, R_bps: float = 10e9,
                          V_B: int = 1024 ** 3) -> dict:
    """Keys that must already sit in the KMS at t = 0 so the link never waits for a distillation.

    Demand starts at t = 0 and repeats every dt = 8V/R. A delivery at t_end is credited only after
    DISTILLATION_RESULT. The Clavis log does not record a later KMS release delay, so none is applied.
    The controlling stock is max over the eight deliveries of demanded_before - floor(cum_bits/256),
    with bit remainders carried between cycles. The no-remainder variant is reported beside it.
    """
    if session_s <= 0 or R_bps <= 0 or V_B <= 0:
        raise ValueError("session_s, R_bps i V_B musza byc dodatnie")
    dt = 8.0 * V_B / R_bps
    n_req = math.floor(session_s / dt) + 1

    def demanded_before(t_end: float) -> int:
        if t_end <= 0:
            return 0
        # k such that k * dt < t_end, k = 0 .. n_req-1 (the request at t = 0 is included).
        limit = t_end * R_bps / (8.0 * V_B)
        return min(n_req, math.floor(limit - 1e-9) + 1)

    def build(share: float, accumulate: bool) -> tuple[list[dict], int, int]:
        cum_bits = 0.0
        produced = 0
        peak = 0
        rows = []
        for cycle, (t_end, bits) in enumerate(trace, start=1):
            keys_before = math.floor(cum_bits / KEY_SIZE_BITS) if accumulate else produced
            demanded = demanded_before(t_end)
            deficit = demanded - keys_before
            peak = max(peak, deficit)
            allocated = bits * share
            if accumulate:
                cum_bits += allocated
                keys_after = math.floor(cum_bits / KEY_SIZE_BITS)
            else:
                produced += math.floor(allocated / KEY_SIZE_BITS)
                keys_after = produced
            rows.append({
                "share_pct": int(round(share * 100)),
                "remainder_accumulation": accumulate,
                "cycle": cycle,
                "t_end_s": t_end,
                "secret_bits": bits,
                "allocated_bits": allocated,
                "demanded_before": demanded,
                "keys_before": keys_before,
                "deficit": deficit,
                "keys_after": keys_after,
            })
        final_keys = math.floor(cum_bits / KEY_SIZE_BITS) if accumulate else produced
        return rows, peak, final_keys - n_req

    shares = {}
    deliveries: list[dict] = []
    deliveries_without: list[dict] = []
    for pct, share in (("100", 1.0), ("50", 0.5)):
        rows, stock, saldo = build(share, True)
        rows_split, stock_split, saldo_split = build(share, False)
        shares[pct] = {
            "label": "Calosc (100%)" if pct == "100" else "Polowa (50%)",
            "share": share,
            "initial_stock": stock,
            "end_saldo": saldo,
            "without_remainder": {"initial_stock": stock_split, "end_saldo": saldo_split},
        }
        deliveries.extend(rows)
        deliveries_without.extend(rows_split)
    qkd_bps = QKD_EPOCH_B * R_bps / V_B
    mlkem_bps = EQRNG_EPOCH_B * R_bps / V_B
    result = {
        "zrodlo": "model",
        "session_s": session_s,
        "R_bps": R_bps,
        "V_B": V_B,
        "dt_epoch_s": dt,
        "N_req": n_req,
        "demand_start_s": 0.0,
        "qkd_demand_bps": qkd_bps,
        "mlkem_demand_bps": mlkem_bps,
        "assumption": "Material QKD jest dostepny w chwili destylacji (DISTILLATION_RESULT). "
                      "Dziennik Clavisa nie podaje opoznienia udostepnienia klucza w KMS.",
        "shares": shares,
        "deliveries": deliveries,
        "deliveries_without_remainder": deliveries_without,
    }
    log.info("  zapas poczatkowy N_req=%d dt=%.10f s | 100%%: %d / saldo %+d | 50%%: %d / saldo %+d",
             n_req, dt, shares["100"]["initial_stock"], shares["100"]["end_saldo"],
             shares["50"]["initial_stock"], shares["50"]["end_saldo"])
    return result


def hybrid_scenarios(eqrng_bps: float) -> list[Scenario]:
    """H2-HYB at the same four links as the main QKD set, both degradation policies."""
    points = (("1 Gb/s", 1e9, "1 GiB", GB), ("10 Gb/s", 1e10, "1 GiB", GB),
              ("1 Gb/s", 1e9, "64 MiB", 64 * MB), ("10 Gb/s", 1e10, "64 MiB", 64 * MB))
    out = []
    for policy in ("FAIL_CLOSED", "FALLBACK_PQC"):
        for link, rate, vlabel, vbytes in points:
            out.append(Scenario(f"H2-HYB {link}, {vlabel}, {policy}", rate, vbytes, group="h2_hyb",
                                policy=policy, eqrng_bps=eqrng_bps))
    return out


def scenarios(udzial_puli: float) -> list[Scenario]:
    main = [("1 Gb/s, 1 GiB", 1e9, GB), ("10 Gb/s, 1 GiB", 1e10, GB), ("1 Gb/s, 64 MiB", 1e9, 64 * MB),
            ("10 Gb/s, 64 MiB", 1e10, 64 * MB)]
    out = [Scenario(n, r, v) for n, r, v in main]
    out.append(Scenario("1 Gb/s, 64 MiB (bez ataku)", 1e9, 64 * MB, attack=False))
    out += [Scenario(f"{n} (udzial puli)", r, v, udzial=udzial_puli, group="udzial_puli") for n, r, v in main]
    out += [Scenario(f"{n} (obciazenie 30%)", r, v, load=0.3, group="obciazenie_30") for n, r, v in main]
    return out


def _grid_ref(budget: dict, sc: Scenario) -> dict:
    lab_r = {1e9: "1 Gb/s", 1e10: "10 Gb/s", 1e11: "100 Gb/s"}.get(sc.R_bps)
    lab_v = {64 * MB: "64 MiB", GB: "1 GiB"}.get(sc.V_B)
    return next((g for g in budget["grid"] if g["link"] == lab_r and g["period"] == lab_v), {})


def run_kms_dynamics(trace: list[tuple[float, int]], period_s: float, b0: int, stats: dict, eve: dict, budget: dict,
                     horizon_h: float, attack_h: float) -> dict:
    horizon_s, attack_s = horizon_h * 3600, attack_h * 3600
    rows, timeline = [], []
    from .pqc_kem import CAMPAIGN_RATES_BPS, POOL_BYTES
    eqrng_bps = CAMPAIGN_RATES_BPS["wall"]
    for sc in list(scenarios(stats["udzial_puli"])) + hybrid_scenarios(eqrng_bps):
        eq_b0 = float(POOL_BYTES) if sc.policy in ("FAIL_CLOSED", "FALLBACK_PQC") else 0.0
        r = simulate(trace, period_s, b0, sc, attack_s if sc.attack else None, horizon_s, eqrng_b0=eq_b0)
        g = _grid_ref(budget, sc)
        if sc.policy == "H2-QKD" and sc.load == 1.0 and sc.udzial == 1.0:
            r["analytic_5_8_T_wyczerp_s"] = g.get("T_wyczerp_s")
            r["analytic_5_8_T_wyczerp_bez_QKD_s"] = g.get("T_wyczerp_bez_QKD_s")
            r["analytic_5_8_nadaza"] = g.get("nadaza")
        timeline += r.pop("timeline")
        rows.append(r)
        log.info("  %-34s alarm %s  bufor przy ataku %s  wyczerpanie %s%s", sc.name,
                 "-" if r["t_alarm_s"] is None else f"{r['t_alarm_s'] / 3600:.2f} h",
                 "-" if r["keys_at_attack"] is None else f"{r['keys_at_attack']:6d}",
                 "brak w horyzoncie" if r["t_exhaust_s"] is None else f"{r['t_exhaust_s'] / 3600:.3f} h",
                 "" if r["t_exhaust_from_attack_s"] is None else
                 (" (PRZED atakiem)" if r["exhausted_before_attack"] else
                  f" ({r['t_exhaust_from_attack_s'] / 60:.1f} min po ataku; analitycznie "
                  f"{(r['analytic_exhaust_from_attack_s'] - attack_s) / 60:.1f} min)"))
        if sc.policy != "H2-QKD":
            log.info("    polityka %-12s  QKD %s kl.  fallback %s epok  EQRNG na koncu %.0f B",
                     sc.policy, f"{r['epochs_hybrid']}", f"{r['epochs_pqc_fallback']}", r["eqrng_B_end"])
    stock = compute_initial_stock(trace, period_s)
    return {
        "zrodlo": "symulacja", "assumptions": KMS_ASSUMPTIONS, "states": list(STATES),
        "horizon_h": horizon_h, "attack_h": attack_h, "attack_f": eve["summary"]["f_alarm"],
        "attack_P_wykrycia": 0.99, "trace_period_s": period_s, "keys_start": b0,
        "eqrng_inflow_bps": eqrng_bps, "initial_stock": stock,
        "scenarios": rows, "timeline": timeline,
    }


def exhaustion_check(trace: list[tuple[float, int]], period_s: float, b0: int, horizon_s: float = 6 * 3600) -> list[dict]:
    """Test 19: atak od t = 0 (brak doplywu) - symulacja vs T = B0 * 8 V / R."""
    out = []
    for name, r, v in (("10 Gb/s, 64 MiB", 1e10, 64 * MB), ("1 Gb/s, 64 MiB", 1e9, 64 * MB),
                       ("10 Gb/s, 1 GiB", 1e10, GB)):
        sim = simulate(trace, period_s, b0, Scenario(name, r, v), 0.0, horizon_s, record_every=10 ** 9)
        analytic = b0 * 8 * v / r
        out.append({"scenario": name, "sim_s": sim["t_exhaust_s"], "analytic_s": analytic,
                    "ok": sim["t_exhaust_s"] is not None and abs(sim["t_exhaust_s"] - analytic) <= DT_S})
    return out
