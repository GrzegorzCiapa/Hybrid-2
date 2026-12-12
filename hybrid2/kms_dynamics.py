"""Poziom bufora KMS w czasie: doplyw z rzeczywistego sladu cykli Clavisa, zuzycie przez lacze z wymiana klucza
co V bajtow, atak Ewy wykrywany po cyklu destylacji (fail-closed: klucze z cykli z alarmem odrzucane)."""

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
          "BUFOR PUSTY: przelaczenie na PQC (Hybryda 1) lub wstrzymanie")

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
             horizon_s: float, max_key_count: int | None = None, record_every: int = RECORD_EVERY_S) -> dict:
    events = inflow_events(trace, period_s, horizon_s, sc.udzial)
    t_alarm = None
    if attack_s is not None:
        after = [t for t, _ in events if t >= attack_s]
        t_alarm = after[0] if after else None
    bytes_per_step = sc.R_bps * sc.load * DT_S / 8
    keys, acc = b0, 0.0
    used = inflow_total = discarded = 0
    keys_at_attack = None
    t_exhaust = None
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
            acc += bytes_per_step
            need = int(acc // sc.V_B)
            acc -= need * sc.V_B
            served = min(need, keys)
            keys -= served
            used += served
            if t_exhaust is None and keys == 0 and need > 0:
                t_exhaust = t
                used_at_exhaust = used
        alarm = t_alarm is not None and t >= t_alarm
        state = STATES[2] if (keys == 0 and t_exhaust is not None) else (STATES[1] if alarm else STATES[0])
        if step % record_every == 0:
            timeline.append({"scenario": sc.name, "t_s": t, "t_h": t / 3600, "keys": keys, "state": state,
                             "inflow_keys_total": inflow_total, "used_keys_total": used})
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
        "timeline": timeline,
    }


def scenarios(udzial_puli: float) -> list[Scenario]:
    main = [("1 Gb/s, 1 GB", 1e9, GB), ("10 Gb/s, 1 GB", 1e10, GB), ("1 Gb/s, 64 MB", 1e9, 64 * MB),
            ("10 Gb/s, 64 MB", 1e10, 64 * MB)]
    out = [Scenario(n, r, v) for n, r, v in main]
    out.append(Scenario("1 Gb/s, 64 MB (bez ataku)", 1e9, 64 * MB, attack=False))
    out += [Scenario(f"{n} (udzial puli)", r, v, udzial=udzial_puli, group="udzial_puli") for n, r, v in main]
    out += [Scenario(f"{n} (obciazenie 30%)", r, v, load=0.3, group="obciazenie_30") for n, r, v in main]
    return out


def _grid_ref(budget: dict, sc: Scenario) -> dict:
    lab_r = {1e9: "1 Gb/s", 1e10: "10 Gb/s", 1e11: "100 Gb/s"}.get(sc.R_bps)
    lab_v = {64 * MB: "64 MB", GB: "1 GB"}.get(sc.V_B)
    return next((g for g in budget["grid"] if g["link"] == lab_r and g["period"] == lab_v), {})


def run_kms_dynamics(trace: list[tuple[float, int]], period_s: float, b0: int, stats: dict, eve: dict, budget: dict,
                     horizon_h: float, attack_h: float) -> dict:
    horizon_s, attack_s = horizon_h * 3600, attack_h * 3600
    rows, timeline = [], []
    for sc in scenarios(stats["udzial_puli"]):
        r = simulate(trace, period_s, b0, sc, attack_s if sc.attack else None, horizon_s)
        g = _grid_ref(budget, sc)
        if sc.load == 1.0 and sc.udzial == 1.0:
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
    return {
        "zrodlo": "symulacja", "assumptions": KMS_ASSUMPTIONS, "states": list(STATES),
        "horizon_h": horizon_h, "attack_h": attack_h, "attack_f": eve["summary"]["f_alarm"],
        "attack_P_wykrycia": 0.99, "trace_period_s": period_s, "keys_start": b0,
        "scenarios": rows, "timeline": timeline,
    }


def exhaustion_check(trace: list[tuple[float, int]], period_s: float, b0: int, horizon_s: float = 6 * 3600) -> list[dict]:
    """Test 19: atak od t = 0 (brak doplywu) - symulacja vs T = B0 * 8 V / R."""
    out = []
    for name, r, v in (("10 Gb/s, 64 MB", 1e10, 64 * MB), ("1 Gb/s, 64 MB", 1e9, 64 * MB), ("10 Gb/s, 1 GB", 1e10, GB)):
        sim = simulate(trace, period_s, b0, Scenario(name, r, v), 0.0, horizon_s, record_every=10 ** 9)
        analytic = b0 * 8 * v / r
        out.append({"scenario": name, "sim_s": sim["t_exhaust_s"], "analytic_s": analytic,
                    "ok": sim["t_exhaust_s"] is not None and abs(sim["t_exhaust_s"] - analytic) <= DT_S})
    return out
