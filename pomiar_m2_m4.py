"""Powtarzanie pomiaru M2 i M4 do pierwszego przebiegu bez zaklocen.

Regula ustalona przed pomiarem: przyjmujemy PIERWSZY przebieg, w ktorym w kazdej serii M2
najwolniejsza z 5 prob jest najwyzej o 10% wolniejsza od najszybszej. Decyduje rozrzut, nie wartosc.
Przed M2 procesor jest rozgrzewany 20 s szyfrowaniem na osobnym losowym kluczu (w pelnym przebiegu
M2 tez rusza po obciazeniu, bo poprzedza je M1). Wszystkie proby trafiaja do proby_m2_m4.json.

    python pomiar_m2_m4.py
"""

import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "hybrid2_results" / "results.json"
LOG = ROOT / "hybrid2_results" / "proby_m2_m4.json"
LIMIT_PCT = 10.0
MAX_TRIES = 8
PAUSE_S = 20
WARMUP_S = 20


def on_battery() -> bool:
    if os.name != "nt":
        return False

    class Status(ctypes.Structure):
        _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("pct", ctypes.c_ubyte),
                    ("saver", ctypes.c_ubyte), ("left", ctypes.c_ulong), ("full", ctypes.c_ulong)]

    st = Status()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st))
    return st.ac == 0


def child() -> int:
    """Jeden pomiar: rozgrzewka, a potem niezmieniony run_hybrid2.py --only m2,m4."""
    sys.path.insert(0, str(ROOT))
    import hybrid2.benchmarks as bench
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import run_hybrid2

    measured = bench.bench_dataplane

    def warmed(*args, **kwargs):
        aead, data, seq = AESGCM(os.urandom(32)), os.urandom(16384), 0
        end = time.perf_counter() + WARMUP_S
        while time.perf_counter() < end:
            aead.encrypt(seq.to_bytes(12, "big"), data, None)
            seq += 1
        return measured(*args, **kwargs)

    bench.bench_dataplane = warmed
    sys.argv = ["run_hybrid2.py", "--only", "m2,m4"]
    return run_hybrid2.main() or 0


def main() -> int:
    if on_battery():
        print("STOP: laptop pracuje na baterii. Podlacz zasilacz i uruchom ponownie.")
        return 1
    tries = json.loads(LOG.read_text(encoding="utf-8")) if LOG.is_file() else []
    for i in range(1, MAX_TRIES + 1):
        print(f"\n=== Proba {i}/{MAX_TRIES}: {PAUSE_S} s przerwy, {WARMUP_S} s rozgrzewki, pomiar. "
              "Nie ruszaj laptopa. ===", flush=True)
        time.sleep(PAUSE_S)
        code = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--child"], cwd=ROOT,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                              encoding="utf-8", errors="replace",
                              env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        if code.returncode != 0:
            print(code.stderr[-3000:])
            print("STOP: blad pomiaru, skopiuj tekst powyzej.")
            return 1
        res = json.loads(RESULTS.read_text(encoding="utf-8"))
        rows = res["benchmarks"]["dataplane"]
        spread = {f"{r['kem']} / {r['rekey_label']}": 100 * (r["max_s"] / r["min_s"] - 1) for r in rows}
        bad = {k: round(v, 1) for k, v in spread.items() if v > LIMIT_PCT}
        tries.append({
            "czas": res["meta"]["partial_update"]["generated"], "limit_rozrzutu_pct": LIMIT_PCT,
            "przyjety": not bad, "powtorzenia_nonce": res["verification"]["nonce_audit"]["duplicates"],
            "dataplane": [{k: r[k] for k in ("kem", "rekey_label", "throughput_Gbps", "median_s", "min_s", "max_s")}
                          for r in rows],
            "smart_grid": [{k: r[k] for k in ("method", "median_us", "p99_us", "max_us")}
                           for r in res["benchmarks"]["smart_grid"]],
        })
        LOG.write_text(json.dumps(tries, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"Bez rotacji: {rows[0]['throughput_Gbps']:.2f} Gb/s, najwiekszy rozrzut: {max(spread.values()):.1f}%")
        if not bad:
            print("\nGOTOWE: przebieg przyjety, wyniki sa w results.json. Napisz 'gotowe'.")
            return 0
        print("Odrzucony, zaklocone serie:", ", ".join(f"{k} ({v}%)" for k, v in bad.items()))
    print(f"\nZaden z {MAX_TRIES} przebiegow nie spelnil limitu. Proby sa w {LOG.name}. Napisz, co wyszlo.")
    return 2


if __name__ == "__main__":
    sys.exit(child() if "--child" in sys.argv else main())
