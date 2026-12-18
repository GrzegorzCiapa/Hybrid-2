"""Hybryda 2 (QKD Clavis II -> bufor KMS ETSI 014 -> TLS 1.3 PSK -> AES-256-GCM): pelny przebieg.

Uzycie:
    python run_hybrid2.py                 # pelne pomiary (N=1000, warmup=50, 256 MiB)
    python run_hybrid2.py --only m2,m4    # tylko wskazane benchmarki, reszta z results.json
    python run_hybrid2.py --quick         # szybki test dymny calego potoku
    python run_hybrid2.py --report-only   # odtworzenie CSV, LaTeX i wykresow z results.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CLAVIS_DIR = BASE_DIR.parent / "Clavis II QKD"


def setup_logging(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(fmt)
    file = logging.FileHandler(out_dir / "run.log", mode="w", encoding="utf-8")
    file.setLevel(logging.DEBUG)
    file.setFormatter(fmt)
    root.handlers[:] = [console, file]
    logging.getLogger("matplotlib").setLevel(logging.WARNING)
    logging.getLogger("PIL").setLevel(logging.WARNING)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir", type=Path, default=BASE_DIR / "Data")
    ap.add_argument("--h1-results", type=Path,
                    default=BASE_DIR.parent / "Hybryda 1" / "hybrid1_results" / "results.json")
    ap.add_argument("--out", type=Path, default=BASE_DIR / "hybrid2_results")
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--dataplane-mb", type=int, default=256)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--mc-pulses", type=int, default=4_000_000)
    ap.add_argument("--horizon-h", type=float, default=6.0)
    ap.add_argument("--attack-h", type=float, default=2.0)
    ap.add_argument("--hash", choices=("sha384", "sha256"), default="sha384",
                    help="skrot harmonogramu TLS (domyslnie SHA-384, L=48 B)")
    ap.add_argument("--kem", choices=("ML-KEM-768", "ML-KEM-1024", "both"), default="both",
                    help="KEM w rotacji warstwy danych M2")
    ap.add_argument("--eqrng-pool", type=Path, default=BASE_DIR / "Data" / "pool_5q.bin",
                    help="pula EQRNG Odry 5 (domyslnie Data/pool_5q.bin, 216384 B)")
    ap.add_argument("--quick", action="store_true",
                    help="szybki test dymny (N=30, 128 MiB, 1 powtorzenie, MC 4e5, rzadsza siatka f)")
    ap.add_argument("--no-pin", action="store_true", help="bez przypinania do rdzenia P")
    ap.add_argument("--only", type=str, default=None,
                    help="uruchom tylko wybrane benchmarki (np. m2,m4); pozostale wyniki wczytaj z results.json")
    ap.add_argument("--report-only", action="store_true",
                    help="bez pomiarow: odtworz CSV, LaTeX i wykresy z istniejacego results.json")
    args = ap.parse_args()
    if not args.out.is_absolute():
        args.out = BASE_DIR / args.out
    if not args.data_dir.is_absolute():
        args.data_dir = BASE_DIR / args.data_dir

    if args.report_only:
        from hybrid2.reporting import export_all

        results = json.loads((args.out / "results.json").read_text(encoding="utf-8"))
        logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(name)s: %(message)s")
        export_all(results, args.out)
        return 0

    only_set: set[str] | None = None
    if args.only is not None:
        only_set = {part.strip().lower() for part in args.only.split(",") if part.strip()}
        unknown = only_set - {"m1", "m2", "m3", "m4"}
        if not only_set or unknown:
            raise SystemExit(f"--only przyjmuje podzbior m1,m2,m3,m4 (podano: {args.only!r})")
        if not (args.out / "results.json").is_file():
            raise SystemExit(f"--only wymaga istniejacego {args.out / 'results.json'} do wczytania pozostalych sekcji")

    setup_logging(args.out)
    log = logging.getLogger("hybrid2")
    t_start = time.time()

    from hybrid2 import __version__
    from hybrid2.benchmarks import (BenchConfig, bench_dataplane, bench_otp, bench_session, bench_smart_grid, run_all)
    from hybrid2.clavis_log import analyze_clavis
    from hybrid2.h1_common import KB, MB, NonceAuditLog, SMART_GRID_RATE_HZ, pin_to_performance_core, write_json
    from hybrid2.eve_sim import run_eve
    from hybrid2.key_budget import key_budget
    from hybrid2.kms_dynamics import run_kms_dynamics
    from hybrid2.network_model import network_model
    from hybrid2.pqc_kem import EQRNGPool
    from hybrid2.qkd_kms import (IDS_FILE, KEY_FILE, KEY_SIZE_B, LOG_FILE, QKDBytePool, QKDLink, check_key_file,
                                 ensure_data)
    from hybrid2.reporting import build_assumptions, collect_environment, export_all, load_h1_reference
    from hybrid2.verification import control_report, verify_hybrid2

    pinning = {"pinned": False} if args.no_pin else pin_to_performance_core()

    log.info("=== Dane wejsciowe (%s) ===", args.data_dir)
    data_files = ensure_data(args.data_dir, CLAVIS_DIR if CLAVIS_DIR.exists() else None)
    check_key_file(args.data_dir / KEY_FILE)

    pool_path = args.eqrng_pool if args.eqrng_pool.is_absolute() else (BASE_DIR / args.eqrng_pool)
    if pool_path.name != "pool_5q.bin" or not pool_path.is_file():
        raise SystemExit(f"--eqrng-pool musi wskazywac istniejacy plik pool_5q.bin, jest: {pool_path}")
    kems = ("ML-KEM-768", "ML-KEM-1024") if args.kem == "both" else (args.kem,)
    if args.quick:
        cfg = BenchConfig(n=30, warmup=5, n_frames=300, n_frames_pqc=100, dataplane_bytes=128 * MB,
                          dataplane_reps=1, rekey_periods=(None, 64 * MB, 16 * MB, MB, 256 * KB),
                          hash_alg=args.hash, kems=kems)
    else:
        cfg = BenchConfig(n=args.n, warmup=args.warmup, dataplane_bytes=args.dataplane_mb * MB,
                          dataplane_reps=args.reps, hash_alg=args.hash, kems=kems)

    if only_set is not None:
        prev_path = args.out / "results.json"
        results = json.loads(prev_path.read_text(encoding="utf-8"))
        skr_device_bps = float(results["clavis"]["stats"]["SKR_urzadzenie_bps"])
        bench_link = QKDLink.from_data_dir(args.data_dir, "benchmark")
        otp_pool = QKDBytePool(bench_link.raw, "QKD-OTP")
        eq_pool = EQRNGPool(pool_path.parent)
        nonce_audit = NonceAuditLog()
        log.info("=== Tryb czesciowy --only %s (wczytano %s) ===", ",".join(sorted(only_set)), prev_path)
        log.info("=== Benchmarki (bufor KMS %d kluczy, pula OTP %d B, EQRNG %d B) ===",
                 bench_link.n_keys, otp_pool.size, eq_pool.size)
        bench = dict(results["benchmarks"])
        m2_pairs = m4_pairs = 0
        if "m1" in only_set:
            log.info("--- M1: handshake i rotacja (N=%d, warmup=%d, hash=%s) ---", cfg.n, cfg.warmup, cfg.hash_alg)
            session_row, elementary, handshakes, samples, chain_verify, chain_verify_us = bench_session(
                bench_link, eq_pool, cfg)
            bench.update({
                "session": session_row, "handshakes": handshakes, "elementary": elementary,
                "chain_verify": chain_verify, "chain_verify_us": chain_verify_us,
                "session_samples_us": (samples / 1e3).tolist(),
            })
        if "m2" in only_set:
            log.info("--- M2: warstwa danych (%d MiB, rekordy 16 KiB, reps=%d, kem=%s) ---",
                     cfg.dataplane_bytes // MB, cfg.dataplane_reps, ",".join(cfg.kems))
            r0 = nonce_audit.records
            bench["dataplane"] = bench_dataplane(bench_link, eq_pool, cfg, audit=nonce_audit)
            m2_pairs = nonce_audit.records - r0
        if "m3" in only_set:
            log.info("--- M3: OTP vs AES na buforach %d B i %d B ---", otp_pool.size, eq_pool.size)
            bench["otp"] = bench_otp(otp_pool, eq_pool, cfg)
        if "m4" in only_set:
            log.info("--- M4: Smart Grid (ramka 160 B, limit 3 ms, %d ramek/s) ---", SMART_GRID_RATE_HZ)
            r1 = nonce_audit.records
            bench["smart_grid"] = bench_smart_grid(bench_link, otp_pool, eq_pool, cfg, skr_device_bps,
                                                   audit=nonce_audit)
            m4_pairs = nonce_audit.records - r1

        def _reason_module(reason: str) -> str | None:
            if reason.startswith("benchmark M1 "):
                return "m1"
            if reason.startswith("benchmark M2 "):
                return "m2"
            if reason.startswith("benchmark OTP M3 "):
                return "m3"
            if reason.startswith("benchmark M4 "):
                return "m4"
            return None

        def _merge_pool(prev_block: dict | None, new_block: dict) -> dict:
            kept = {k: v for k, v in (prev_block or {}).get("reset_reasons", {}).items()
                    if _reason_module(k) not in only_set}
            merged_reasons = {**kept, **new_block["reset_reasons"]}
            out_block = dict(prev_block or new_block)
            out_block.update(new_block)
            out_block["reset_reasons"] = merged_reasons
            out_block["reset_count"] = sum(merged_reasons.values())
            out_block["partial_run"] = {
                "only": sorted(only_set),
                "reset_count": new_block["reset_count"],
                "reset_reasons": new_block["reset_reasons"],
            }
            return out_block

        bench["kms_link"] = _merge_pool(bench.get("kms_link"), bench_link.stats())
        bench["otp_pool"] = _merge_pool(bench.get("otp_pool"), otp_pool.stats())
        bench["eqrng_pool"] = _merge_pool(bench.get("eqrng_pool"), eq_pool.stats())
        audit_summary = {
            **nonce_audit.summary(),
            "scope": [m.upper() for m in ("m2", "m4") if m in only_set],
            "m2_pairs": m2_pairs,
            "m4_pairs": m4_pairs,
            "kms_resets": bench_link.reset_count,
            "kms_reset_reasons": bench_link.stats()["reset_reasons"],
            "eqrng_resets": eq_pool.reset_count,
            "eqrng_reset_reasons": eq_pool.stats()["reset_reasons"],
            "otp_resets": otp_pool.reset_count,
            "otp_reset_reasons": otp_pool.stats()["reset_reasons"],
        }
        bench["nonce_audit"] = audit_summary
        log.info("--- Audyt unikalnosci par (SHA-256(klucz), nonce) ---")
        log.info("  zakres %s: %d par (%d unikalnych), powtorzenia = %d (M2: %d, M4: %d)",
                 ",".join(audit_summary["scope"]), audit_summary["pairs_total"], audit_summary["unique_pairs"],
                 audit_summary["duplicates"], m2_pairs, m4_pairs)
        log.info("  odtworzenia pul w tym przebiegu: KMS %d %s; OTP QKD %d %s; EQRNG %d %s",
                 bench_link.reset_count, bench_link.stats()["reset_reasons"],
                 otp_pool.reset_count, otp_pool.stats()["reset_reasons"],
                 eq_pool.reset_count, eq_pool.stats()["reset_reasons"])
        if nonce_audit.duplicates != 0:
            raise SystemExit(f"nonce_audit: wykryto {nonce_audit.duplicates} powtorzen par (klucz, nonce)")

        results["benchmarks"] = bench
        results.setdefault("verification", {})["nonce_audit"] = audit_summary
        results.setdefault("meta", {})["partial_update"] = {
            "only": sorted(only_set),
            "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "runtime_s": round(time.time() - t_start, 1),
            "pinning": pinning,
            "cli": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
        }
        log.info("=== Kontrola z sekcja 5 ===")
        results["control_checks"] = control_report(results)
        write_json(results, prev_path)
        log.info("Zaktualizowano %s (tylko %s) w %.1f s. Uruchom --report-only, aby odswiezyc raporty.",
                 prev_path, ",".join(sorted(only_set)), time.time() - t_start)
        return 0

    log.info("=== Logi Clavis II (sesja z pracy) ===")
    clavis, session = analyze_clavis(args.data_dir, LOG_FILE, IDS_FILE, 8 * data_files[KEY_FILE]["bytes"])

    mc_pulses = 400_000 if args.quick else args.mc_pulses
    verification = verify_hybrid2(args.data_dir, clavis, mc_pulses, args.seed)
    if not verification["all_passed"]:
        failed = [f"{r['no']}. {r['test']}" for r in verification["checks"] if not r["ok"]]
        raise SystemExit(f"verify_hybrid2: niezaliczone testy ({', '.join(failed)}) - pomiary przerwane")

    bench_link = QKDLink.from_data_dir(args.data_dir, "benchmark")
    otp_pool = QKDBytePool(bench_link.raw, "QKD-OTP")
    eq_pool = EQRNGPool(pool_path.parent)
    nonce_audit = NonceAuditLog()
    log.info("=== Benchmarki (bufor KMS %d kluczy, pula OTP %d B, EQRNG %d B) ===",
             bench_link.n_keys, otp_pool.size, eq_pool.size)
    bench = run_all(bench_link, otp_pool, eq_pool, cfg, clavis["stats"]["SKR_urzadzenie_bps"], audit=nonce_audit)
    verification["nonce_audit"] = {
        **bench["nonce_audit"],
        "kms_resets": bench_link.reset_count,
        "kms_reset_reasons": bench_link.stats()["reset_reasons"],
        "eqrng_resets": eq_pool.reset_count,
        "eqrng_reset_reasons": eq_pool.stats()["reset_reasons"],
        "otp_resets": otp_pool.reset_count,
        "otp_reset_reasons": otp_pool.stats()["reset_reasons"],
    }
    log.info("  audyt nonce (M2+M4): %d par, powtorzenia = %d",
             nonce_audit.records, nonce_audit.duplicates)
    if nonce_audit.duplicates != 0:
        raise SystemExit(f"nonce_audit: wykryto {nonce_audit.duplicates} powtorzen par (klucz, nonce)")
    log.info("--- skrot M1 (mediana / p99 / max, us) ---")
    for row in bench["handshakes"]:
        log.info("  M1 %-16s %8.1f / %8.1f / %8.1f", row["suite"], row["median_us"], row["p99_us"], row["max_us"])
    for row in bench["elementary"]:
        log.info("  M1 %-16s %8.1f / %8.1f / %8.1f", row["suite"], row["median_us"], row["p99_us"], row["max_us"])
    for row in bench.get("chain_verify", []):
        log.info("  M1 2xVerify %-7s %8.1f / %8.1f / %8.1f", row["sig_alg"], row["median_us"], row["p99_us"],
                 row["max_us"])
    log.info("--- skrot M2 (64 MiB i 1 MiB) ---")
    for row in bench["dataplane"]:
        if row["rekey_period_B"] in (64 * MB, MB):
            log.info("  M2 %-20s %-12s %6.2f Gb/s  QKD %d B  EQRNG %d B  reset KMS %d EQRNG %d",
                     row["kem"], row["rekey_label"], row["throughput_Gbps"], row["qkd_key_B_used"],
                     row["eqrng_B_used"], row["kms_resets"], row["eqrng_resets"])
    log.info("--- skrot M3 ---")
    for row in bench["otp"]:
        log.info("  M3 %-62s %d B  %6.2f Gb/s  seq_end %s", row["cipher"], row["message_B"],
                 row["throughput_Gbps"], row["aes_seq_end"])
    log.info("--- skrot M4 (p99 / max, us) ---")
    for row in bench["smart_grid"]:
        log.info("  M4 %-68s p99 %8.2f  max %8.2f", row["method"], row["p99_us"], row["max_us"])
    log.info("  resety: KMS %d %s; OTP QKD %d %s; EQRNG %d %s",
             bench_link.reset_count, bench_link.stats()["reset_reasons"],
             otp_pool.reset_count, otp_pool.stats()["reset_reasons"],
             eq_pool.reset_count, eq_pool.stats()["reset_reasons"])
    by_suite = {row["suite"]: row for row in bench["handshakes"]}
    cpu_us = {suite: row["median_us"] for suite, row in by_suite.items()}
    cpu_us["H2"] = bench["session"]["median_us"]
    epochs_per_s = next(row["ops_per_s"] for row in bench["elementary"] if row["suite"] == "rekey_hybrid_L3")

    log.info("=== Wyniki Hybrydy 1 (porownanie) ===")
    h1 = load_h1_reference(args.h1_results)
    log.info("=== Model sieci (TTLB, goodput) ===")
    net = network_model(cpu_us, h1, args.hash, bench["chain_verify_us"])
    log.info("=== Budzet klucza QKD i nadazanie ===")
    budget = key_budget(clavis["stats"], h1, bench_link.n_keys, KEY_SIZE_B, epochs_per_s,
                        by_suite["H2-HYB-L3"]["handshakes_per_s"])
    ref = budget["integrated"]["reference_10g_1gib"]
    log.info("  referencja H2-HYB 10 Gb/s, 1 GiB: QKD %.2f bit/s, ML-KEM %.2f bit/s, gardlo 100%% %s, 50%% %s",
             ref["qkd_demand_bps"], ref["mlkem_demand_bps"], ref["bottleneck_100"], ref["bottleneck_50"])
    log.info("=== Podsluch Ewy (model + Monte Carlo, seed %d, %d impulsow / punkt) ===", args.seed, mc_pulses)
    eve = run_eve(clavis["stats"], args.seed, mc_pulses, args.quick)
    log.info("=== Dynamika bufora KMS (horyzont %.1f h, atak w %.1f h) ===", args.horizon_h, args.attack_h)
    kms_dyn = run_kms_dynamics(clavis["trace"], clavis["stats"]["session_time_s"], bench_link.n_keys,
                               clavis["stats"], eve, budget, args.horizon_h, args.attack_h)
    shares = kms_dyn["initial_stock"]["shares"]
    log.info("  zapas poczatkowy: 100%% %d / saldo %+d, 50%% %d / saldo %+d, N_req %d",
             shares["100"]["initial_stock"], shares["100"]["end_saldo"],
             shares["50"]["initial_stock"], shares["50"]["end_saldo"], kms_dyn["initial_stock"]["N_req"])

    results = {
        "meta": {
            "package": "hybrid2", "version": __version__,
            "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "runtime_s": None, "quick_mode": args.quick, "seed": args.seed,
            "cli": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
        },
        "environment": collect_environment(pinning),
        "data_files": data_files,
        "clavis": clavis,
        "verification": verification,
        "benchmarks": bench,
        "network": net,
        "key_budget": budget,
        "eve": eve,
        "kms_dynamics": kms_dyn,
        "h1_reference": h1,
    }
    results["assumptions"] = build_assumptions(results)
    results = {k: results[k] for k in ("meta", "environment", "assumptions")} | results
    log.info("=== Kontrola z sekcja 5 ===")
    results["control_checks"] = control_report(results)
    results["meta"]["runtime_s"] = round(time.time() - t_start, 1)
    log.info("=== Eksport (%s) ===", args.out)
    export_all(results, args.out)
    log.info("Gotowe w %.1f s. Resetow KMS: %d %s; OTP QKD: %d %s; EQRNG: %d %s",
             time.time() - t_start, bench_link.reset_count, bench_link.stats()["reset_reasons"],
             otp_pool.reset_count, otp_pool.stats()["reset_reasons"],
             eq_pool.reset_count, eq_pool.stats()["reset_reasons"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
