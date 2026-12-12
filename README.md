# Hybryda 2: QKD (ID Quantique Clavis II) + AES-256-GCM

**[Polski](#polski) | [English](#english)**

---

<a name="polski"></a>

# Wersja polska

Symulacja i pomiary hybrydowej architektury zabezpieczeń łączności krytycznej, która łączy **kwantową dystrybucję klucza** (rzeczywisty klucz z systemu ID Quantique Clavis II, protokół BB84, światłowód 6,632 km) z **szybkim szyfrowaniem symetrycznym AES-256-GCM** (Hybryda 2). Architektura nie używa algorytmów PQC. Projekt odpowiada na trzy pytania:

1. **Wydajność:** czy klucze QKD dostarczane w tempie ok. 400 bit/s wystarczą do ochrony łączy rzędu Gb/s, jeśli wymienia się je okresowo w AES-256-GCM?
2. **Granica fizyczna:** przy jakiej szybkości łącza i jakim okresie wymiany klucza QKD nadąża, a kiedy bufor kluczy się wyczerpuje?
3. **Bezpieczeństwo:** jak szybko kanał kwantowy wykrywa podsłuch (atak przechwyć-i-wyślij) i jak długo łącze działa na zapasie kluczy po wykryciu ataku?

Pomiary wydajności wykonano **tą samą metodą i na tym samym komputerze** co w projekcie referencyjnym Hybryda 1 (EQRNG z komputera kwantowego IQM Odra 5 + ML-KEM/ML-DSA + AES-256-GCM, bez kanału kwantowego), dzięki czemu wyniki obu architektur są bezpośrednio porównywalne.

## Najważniejsze wyniki

| Wielkość | Wynik | Pochodzenie |
|---|---|---|
| Nawiązanie sesji TLS 1.3 z kluczem QKD (mediana, 1 rdzeń) | **128,6 µs** (2,1× szybciej niż A2, 3,3× szybciej niż Hybryda 1 L3) | zmierzone |
| Pojedyncza wymiana klucza z bufora KMS (obie strony) | **28,2 µs** | zmierzone |
| AES-256-GCM bez wymiany klucza / z wymianą co 64 MB | **48,94 / 47,76 Gb/s** (spadek 2,4%) | zmierzone |
| AES-256-GCM z wymianą co 1 MB (Hybryda 1: 28,88 Gb/s) | **41,45 Gb/s** | zmierzone |
| Maksymalna szybkość łącza, przy której QKD nadąża (wymiana co 64 MB / co 1 GB) | **0,887 / 14,2 Gb/s** | model |
| Najmniejszy dopuszczalny okres wymiany klucza dla łącza 1 / 10 Gb/s | **72,1 / 721 MB** | model |
| Podsłuch wykrywany w jednym cyklu z prawdopodobieństwem 99% | od **1,64%** przechwyconych impulsów | symulacja |
| Koniec generacji klucza (model skalibrowany do Clavis II) | QBER **4,93%** (granica Shora-Preskilla 11%) | model |
| Praca na zapasie kluczy po wykryciu ataku (10 Gb/s, wymiana co 1 GB) | **112 min** | symulacja |

**Wniosek:** Hybryda 2 utrzymuje wysoką przepustowość łączy i wykrywa podsłuch, czego Hybryda 1 nie potrafi. Jej ograniczeniem jest tempo generacji klucza QKD. Przy 423 bit/s w pełni obciążone łącze 1 Gb/s wymaga wymiany klucza nie częściej niż co 72,1 MB, a łącze 10 Gb/s nie częściej niż co 721 MB.

## Architektura

```
 Clavis II (BB84, kanał kwantowy 6,632 km)
        │  4102 klucze × 256 bitów (Data/klucz_qkd_1M.bin)
        ▼
 KME-A ◄──── QKDLink ────► KME-B        bufor KMS w procesie, interfejs w stylu ETSI GS QKD 014
 (Alicja)   get_key /      (Bob)        każdy klucz wydawany raz, potem usuwany (fail-closed)
            get_key_with_key_ids
        │
        ▼
 TLS 1.3 z zewnętrznym PSK (tryb psk_ke, RFC 8446)
   HKDF-Extract(PSK) → binder → handshake secret → Finished → klucze ruchu
        │
        ▼
 AES-256-GCM, rekordy 16 KB, nonce = IV ⊕ seq
   wymiana klucza: kolejny klucz z bufora KMS co V bajtów danych
```

Klucz QKD pełni rolę zewnętrznego klucza współdzielonego (PSK). Sesja nie zawiera uzgadniania (EC)DHE, certyfikatów ani podpisów, więc w całości opiera się na kluczu z kanału kwantowego.

## Dane wejściowe (`Data/`)

| Plik | Zawartość |
|---|---|
| `klucz_qkd_1M.bin` | 131 264 B = 4102 klucze po 32 B (1 050 112 bitów) po korekcji Cascade i wzmocnieniu prywatności w Clavis II. SHA-256: `66256bfa57ea35631d6d928bf5219374ea43a21914d2ac32553064777d29d8d1` (sprawdzana przy każdym uruchomieniu). |
| `klucz_qkd_1M_ids.txt` | 4102 identyfikatory KeyID Clavisa, wiersz *i* odpowiada kluczowi *i* w pliku `.bin`. |
| `rawlogs_20261204_klucz` | Telemetria stacji Boba. Program wybiera z niej sesję z 4.12.2026 (8 cykli destylacji) i odczytuje QBER, bity przesiane i tajne, bity ujawnione przez Cascade, czasy etapów oraz SKR raportowany przez urządzenie. |

Dane pochodzą z repozytorium [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-), w którym opisano pomiar QKD i analizę klucza. Plik zawiera tylko klucze zarezerwowane po stronie Boba (naprzemienna rezerwacja KeyID). W symulacji obie strony używają tej samej kopii.

## Pliki w repozytorium

Repozytorium zawiera kod, dane wejściowe i komplet wyników pełnego przebiegu, więc wszystkie tabele i wykresy z tego opisu można sprawdzić bez ponownego uruchamiania programu.

```
├── README.md
├── run_hybrid2.py
├── .gitignore
├── .vscode/
├── Data/
├── hybrid2/
└── hybrid2_results/
```

| Plik | Rozmiar | Opis |
|---|---|---|
| `README.md` | 35 KB | ten opis (PL + EN) |
| `run_hybrid2.py` | 8 KB | punkt wejścia: argumenty CLI, kolejność etapów, logowanie, podsumowanie w konsoli |
| `.gitignore` | < 1 KB | pomija `__pycache__/`, `*.pyc` i wyniki trybu quick |
| `.vscode/launch.json` | 1 KB | konfiguracje uruchomienia: pełny przebieg, quick, `--report-only` |
| `.vscode/settings.json` | < 1 KB | interpreter Pythona dla VS Code |
| **Dane wejściowe** | | |
| `Data/klucz_qkd_1M.bin` | 128 KB | 4102 klucze QKD po 256 bitów z Clavis II |
| `Data/klucz_qkd_1M_ids.txt` | 72 KB | identyfikatory KeyID kluczy |
| `Data/rawlogs_20261204_klucz` | 359 KB | telemetria stacji Boba (QBER, Cascade, PA, SKR, czasy etapów) |
| **Kod (`hybrid2/`)** | | |
| `__init__.py` | < 1 KB | opis pakietu i wersja (1.0.0) |
| `h1_common.py` | 19 KB | funkcje pomiarowe, harmonogram kluczy TLS 1.3, ochrona rekordów, model TCP i formatowanie wykresów przeniesione bez zmian z Hybrydy 1 |
| `clavis_log.py` | 17 KB | parser telemetrii Clavis II, wybór sesji, statystyki cykli, ślad czasowy dopływu kluczy |
| `qkd_kms.py` | 13 KB | KME Alicji i Boba z interfejsem w stylu ETSI GS QKD 014 (`get_status`, `get_key`, `get_key_with_key_ids`), błędy z kodami HTTP, pula bajtów dla OTP |
| `session.py` | 9 KB | nawiązanie sesji TLS 1.3 z zewnętrznym PSK (binder, Finished, klucze ruchu) i wymiana klucza z bufora KMS |
| `verification.py` | 17 KB | 19 testów poprawności wykonywanych przed pomiarami |
| `benchmarks.py` | 14 KB | pomiary M1-M4: sesja, warstwa danych AES-256-GCM, OTP, Smart Grid |
| `network_model.py` | 8 KB | rozmiar nawiązania sesji PSK i model TCP (czas do ostatniego bajtu, efektywna przepustowość) |
| `key_budget.py` | 6 KB | dźwignia klucza, maksymalna szybkość łącza, siatka nadążania i czasy wyczerpania |
| `eve_sim.py` | 13 KB | model QBER i SKR przy podsłuchu, Monte Carlo BB84, prawdopodobieństwo wykrycia |
| `kms_dynamics.py` | 9 KB | symulacja poziomu bufora KMS w czasie z atakiem |
| `reporting.py` | 47 KB | zbieranie danych o środowisku, zapis JSON i CSV, tabele LaTeX, 5 wykresów |
| **Wyniki (`hybrid2_results/`)** | ok. 14 MB | wyniki pełnego przebiegu, opisane w sekcji [Pliki wynikowe](#pliki-wynikowe-hybrid2_results) |

## Jak to działa

Program `run_hybrid2.py` wykonuje kolejno następujące etapy.

1. **Kontrola danych.** Sprawdza sumę SHA-256 i rozmiar pliku klucza oraz spójność pliku KeyID.
2. **Parser logów Clavis II** (`clavis_log.py`). Odczytuje 8 cykli sesji i liczy QBER (średnia ważona 1,52%, zakres 1,43-1,61%), sprawność korekcji Cascade `f_EC = ujawnione / (n_sift · h(QBER)) ≈ 1,18`, udział bitów tajnych wśród przesianych (37,16%) oraz dwie wartości SKR. **SKR urządzenia** (423,1 bit/s) to średnia z wartości raportowanych po cyklach, a **SKR efektywny** (450,7 bit/s) to suma bitów tajnych podzielona przez czas sesji (85,5 min).
3. **Testy poprawności** (`verification.py`). Przed pomiarami wykonuje 19 testów, m.in. zgodność kluczy po obu stronach, odrzucenie ponownie pobranego, nieznanego lub błędnego klucza, zachowanie przy wyczerpaniu bufora, weryfikację bindera i komunikatów Finished, wykrycie zmiany jednego bitu szyfrogramu (`InvalidTag`), unikalność nonce, zgodność Monte Carlo z modelem i zgodność symulacji bufora ze wzorem analitycznym. Niezaliczony test przerywa program. **Wynik: 19/19.**
4. **Pomiary** (`benchmarks.py`). Metoda jest identyczna z Hybrydą 1: proces przypięty do rdzenia wydajnościowego, wyłączony GC w oknie pomiaru, `perf_counter_ns`, 50 iteracji rozgrzewkowych i 1000 pomiarowych.
   - **M1:** pełne nawiązanie sesji TLS 1.3 PSK z podziałem na fazy (KME, harmonogram kluczy, binder i Finished) oraz pojedyncza wymiana klucza.
   - **M2:** szyfrowanie AES-256-GCM strumienia 256 MB w rekordach 16 KB, mediana z 5 powtórzeń, przy wymianie klucza QKD co 64 MB, 16 MB, 1 MB, 256 KB i 64 KB.
   - **M3:** szyfr OTP (XOR 1:1) na całej puli QKD.
   - **M4:** ramka Smart Grid 160 B (limit 3 ms, 1000 ramek/s) w czterech wariantach: klucz sesji, klucz sesji po obu stronach, nowy klucz QKD na każdą ramkę oraz OTP na każdą ramkę.
5. **Model sieci** (`network_model.py`). Używa tego samego modelu TCP co Hybryda 1 (MSS 1460 B, początkowe okno 14 600 B, prawdopodobieństwo retransmisji `1 − (1 − p)^N`) z rozmiarem nawiązania sesji PSK (520 B, bez certyfikatów) i zmierzonym czasem CPU.
6. **Budżet klucza** (`key_budget.py`). Liczy dźwignię klucza `V / 32 B`, najkrótszy odstęp między kluczami `ΔT_min = 256 / SKR`, maksymalną przepustowość `R_max = SKR · 8V / 256`, najmniejszy okres wymiany dla danego łącza oraz czasy wyczerpania zapasu dla siatki łączy i okresów wymiany.
7. **Symulacja podsłuchu** (`eve_sim.py`).
   - Model analityczny `Q(f) = Q0 + (1 − 2Q0) · f / 4` dla ataku przechwyć-i-wyślij na ułamek `f` impulsów.
   - Monte Carlo protokołu BB84 na poziomie impulsów (4 mln impulsów na punkt, seed 2026).
   - Model szybkości generacji skalibrowany do pomiarów `r(Q) = 1 − (1 + f_EC) · h(Q) − δ` (δ = 0,381) oraz krzywa Shora-Preskilla `1 − 2h(Q)`.
   - Prawdopodobieństwo wykrycia w jednym cyklu przy progu alarmu `Q0 + 3σ` (1,74%).
8. **Dynamika bufora KMS** (`kms_dynamics.py`). Symulacja z krokiem 1 s i horyzontem 6 h. Dopływ kluczy odtwarza rzeczywisty przebieg 8 cykli Clavis II, zapas początkowy wynosi 4102 klucze, łącze jest obciążone w 100%, a atak zaczyna się po 2 h (alarm po zakończeniu trwającego cyklu).
9. **Raport** (`reporting.py`). Zapisuje `results.json`, pliki CSV, tabele LaTeX, wykresy PNG i `headline.json`. Każda liczba ma oznaczone pochodzenie: `zmierzone`, `model` albo `symulacja`.

## Wymagania i uruchomienie

- Python 3.14 (testowano na 3.14.9), `cryptography` 50.0.0 (OpenSSL z AES-NI), `numpy`, `scipy`, `matplotlib`
- liboqs **nie jest potrzebny**
- środowisko pomiarów: Windows 11, Intel Core Ultra 5 335 (ten sam laptop co dla Hybrydy 1)

```bash
pip install cryptography numpy scipy matplotlib

python run_hybrid2.py --quick --out hybrid2_results_quick   # szybki test (ok. kilka sekund)
python run_hybrid2.py                                       # pełny przebieg -> hybrid2_results/
python run_hybrid2.py --report-only                         # odtworzenie CSV, tabel i wykresów z results.json
```

| Flaga | Domyślnie | Znaczenie |
|---|---|---|
| `--data-dir` | `Data` | katalog z danymi Clavis II |
| `--h1-results` | `../Hybryda 1/hybrid1_results/results.json` | wyniki Hybrydy 1 do porównań (bez tego pliku program działa, a porównania oznacza jako brak danych) |
| `--out` | `hybrid2_results` | katalog wyników |
| `--n`, `--warmup` | 1000, 50 | iteracje pomiarowe i rozgrzewkowe |
| `--dataplane-mb`, `--reps` | 256, 5 | rozmiar strumienia i liczba powtórzeń warstwy danych |
| `--seed` | 2026 | seed symulacji |
| `--mc-pulses` | 4 000 000 | impulsy Monte Carlo na punkt |
| `--horizon-h`, `--attack-h` | 6, 2 | horyzont symulacji bufora i chwila ataku |
| `--quick` | – | tryb szybki (krótsze pomiary, mniej impulsów) |
| `--no-pin` | – | bez przypinania procesu do rdzenia wydajnościowego |
| `--report-only` | – | tylko eksport z istniejącego `results.json` |

W VS Code dostępne są konfiguracje „Hybryda 2 – pełny”, „Hybryda 2 – quick” i „Hybryda 2 – raport”. Pomiary uruchamiaj przez Ctrl+F5, bez debuggera. Warunki pełnego przebiegu: zasilacz, plan zasilania „Najwyższa wydajność”, zamknięte przeglądarki, wstrzymana synchronizacja chmury. Pierwszy pełny przebieg odrzucono z powodu obciążenia systemu w tle (AES bez wymiany klucza odbiegał o ponad 5% od Hybrydy 1). W przebiegu zamieszczonym w repozytorium różnica wynosi 0,2%.

## Wyniki

### Nawiązanie sesji

| Parametr | Hybryda 2 (QKD) | Hybryda 1 L3 / L5 | A2 (ECDH P-256 + ECDSA) |
|---|---|---|---|
| Czas nawiązania sesji (mediana) | 128,6 µs (p99 220 µs) | 426 / 561 µs | 265 µs |
| Rozmiar nawiązania sesji | 520 B | 5,9 / 8,0 KB | 0,7 KB |
| Efektywna przepustowość, 100 MB na łączu 1 Gb/s | 958,2 Mb/s | – | 958,1 Mb/s |

### Szyfrowanie AES-256-GCM z wymianą klucza (strumień 256 MB, 1 rdzeń)

| Okres wymiany | Hybryda 2 (klucz QKD) | Hybryda 1 L3 / L5 (ML-KEM) |
|---|---|---|
| bez wymiany | 48,94 Gb/s | 49,03 Gb/s |
| co 64 MB | 47,76 Gb/s | 47,11 / 47,22 Gb/s |
| co 16 MB | 48,15 Gb/s | 44,67 / 45,19 Gb/s |
| co 1 MB | 41,45 Gb/s | 28,88 / 24,34 Gb/s |
| co 256 KB | 29,40 Gb/s | – |
| co 64 KB | 13,09 Gb/s | – |
| OTP (XOR 1:1) | 22,98 Gb/s | 22,02 Gb/s |

Różnice przy wymianie co 64 MB i 16 MB mieszczą się w rozrzucie pomiaru, bo trzy wymiany po 28,2 µs to ok. 0,1 ms na strumień trwający ok. 45 ms. Spadki przy krótszych okresach odpowiadają zmierzonemu kosztowi wymiany.

![Przepustowość AES-256-GCM i Smart Grid](hybrid2_results/fig1_h2_dataplane_smartgrid.png)

**Smart Grid (ramka 160 B, limit 3 ms):** klucz sesji 0,90 µs (szyfrowanie) i 1,90 µs (obie strony), bez zużycia klucza QKD. Nowy klucz QKD na każdą ramkę (29,3 µs) mieści się w limicie czasu, ale przy 1000 ramek/s wymaga 256 kbit/s, czyli 605 razy więcej niż daje Clavis II, a zapas kluczy wyczerpuje się w 4,1 s. OTP na każdą ramkę wymaga 3025 razy więcej klucza niż SKR.

### Budżet klucza i nadążanie QKD

| Okres wymiany V | Dźwignia klucza | Wolumen z 4102 kluczy | R_max (SKR 423,1 bit/s) |
|---|---|---|---|
| 64 MB | 2 097 152 : 1 | 256 GB | 0,887 Gb/s |
| 1 GB | 33 554 432 : 1 | 4,01 TB | 14,2 Gb/s |
| OTP | 1 : 1 | 128,2 KB | 423 bit/s |

Nowy klucz pojawia się średnio co 0,605 s niezależnie od szybkości łącza. Hybryda 1 chroni z jednej 5-kubitowej puli Odry 5 do 2,18 TB.

![Dźwignia klucza i maksymalna szybkość łącza](hybrid2_results/fig4_h2_dzwignia_nadazanie.png)

### Wykrywanie podsłuchu

| Wielkość | Wartość |
|---|---|
| QBER bez ataku (średnia ważona 8 cykli) / odchylenie między cyklami | 1,52% / 0,073 p.p. |
| Próg alarmu `Q0 + 3σ` | 1,74% |
| Przechwycenie wykrywane w jednym cyklu z prawdopodobieństwem 99% | f ≥ 1,64% |
| Maksymalne opóźnienie wykrycia (odstęp między cyklami) | 11,1 min |
| Koniec generacji klucza, model skalibrowany | QBER 4,93% (f = 14,1%) |
| Granica Shora-Preskilla | QBER 11% (f = 39,1%) |
| QBER przy przechwyceniu wszystkich impulsów | 25,8% |

![Podsłuch Ewy](hybrid2_results/fig2_h2_ewa.png)

### Bufor KMS po wykryciu ataku (atak po 2 h, łącze obciążone w 100%)

| Łącze, okres wymiany | Klucze w chwili ataku | Wyczerpanie bufora |
|---|---|---|
| 1 Gb/s, co 1 GB | 15 386 | brak w horyzoncie 6 h |
| 10 Gb/s, co 1 GB | 7 844 | 112 min po ataku |
| 1 Gb/s, co 64 MB | 2 815 | 25 min po ataku (bufor malał już bez ataku) |
| 10 Gb/s, co 64 MB | 0 | po 3,7 min od startu, niezależnie od ataku |

![Bufor KMS w czasie](hybrid2_results/fig3_h2_bufor_kms.png)

## Pliki wynikowe (`hybrid2_results/`)

| Plik | Zawartość |
|---|---|
| `results.json` | komplet wyników: środowisko, założenia, dane Clavis, testy, pomiary, model sieci, budżet, Ewa, bufor, odniesienia do Hybrydy 1 |
| `headline.json` | 43 najważniejsze liczby z jednostką i pochodzeniem |
| `verification.csv` | 19 testów poprawności z wynikiem |
| `control_checks.csv` | porównanie z wartościami kontrolnymi policzonymi przed implementacją |
| `clavis_session_cycles.csv` | parametry 8 cykli destylacji Clavis II |
| `benchmark_cpu_session.csv` | M1: nawiązanie sesji i wymiana klucza |
| `benchmark_dataplane_rekeying.csv` | M2: przepustowość AES-256-GCM przy wymianie klucza |
| `benchmark_otp.csv` | M3: szyfr OTP |
| `benchmark_smart_grid.csv` | M4: ramka Smart Grid |
| `network_goodput_ttlb.csv` | model sieci dla Hybrydy 2 oraz A2, D1, D2 z Hybrydy 1 |
| `key_budget_qkd.csv`, `key_sustainability_grid.csv` | budżet klucza i siatka łącze × okres wymiany |
| `eve_qber_skr.csv`, `eve_mc.csv` | podsłuch Ewy: model, Monte Carlo, SKR, wykrywalność |
| `kms_scenarios.csv`, `kms_buffer_timeline.csv` | scenariusze bufora i przebieg czasowy (co 10 s) |
| `tables_latex.tex` | 7 tabel `tab:h2_*` w formacie `booktabs` |
| `fig1`-`fig5_*.png` | wykresy (warstwa danych i Smart Grid, Ewa, bufor, dźwignia klucza, czas sesji) |
| `run.log` | pełny log przebiegu |

## Ograniczenia

1. Klucz QKD pochodzi z rzeczywistego pomiaru, ale tylko po stronie Boba. Obie strony symulacji używają tej samej kopii.
2. Węzły KME działają w jednym procesie, bez opóźnień sieciowych i mTLS interfejsu ETSI GS QKD 014.
3. Symulacja obejmuje wyłącznie atak przechwyć-i-wyślij. Nie modeluje ataku PNS na impulsy wielofotonowe (Clavis II nie używa stanów pułapkowych), ataków na detektory ani na kanał klasyczny.
4. Model szybkości generacji jest skalibrowany do 8 cykli w wąskim zakresie QBER (1,4-1,6%), więc dla wyższych QBER jest przybliżeniem.
5. Przepustowości sieci pochodzą z modelu analitycznego (jak w Hybrydzie 1) ze zmierzonymi czasami CPU.
6. Pomiary CPU wykonano na jednym rdzeniu laptopa (Windows 11, Python + OpenSSL przez `cryptography`).

## Powiązane repozytorium

- [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-): pomiar QKD BB84 na ID Quantique Clavis II i analiza kryptograficzna klucza (źródło danych tego projektu)

Autor: Grzegorz Ciapa, 2026.

---

<a name="english"></a>

# English version

Simulation and measurements of a hybrid security architecture for critical communications that combines **quantum key distribution** (a real key from an ID Quantique Clavis II system, BB84 protocol, 6.632 km fibre) with **fast symmetric AES-256-GCM encryption** (Hybrid 2). The architecture uses no PQC algorithms. The project answers three questions:

1. **Performance:** are QKD keys delivered at about 400 bit/s enough to protect Gb/s links if they are rotated periodically in AES-256-GCM?
2. **Physical limit:** at what link speed and rekeying period can QKD keep up, and when does the key buffer run out?
3. **Security:** how quickly does the quantum channel detect eavesdropping (intercept-resend attack), and how long can the link run on its key reserve after an attack is detected?

Performance was measured **with the same method and on the same computer** as the reference project Hybrid 1 (EQRNG from the IQM Odra 5 quantum computer + ML-KEM/ML-DSA + AES-256-GCM, no quantum channel), so the results of both architectures are directly comparable.

## Key results

| Quantity | Result | Source |
|---|---|---|
| TLS 1.3 session setup with a QKD key (median, 1 core) | **128.6 µs** (2.1× faster than A2, 3.3× faster than Hybrid 1 L3) | measured |
| Single rekey from the KMS buffer (both sides) | **28.2 µs** | measured |
| AES-256-GCM without rekeying / rekeying every 64 MB | **48.94 / 47.76 Gb/s** (2.4% drop) | measured |
| AES-256-GCM rekeying every 1 MB (Hybrid 1: 28.88 Gb/s) | **41.45 Gb/s** | measured |
| Maximum link speed QKD can keep up with (rekey every 64 MB / 1 GB) | **0.887 / 14.2 Gb/s** | model |
| Shortest allowed rekeying period for a 1 / 10 Gb/s link | **72.1 / 721 MB** | model |
| Eavesdropping detected in one cycle with 99% probability | from **1.64%** of pulses intercepted | simulation |
| Key generation stops (model calibrated to Clavis II) | QBER **4.93%** (Shor-Preskill bound 11%) | model |
| Operation on key reserve after attack detection (10 Gb/s, rekey every 1 GB) | **112 min** | simulation |

**Conclusion:** Hybrid 2 maintains high link throughput and detects eavesdropping, which Hybrid 1 cannot do. Its limitation is the QKD key generation rate. At 423 bit/s a fully loaded 1 Gb/s link must rekey no more often than every 72.1 MB, and a 10 Gb/s link no more often than every 721 MB.

## Architecture

```
 Clavis II (BB84, 6.632 km quantum channel)
        │  4102 keys × 256 bits (Data/klucz_qkd_1M.bin)
        ▼
 KME-A ◄──── QKDLink ────► KME-B        in-process KMS buffer, ETSI GS QKD 014-style interface
 (Alice)    get_key /      (Bob)        each key delivered once, then deleted (fail-closed)
            get_key_with_key_ids
        │
        ▼
 TLS 1.3 with external PSK (psk_ke mode, RFC 8446)
   HKDF-Extract(PSK) → binder → handshake secret → Finished → traffic keys
        │
        ▼
 AES-256-GCM, 16 KB records, nonce = IV ⊕ seq
   rekeying: next key from the KMS buffer every V bytes of data
```

The QKD key acts as an external pre-shared key (PSK). The session has no (EC)DHE key agreement, certificates or signatures, so it relies entirely on the key from the quantum channel.

## Input data (`Data/`)

| File | Contents |
|---|---|
| `klucz_qkd_1M.bin` | 131,264 B = 4102 keys of 32 B (1,050,112 bits) after Cascade error correction and privacy amplification in Clavis II. SHA-256: `66256bfa57ea35631d6d928bf5219374ea43a21914d2ac32553064777d29d8d1` (checked on every run). |
| `klucz_qkd_1M_ids.txt` | 4102 Clavis KeyIDs, line *i* corresponds to key *i* in the `.bin` file. |
| `rawlogs_20261204_klucz` | Bob's station telemetry. The program selects the 4 Dec 2026 session (8 distillation cycles) and reads QBER, sifted and secret bits, bits disclosed by Cascade, stage timings and the device-reported SKR. |

The data come from the [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-) repository, which documents the QKD measurement and key analysis. The file contains only keys reserved on Bob's side (alternating KeyID reservation). Both sides of the simulation use the same copy.

## Files in the repository

The repository contains the code, input data and the complete results of the full run, so every table and figure in this description can be checked without running the program again.

```
├── README.md
├── run_hybrid2.py
├── .gitignore
├── .vscode/
├── Data/
├── hybrid2/
└── hybrid2_results/
```

| File | Size | Description |
|---|---|---|
| `README.md` | 35 KB | this description (PL + EN) |
| `run_hybrid2.py` | 8 KB | entry point: CLI arguments, stage order, logging, console summary |
| `.gitignore` | < 1 KB | excludes `__pycache__/`, `*.pyc` and quick-mode results |
| `.vscode/launch.json` | 1 KB | run configurations: full run, quick, `--report-only` |
| `.vscode/settings.json` | < 1 KB | Python interpreter for VS Code |
| **Input data** | | |
| `Data/klucz_qkd_1M.bin` | 128 KB | 4102 QKD keys of 256 bits from Clavis II |
| `Data/klucz_qkd_1M_ids.txt` | 72 KB | KeyIDs of the keys |
| `Data/rawlogs_20261204_klucz` | 359 KB | Bob's station telemetry (QBER, Cascade, PA, SKR, stage timings) |
| **Code (`hybrid2/`)** | | |
| `__init__.py` | < 1 KB | package description and version (1.0.0) |
| `h1_common.py` | 19 KB | measurement helpers, TLS 1.3 key schedule, record protection, TCP model and plot formatting copied unchanged from Hybrid 1 |
| `clavis_log.py` | 17 KB | Clavis II telemetry parser, session selection, cycle statistics, key inflow time trace |
| `qkd_kms.py` | 13 KB | Alice's and Bob's KMEs with an ETSI GS QKD 014-style interface (`get_status`, `get_key`, `get_key_with_key_ids`), errors with HTTP codes, byte pool for OTP |
| `session.py` | 9 KB | TLS 1.3 session setup with external PSK (binder, Finished, traffic keys) and rekeying from the KMS buffer |
| `verification.py` | 17 KB | 19 correctness tests run before measurements |
| `benchmarks.py` | 14 KB | measurements M1-M4: session, AES-256-GCM data plane, OTP, Smart Grid |
| `network_model.py` | 8 KB | PSK session setup size and TCP model (time to last byte, effective throughput) |
| `key_budget.py` | 6 KB | key leverage, maximum link speed, sustainability grid and exhaustion times |
| `eve_sim.py` | 13 KB | QBER and SKR model under eavesdropping, BB84 Monte Carlo, detection probability |
| `kms_dynamics.py` | 9 KB | KMS buffer level over time with an attack |
| `reporting.py` | 47 KB | environment collection, JSON and CSV output, LaTeX tables, 5 figures |
| **Results (`hybrid2_results/`)** | approx. 14 MB | full-run results, described in [Output files](#output-files-hybrid2_results) |

## How it works

`run_hybrid2.py` runs the following stages in order.

1. **Data check.** Verifies the SHA-256 and size of the key file and the consistency of the KeyID file.
2. **Clavis II log parser** (`clavis_log.py`). Reads the 8 session cycles and computes QBER (weighted mean 1.52%, range 1.43-1.61%), Cascade efficiency `f_EC = disclosed / (n_sift · h(QBER)) ≈ 1.18`, the fraction of sifted bits turned into secret bits (37.16%) and two SKR values. **Device SKR** (423.1 bit/s) is the mean of the values reported after each cycle, and **effective SKR** (450.7 bit/s) is the total secret bits divided by the session time (85.5 min).
3. **Correctness tests** (`verification.py`). Runs 19 tests before measuring, including identical keys on both sides, rejection of a reused, unknown or wrong-size key, behaviour on buffer exhaustion, binder and Finished verification, detection of a single flipped ciphertext bit (`InvalidTag`), nonce uniqueness, Monte Carlo agreement with the model, and agreement of the buffer simulation with the analytic formula. Any failed test stops the program. **Result: 19/19.**
4. **Measurements** (`benchmarks.py`). The method is identical to Hybrid 1: process pinned to a performance core, GC disabled during the timed window, `perf_counter_ns`, 50 warm-up and 1000 measured iterations.
   - **M1:** full TLS 1.3 PSK session setup broken down into phases (KME, key schedule, binder and Finished) plus a single rekey.
   - **M2:** AES-256-GCM encryption of a 256 MB stream in 16 KB records, median of 5 repetitions, with QKD rekeying every 64 MB, 16 MB, 1 MB, 256 KB and 64 KB.
   - **M3:** OTP cipher (1:1 XOR) over the whole QKD pool.
   - **M4:** 160 B Smart Grid frame (3 ms limit, 1000 frames/s) in four variants: session key, session key on both sides, new QKD key per frame and OTP per frame.
5. **Network model** (`network_model.py`). Uses the same TCP model as Hybrid 1 (MSS 1460 B, initial window 14,600 B, retransmission probability `1 − (1 − p)^N`) with the PSK session setup size (520 B, no certificates) and the measured CPU time.
6. **Key budget** (`key_budget.py`). Computes key leverage `V / 32 B`, the minimum interval between keys `ΔT_min = 256 / SKR`, the maximum throughput `R_max = SKR · 8V / 256`, the shortest rekeying period for a given link, and reserve exhaustion times for a grid of link speeds and rekeying periods.
7. **Eavesdropping simulation** (`eve_sim.py`).
   - Analytic model `Q(f) = Q0 + (1 − 2Q0) · f / 4` for an intercept-resend attack on a fraction `f` of pulses.
   - Pulse-level BB84 Monte Carlo (4 million pulses per point, seed 2026).
   - Key rate model calibrated to the measurements `r(Q) = 1 − (1 + f_EC) · h(Q) − δ` (δ = 0.381) and the Shor-Preskill curve `1 − 2h(Q)`.
   - Single-cycle detection probability with alarm threshold `Q0 + 3σ` (1.74%).
8. **KMS buffer dynamics** (`kms_dynamics.py`). Simulation with a 1 s step and 6 h horizon. Key inflow replays the real trace of the 8 Clavis II cycles, the initial reserve is 4102 keys, the link is 100% loaded and the attack starts after 2 h (alarm at the end of the cycle in progress).
9. **Report** (`reporting.py`). Writes `results.json`, CSV files, LaTeX tables, PNG figures and `headline.json`. Every number is tagged with its source: `zmierzone` (measured), `model` or `symulacja` (simulation).

## Requirements and usage

- Python 3.14 (tested with 3.14.9), `cryptography` 50.0.0 (OpenSSL with AES-NI), `numpy`, `scipy`, `matplotlib`
- liboqs is **not required**
- measurement environment: Windows 11, Intel Core Ultra 5 335 (the same laptop as for Hybrid 1)

```bash
pip install cryptography numpy scipy matplotlib

python run_hybrid2.py --quick --out hybrid2_results_quick   # quick test (a few seconds)
python run_hybrid2.py                                       # full run -> hybrid2_results/
python run_hybrid2.py --report-only                         # rebuild CSV, tables and figures from results.json
```

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | `Data` | Clavis II data directory |
| `--h1-results` | `../Hybryda 1/hybrid1_results/results.json` | Hybrid 1 results for comparison (the program runs without it and marks comparisons as missing) |
| `--out` | `hybrid2_results` | output directory |
| `--n`, `--warmup` | 1000, 50 | measured and warm-up iterations |
| `--dataplane-mb`, `--reps` | 256, 5 | data-plane stream size and number of repetitions |
| `--seed` | 2026 | simulation seed |
| `--mc-pulses` | 4,000,000 | Monte Carlo pulses per point |
| `--horizon-h`, `--attack-h` | 6, 2 | buffer simulation horizon and attack time |
| `--quick` | – | quick mode (shorter measurements, fewer pulses) |
| `--no-pin` | – | do not pin the process to a performance core |
| `--report-only` | – | export only, from an existing `results.json` |

VS Code configurations "Hybryda 2 – pełny" (full), "Hybryda 2 – quick" and "Hybryda 2 – raport" (report) are included. Run measurements with Ctrl+F5, without the debugger. Full-run conditions: on mains power, "Best performance" power plan, browsers closed, cloud sync paused. The first full run was discarded because of background load (AES without rekeying differed from Hybrid 1 by more than 5%). In the run included in this repository the difference is 0.2%.

## Results

### Session setup

| Parameter | Hybrid 2 (QKD) | Hybrid 1 L3 / L5 | A2 (ECDH P-256 + ECDSA) |
|---|---|---|---|
| Session setup time (median) | 128.6 µs (p99 220 µs) | 426 / 561 µs | 265 µs |
| Session setup size | 520 B | 5.9 / 8.0 KB | 0.7 KB |
| Effective throughput, 100 MB over 1 Gb/s | 958.2 Mb/s | – | 958.1 Mb/s |

### AES-256-GCM with rekeying (256 MB stream, 1 core)

| Rekeying period | Hybrid 2 (QKD key) | Hybrid 1 L3 / L5 (ML-KEM) |
|---|---|---|
| no rekeying | 48.94 Gb/s | 49.03 Gb/s |
| every 64 MB | 47.76 Gb/s | 47.11 / 47.22 Gb/s |
| every 16 MB | 48.15 Gb/s | 44.67 / 45.19 Gb/s |
| every 1 MB | 41.45 Gb/s | 28.88 / 24.34 Gb/s |
| every 256 KB | 29.40 Gb/s | – |
| every 64 KB | 13.09 Gb/s | – |
| OTP (1:1 XOR) | 22.98 Gb/s | 22.02 Gb/s |

Differences at 64 MB and 16 MB are within measurement spread, because three rekeys of 28.2 µs take about 0.1 ms of a stream lasting about 45 ms. The drops at shorter periods match the measured rekeying cost.

![AES-256-GCM throughput and Smart Grid](hybrid2_results/fig1_h2_dataplane_smartgrid.png)

**Smart Grid (160 B frame, 3 ms limit):** session key 0.90 µs (encryption) and 1.90 µs (both sides), with no QKD key consumed. A new QKD key per frame (29.3 µs) meets the time limit, but at 1000 frames/s it needs 256 kbit/s, which is 605 times what Clavis II delivers, and the key reserve runs out in 4.1 s. OTP per frame needs 3025 times more key than the SKR.

### Key budget and QKD sustainability

| Rekeying period V | Key leverage | Volume from 4102 keys | R_max (SKR 423.1 bit/s) |
|---|---|---|---|
| 64 MB | 2,097,152 : 1 | 256 GB | 0.887 Gb/s |
| 1 GB | 33,554,432 : 1 | 4.01 TB | 14.2 Gb/s |
| OTP | 1 : 1 | 128.2 KB | 423 bit/s |

A new key arrives on average every 0.605 s regardless of link speed. Hybrid 1 protects up to 2.18 TB with one 5-qubit Odra 5 pool.

![Key leverage and maximum link speed](hybrid2_results/fig4_h2_dzwignia_nadazanie.png)

### Eavesdropping detection

| Quantity | Value |
|---|---|
| QBER without attack (weighted mean of 8 cycles) / spread between cycles | 1.52% / 0.073 p.p. |
| Alarm threshold `Q0 + 3σ` | 1.74% |
| Interception detected in one cycle with 99% probability | f ≥ 1.64% |
| Maximum detection delay (interval between cycles) | 11.1 min |
| Key generation stops, calibrated model | QBER 4.93% (f = 14.1%) |
| Shor-Preskill bound | QBER 11% (f = 39.1%) |
| QBER with all pulses intercepted | 25.8% |

![Eavesdropper Eve](hybrid2_results/fig2_h2_ewa.png)

### KMS buffer after attack detection (attack after 2 h, link 100% loaded)

| Link, rekeying period | Keys at attack time | Buffer exhaustion |
|---|---|---|
| 1 Gb/s, every 1 GB | 15,386 | none within the 6 h horizon |
| 10 Gb/s, every 1 GB | 7,844 | 112 min after the attack |
| 1 Gb/s, every 64 MB | 2,815 | 25 min after the attack (buffer was already shrinking without the attack) |
| 10 Gb/s, every 64 MB | 0 | after 3.7 min from start, regardless of the attack |

![KMS buffer over time](hybrid2_results/fig3_h2_bufor_kms.png)

## Output files (`hybrid2_results/`)

| File | Contents |
|---|---|
| `results.json` | all results: environment, assumptions, Clavis data, tests, measurements, network model, budget, Eve, buffer, Hybrid 1 references |
| `headline.json` | 43 key numbers with units and source |
| `verification.csv` | 19 correctness tests with outcomes |
| `control_checks.csv` | comparison with control values computed before implementation |
| `clavis_session_cycles.csv` | parameters of the 8 Clavis II distillation cycles |
| `benchmark_cpu_session.csv` | M1: session setup and rekeying |
| `benchmark_dataplane_rekeying.csv` | M2: AES-256-GCM throughput with rekeying |
| `benchmark_otp.csv` | M3: OTP cipher |
| `benchmark_smart_grid.csv` | M4: Smart Grid frame |
| `network_goodput_ttlb.csv` | network model for Hybrid 2 and A2, D1, D2 from Hybrid 1 |
| `key_budget_qkd.csv`, `key_sustainability_grid.csv` | key budget and link × rekeying-period grid |
| `eve_qber_skr.csv`, `eve_mc.csv` | eavesdropper Eve: model, Monte Carlo, SKR, detectability |
| `kms_scenarios.csv`, `kms_buffer_timeline.csv` | buffer scenarios and time series (every 10 s) |
| `tables_latex.tex` | 7 `tab:h2_*` tables in `booktabs` format |
| `fig1`-`fig5_*.png` | figures (data plane and Smart Grid, Eve, buffer, key leverage, session time) |
| `run.log` | full run log |

## Limitations

1. The QKD key comes from a real measurement, but only from Bob's side. Both sides of the simulation use the same copy.
2. The KMEs run in one process, without the network latency and mTLS of the ETSI GS QKD 014 interface.
3. The simulation covers only the intercept-resend attack. It does not model the PNS attack on multi-photon pulses (Clavis II uses no decoy states), detector attacks or attacks on the classical channel.
4. The key rate model is calibrated to 8 cycles in a narrow QBER range (1.4-1.6%), so it is an approximation at higher QBER.
5. Network throughputs come from an analytic model (as in Hybrid 1) with measured CPU times.
6. CPU measurements were taken on a single laptop core (Windows 11, Python + OpenSSL via `cryptography`).

## Related repository

- [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-): BB84 QKD measurement on ID Quantique Clavis II and cryptographic key analysis (data source for this project)

Author: Grzegorz Ciapa, 2026.
