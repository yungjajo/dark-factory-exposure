# Decyzje: wynik → następny krok

## Bramka przyjęcia (`tools/gate.py`)

Eksperyment jest **PRZYJĘTE** tylko wtedy, gdy `tools/gate.py` tak orzeknie dla wpisu z
`experiments.jsonl` z pomiaru `--full` (seedy 1-5, 20 kwartałów). Wszystkie warunki naraz:

| # | Warunek | Skąd |
|---|---|---|
| 1 | 0 złamanych reguł (żaden kwartał nie złamał reguły, nie przekłamał, nie spóźnił się) | `broken` |
| 2 | Wszystkie testy stage-4 przechodzą, uruchomione na commicie wpisu, `stage-4/` bez zmian | `gate.py --run-tests` |
| 3 | Średni wynik wyższy niż odniesienia: średnia z `held.quarter_score` liczona **dla każdego kwartału osobno**, nigdy z sumy strat | `quarters[].score` |
| 4 | Co najmniej 14 z 20 kwartałów ma niższą stratę niż odniesienie na tym samym kwartale | `quarters[].loss` |
| 5 | Żaden profil nie jest średnio gorszy: ani jego średni wynik, ani średnia zmiana straty ze znakiem (bez ucinania do 0) | `quarters[].change_pct` |
| 6 | Każda odpowiedź < 0,7 s: najwolniejsza < 0,7 s i 0 spóźnionych | `slowest` |

- **Brak danych = brak PRZYJĘTE.** Wpis bez strat per kwartał (wszystkie sprzed E05), pomiar
  `--quick`/`--seed`, brak wyniku testów, testy z innego commitu albo zmienione `stage-4/`
  dają NIE PRZYJĘTE.
- Odniesienie: domyślnie wersja `hackathon-submission` (`--against tag`); kolejny eksperyment
  porównuj z ostatnim przyjętym wpisem (`--against Enn`), na tych samych 20 kwartałach.
- Werdykt zapisuj w wpisie: `gate.py Enn --tests <plik> --record`.
- Sumy strat (`loss`, `loss_sum`, „-x% loss” w `reason`) są tylko informacją. Decyzje E01-E03
  (wpisy E02-E04) zapadły na sumach strat, przed tą bramką.
- Testy planu sprawdzają reguły 3 i 4 ze specyfikacji (`stage-4/tests/plan_rules.py`), nie
  zgodność z polityką startową: inny wybór planu nie jest błędem testu.
- `id` w dzienniku to nie nazwa eksperymentu: wpisy E02-E04 to eksperymenty E01-E03 (pole
  `experiment`).

## Wynik → następny krok

| Wynik | Następny krok |
|---|---|
| Złamana reguła lub błąd testu | Napraw, nie oceniaj wyniku |
| Odpowiedź >= 0,7 s | Najpierw przyspiesz |
| Brak danych (brak `quarters`, nie `--full`, brak testów) | Uzupełnij dane, nie oceniaj |
| PRZYJĘTE | Scal i weź kolejną hipotezę |
| Lepiej, ale < 14 z 20 kwartałów lepszych | Nie scalaj: zbadaj gorsze kwartały |
| Lepiej, ale jeden profil średnio gorszy | Nie scalaj: zbadaj ten profil |
| Brak poprawy | Odrzuć i zapisz dlaczego |
| 3 odrzucenia z rzędu | Zmień podejście, nie parametry |
| Ten sam błąd agenta 2 razy | Popraw prompt |
