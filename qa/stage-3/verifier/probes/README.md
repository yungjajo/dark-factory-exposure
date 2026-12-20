Probes run against a service that already holds the max-volume state of `LOAD=1 python -m unittest test_load` (the load test leaves its state in the service).
Set EXPOSURE_BASE and fix the sys.path line at the top.
- valve_miss_inject.py: injects the spec's libz/api/worker example (new packages, one deployment each, low severity) into that fleet and asks for a plan with 1000 slots. Expected 3 upgrades; C2 returns 0 upgrades after 0.61 s (planner valve).
- valve_shortfall.py: carries out a plan and re-plans a week later; indicative only.
