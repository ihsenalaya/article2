"""Frozen limits of the E2 series (mixed permissions)."""
POLICIES=200                # policies of the series, from the seeded generator in e2model.py
OPS=50                      # operations per policy
PER_POD=10                  # policies (generations) applied one after the other on the same Pod (measured: 119 s per Pod of 10 policies)
PODS_PER_UNIT=5             # Pods of one block (the unit of resumption and publication)
UNITS=POLICIES//PER_POD//PODS_PER_UNIT
BLOCK_SECONDS=800           # ceiling of one block: five Pods at 119 s measured on the bench, plus publication and margin
POD_SECONDS=400             # a Pod lives at most this long (measured 119 s)
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for a generation to become active after its decision is replaced
BETWEEN_HOSTS_NS=50_000_000 # unused by E2 (no cross-host delay is reported); kept so that the shared tooling reads one value

# Reservation of the series (one segment): every figure is a ceiling, the series stops at the end of the last block that fits.
HORIZON_S=7200              # approved seconds of the lease: the author's limit of two hours for the whole series
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=5400                # time the whole series (setup, calibration, four blocks) is allowed to need (estimate 62 to 75 minutes)
CAP_USD='3.00'              # compute cap of the lease
FORMAL_START_LIMIT_S=2700   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=900          # time the three calibration slots and the freeze are allowed to need
