"""Frozen limits of the V22 series (R2.4: 22 variants x 2 policies x 10 repetitions)."""
PODS=2                      # Pods of the series; each applies the six policies (file A/B, exec A/B, net A/B) one after the other
REPS=2                      # repetitions of one variant under one policy in one Pod (2 Pods x 2 = 4 per combination)
GENERATIONS=6               # policies (generations) applied one after the other on the same Pod
OPS_PER_POD=88              # 14 + 14 + 16 + 16 + 14 + 14 operations of the six generations
CONTROL_OPS=22              # native control of the Pod: the 22 variants once, before the first policy
PODS_PER_UNIT=1             # Pods of one block (the unit of resumption and publication): one Pod
UNITS=PODS//PODS_PER_UNIT
BLOCK_SECONDS=400           # ceiling of one block (one Pod, measured on the bench in the development session)
POD_SECONDS=360             # a Pod lives at most this long
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for a generation to become active after its decision is replaced
BETWEEN_HOSTS_NS=50_000_000 # unused by V22; kept so that the shared tooling reads one value

# Reservation of the series (one segment): every figure is a ceiling, the series stops at the end of the last block that fits.
HORIZON_S=5400              # approved seconds of the lease
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=3600                # time the whole series (setup, calibration, five blocks) is allowed to need
CAP_USD='2.50'              # compute cap of the lease
FORMAL_START_LIMIT_S=2400   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=900          # time the three calibration slots and the freeze are allowed to need
