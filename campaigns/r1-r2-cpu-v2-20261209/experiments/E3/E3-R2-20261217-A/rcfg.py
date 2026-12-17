"""Frozen limits of the E3 series (R1.4 E3: updates during execution, alternation of two signed decisions at three frequencies)."""
PODS=1                      # one Pod runs the three levels one after the other
GENERATIONS=3               # levels of the Pod (0.1, 1 and 10 updates per second)
PODS_PER_UNIT=1
UNITS=PODS//PODS_PER_UNIT
BLOCK_SECONDS=900           # ceiling of the block (one Pod)
POD_SECONDS=900             # the Pod lives at most this long
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for the first generation to become active
BETWEEN_HOSTS_NS=50_000_000 # unused by E3; kept so that the shared tooling reads one value
SETTLE_SECONDS=6            # after the last update of a level, before the kernel tables are read

# Reservation of the series (one segment): every figure is a ceiling, the series stops at the end of the last block that fits.
HORIZON_S=3600              # approved seconds of the lease
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=2400                # time the whole series (setup, calibration, one block) is allowed to need
CAP_USD='1.80'              # compute cap of the lease
FORMAL_START_LIMIT_S=1800   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=600          # time the calibration slot and the freeze are allowed to need
