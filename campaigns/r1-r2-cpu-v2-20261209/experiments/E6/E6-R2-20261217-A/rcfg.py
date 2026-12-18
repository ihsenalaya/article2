"""Frozen limits of the E6 series (R1.4 E6: forbidden operations under the frozen policy of E5, five applications, one Pod each, a native phase then a policy phase)."""
PODS=5                      # one Pod per application, one block
GENERATIONS=1               # one signed decision per Pod
PODS_PER_UNIT=5
UNITS=PODS//PODS_PER_UNIT
BLOCK_SECONDS=1500          # ceiling of the block (five Pods)
POD_SECONDS=330           # the Pod lives at most this long
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for the first generation to become active
BETWEEN_HOSTS_NS=50_000_000 # unused by E3; kept so that the shared tooling reads one value
SETTLE_SECONDS=6            # after the last update of a level, before the kernel tables are read

# Reservation of the series (one segment): every figure is a ceiling, the series stops at the end of the last block that fits.
HORIZON_S=4500              # approved seconds of the lease
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=3300                # time the whole series (setup, calibration, one block) is allowed to need
CAP_USD='2.20'              # compute cap of the lease
FORMAL_START_LIMIT_S=1800   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=1100         # time the calibration slots and the freeze are allowed to need
