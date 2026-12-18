"""Frozen limits of the E78 series (R1.4 E7 and E8: cost of RuntimeGuard and comparison with Tetragon and KubeArmor on the common functions)."""
PERF_BLOCKS=4               # performance blocks (each runs the five configurations once over the five applications); fixed before the formal series by the time limit of the experiment, never increased after the data are seen
GENERATIONS=1               # one signed decision per Pod
BLOCK_SECONDS=1000          # ceiling of one unit (a pass of one configuration over the five applications, with the configuration switch)
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for a signed decision to become active
BETWEEN_HOSTS_NS=50_000_000 # unused here; kept so that the shared tooling reads one value
SETTLE_SECONDS=6
POD_SECONDS=330             # the Pod lives at most this long (the slot ends well before)
# Reservation of a lease: every figure is a ceiling; the series stops at the end of the last unit that fits.
HORIZON_S=18000             # approved seconds of the lease (5 h: one lease for the whole series)
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=4800                # time the setup, the calibration and the first unit are allowed to need
CAP_USD='5.00'              # compute cap of the lease
FORMAL_START_LIMIT_S=3900   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=2400         # time the calibration slots and the freeze are allowed to need
# Statistics fixed before the data exist
CI_LEVEL=0.95
