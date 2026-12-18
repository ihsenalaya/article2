"""Frozen limits of the B1 series (R2.10: event loss and the INCOMPLETE verdict of the signed report)."""
GENERATIONS=1               # one signed decision per Pod
BLOCK_SECONDS=1200          # ceiling of one unit (six slots of about two minutes, with the retries)
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=3              # a position whose slot is not evaluable is tried again, twice at most; a position still not evaluable is completed by a documented complement (never dropped)
CONFIRM_SECONDS=45          # time allowed for a signed decision to become active
BETWEEN_HOSTS_NS=50_000_000 # unused here; kept so that the shared tooling reads one value
SETTLE_SECONDS=6
POD_SECONDS=330             # the Pod lives at most this long (the slot ends well before)
# Reservation of a lease: every figure is a ceiling; the series stops at the end of the last unit that fits.
HORIZON_S=14400             # approved seconds of the lease (4 h: one lease for the whole series)
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=4800                # time the setup, the calibration and the first unit are allowed to need
CAP_USD='4.50'              # compute cap of the lease (4 h at 1.059 USD/h = 4.24 USD)
FORMAL_START_LIMIT_S=3900   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=2400         # time the calibration slots and the freeze are allowed to need
# Statistics fixed before the data exist
CI_LEVEL=0.95
