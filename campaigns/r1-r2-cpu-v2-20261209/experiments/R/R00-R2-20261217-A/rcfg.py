"""Frozen tolerances and limits of the R series."""
GRID_MS=500
SAMPLES=241
REVOKE_INDEX=120
LOCAL_NS=2_000_000          # user to kernel timestamps on one node (unchanged from S)
BETWEEN_HOSTS_NS=50_000_000 # bridge width between pilot and worker clocks (unchanged from S)
MIN_PRE_ALLOWED=100         # successful attempts required before the request for a baseline
BLOCK_SECONDS=2700          # measured duration of one block of twelve slots (set after the calibration)
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
