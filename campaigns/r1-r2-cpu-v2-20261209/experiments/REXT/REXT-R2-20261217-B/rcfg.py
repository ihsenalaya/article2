"""Frozen limits of the REXT series (revocation of a Pod that stays active, R2.2 cases 3 to 5)."""
TRIALS_PER_CASE=10          # fresh Pods per case (R2.2: ten executions per case)
SLOTS=30                    # 3 cases x 10
PODS_PER_UNIT=3             # one Pod of each case per block, in a seeded order
UNITS=SLOTS//PODS_PER_UNIT
POD_SECONDS=300             # a Pod lives at most this long
BLOCK_SECONDS=600           # ceiling of one block of three Pods
MAX_NON_EVALUABLE_SHARE=0.20
MAX_ATTEMPTS=2
CONFIRM_SECONDS=45          # time allowed for the decision to become active
REVOKE_WAIT_SECONDS=60      # time allowed, after the request, for the first refused new connection
CONFIRM_PROBES=10           # further probes, 100 ms apart, that must all be refused for the refusal to count as durable
RESTART_SECONDS=90          # time allowed for the container to come back after SIGTERM
REPORT_SECONDS=75          # time allowed, after the last operation, for a signed report that says revoked (the agent reports every 30 s)
READY_SECONDS=90           # time allowed for the container to start (the startup gate holds it until its policy is active)
PROBE_SECONDS=60            # time allowed for the restarted container to print its probe summary
BETWEEN_HOSTS_NS=50_000_000 # unused by REXT (no cross-host delay is reported); kept so that the shared tooling reads one value
OPS=0                       # unused (kept for the shared tooling)

# Reservation of the series (one segment): every figure is a ceiling, the series stops at the end of the last block that fits.
HORIZON_S=6000              # approved seconds of the lease (Amendment 1: 9000 before the first launch attempt, see the protocol)
EXIT_MARGIN_S=1200          # time kept at the end to stop and verify the machines
TOTAL_S=4800                # time the whole series (setup, calibration, ten blocks) is allowed to need (Amendment 1: 7200)
CAP_USD='3.00'              # compute cap of the lease
FORMAL_START_LIMIT_S=2700   # the first formal slot starts before this many seconds of the lease
PILOT_BUDGET_S=900          # time the three calibration slots and the freeze are allowed to need
