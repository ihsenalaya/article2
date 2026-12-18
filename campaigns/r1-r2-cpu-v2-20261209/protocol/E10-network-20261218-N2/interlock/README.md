# E10 network admission after N2

This is an offline correction following the [interrupted N2 pilot](../../../experiments/HCPU/E10-network-20261218-N2/README.md). Neither module was used during acquisition. The scope of the offline replay is the historical plan. The held pilot identifier must never be resubmitted.

Run `python -IB test_interlock.py` from this directory. The eight synthetic cases use temporary files and a simulated clock. The two modules match the private offline candidate byte for byte. The public fixtures include no Azure connection, field data or keys.

The admission checks consume two local supervisor states. They verify the reservation identities, time bounds, status receipts, freshness of both supervisors and the absence of a stop before and after a durable checkpoint. The private candidate emits a stop marker before retirement. The owner checks both supervisors across preflight, reservation and child launch. The child checks before creating a Pod, scheduling it, issuing the decision and releasing the model. A failed gate leaves a hold. A previously recorded positive observation cannot authorize a later stage. A signal received after a request has been transmitted cannot recall that request.

An expired queued request used to fail before the handler wrote its reply. The gateway could select the same expired request again. The corrected dequeue operation emits an explicit local error and lets the gateway inspect the next entry. This error cannot establish any VM state. The original 80 s transport bound, independent shutdown, target and cost limits still apply. The change does not prevent an Azure CLI timeout.

Private tests also cover 19 stop scenarios, ten controller loop cases and 14 Windows watcher cases with the N2 CPU start sequence. Five of the 14 legacy watcher fixtures fail on both the original and updated code because they assume an already running CPU without a corresponding start request. The adapted fixtures keep the same checks with a deallocated initial state and explicit CPU start request. Simulated tests do not establish hardware readiness.
