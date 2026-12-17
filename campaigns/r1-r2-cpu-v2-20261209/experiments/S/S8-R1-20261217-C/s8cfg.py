"""Frozen S8 tolerances. Each value is fixed before any formal start and quoted in the protocol."""
# Largest accepted width of the agent's activation interval (plan application window). Development series of 1, 10 and 50 Pods
# measured at most 0.68 ms, so the limit of the sequential campaign is kept for every concurrency level.
ACTIVATION_LIMIT_NS={1:2_000_000,10:2_000_000,50:2_000_000}
# A series with more non-evaluable or suspended starts than this share of its Pods is inconclusive, not usable.
MAX_NON_EVALUABLE_SHARE=0.20
# Sequential delay starts come in units of three (50, 250, 1000 ms in hashed order); series of Pods are started together.
SERIES_SIZES=(10,50)
# Seconds of reservation a unit may need, measured in development and rounded up. A unit starts only if this fits.
UNIT_SECONDS={'D':420,'C':900}
# A series that is not usable is repeated at most this many times, each with new slots and a new series name.
MAX_ATTEMPTS=2
