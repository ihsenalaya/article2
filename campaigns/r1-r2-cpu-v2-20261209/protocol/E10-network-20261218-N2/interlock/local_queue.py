"""Prevent expired local RPCs from blocking the next instance-view request."""
import math


def expired(request, now):
    stamp = request.get("utc")
    if type(stamp) not in (int, float) or not math.isfinite(stamp):
        return True
    return not math.isfinite(now) or abs(now - stamp) >= 80


def dequeue(path, read, put, now):
    """Reply with a local failure only. The caller retains all operation checks."""
    body = read(path)
    if not expired(body, now()):
        return body
    put(path.with_suffix(".out"), dict(ok=False, error="expired locally, no provider result"))
    return None
