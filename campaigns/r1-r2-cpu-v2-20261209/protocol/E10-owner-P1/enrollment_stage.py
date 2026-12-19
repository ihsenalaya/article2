"""Render the session-bound verifier before sealing a fresh controller."""
from owner import sha, check
from r214_stage import replace


def live(text):
    check(sha(text.encode()) == "efd155fb01cacdc20361e1d88300fcf816f7af92cc655803310fef0cca36a5cd",
          "unexpected attestation source")
    text = replace(text, "    result = assess(subset, pins=pins,",
                   """    from enrollment_roster import component_pins
    need(ctx["ID"] == pins["allocation"]["session"] and ctx["Node"] == pins["allocation"]["node"])
    selected = component_pins(subset, pins, pins["issuer_roster"], issued, now)
    result = assess(subset, pins=selected,""")
    text = replace(text, "    _validate_target(m, alloc, leaf, pins, baseline, ref)",
                   """    from session_enrollment import check_mapping
    check_mapping(pins, m, a.session)
    _validate_target(m, alloc, leaf, pins, baseline, ref)""")
    compile(text,"attestation_live.py","exec")
    return text
