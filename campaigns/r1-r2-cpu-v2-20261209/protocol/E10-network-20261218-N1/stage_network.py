"""Build-time edits for the network variant only. No acquisition entry point."""
from hashlib import sha256
import textwrap

CONTINUATION = "36cbb46defdacb4dc807e8f274d1ad442dc5de82298b519614fedaed640f89d4"


def stage(source):
    if sha256(source.encode()).hexdigest() != CONTINUATION:
        raise ValueError("unreviewed D1 continuation")
    guard = "    g,ch,broker=cycle.live,cycle.channel,cycle.broker\n"
    if source.count(guard) != 1:
        raise ValueError("unexpected dispatch")
    source = source.replace(guard, guard +
        '    need(ch.variant=="violation", "network-only continuation")\n'
        '    from kbs import observer as _note\n')
    a = source.index('    q,reply,box=broker.release("guard",4,ch)\n')
    b = source.index('    save("close",ch.close())\n', a)
    call, ack = source[a:b].split("\n", 1)
    # No extra write between release and receipt. Preserve partial observations
    # on release or delivery errors. Never retry a consumed transaction.
    block = ('    marks = []\n    try:\n'
             '        with _note.capture() as marks:\n'
             + textwrap.indent(call, "        ") + "\n"
             + textwrap.indent(ack, "    ") +
             '    finally:\n'
             '        original_error = sys.exc_info()[1]\n'
             '        try:\n'
             '            save("decision-observations-04", marks)\n'
             '        except Exception as write_error:\n'
             '            if original_error is None:\n'
             '                raise\n'
             '            raise original_error from write_error\n')
    source = source[:a] + block + source[b:]
    # The receipt is authoritative even when it contradicts the hypothesis.
    source = source.replace('decryptions_after_three=0)',
        'decryptions_after_three=(int(receipt["decrypted"]) '
        'if type(receipt.get("decrypted")) is bool else None))')
    compile(source, "network-continuation.py", "exec")
    return source
