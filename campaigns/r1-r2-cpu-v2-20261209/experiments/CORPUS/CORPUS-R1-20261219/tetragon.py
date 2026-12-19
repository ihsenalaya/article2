"""Tetragon observability catalog. One reviewed event label per index anchor.

The codebook is bound to the reviewed Markdown and six policy blobs. The
documentation's display filters and output samples are not additional cases.
"""
from hashlib import sha256
import re


ENTRY_SHA256 = "29ff7f0ebe7bdd78ac2a854be2d4404d66854c2e1d24be4ae02ae3f7aa8eb594"
POLICY_SHA256 = {
    "bpf.yaml": "a6d85445f0da64ed879014f230df7c3a0e90ee8bca127706ea1417aebea34a90",
    "egress.yaml": "dd63b907463a35cf1b83d78f61c59d6daa5fe5e67f4db9f2d63d9fa9b839d29d",
    "library.yaml": "50a070b6577a635d866444df542b2dcbe3772f227da04f4352a77b522e875c7a",
    "modules.yaml": "18a5a298a173315bce08a951215c85f649ea693f13528c6a81c44ff316e10c03",
    "privileges/privileges-raise.yaml": "45ed6becbfe42fb6c3fdf4e0f46ba51bbd726762b60bd254ede83a8bf6d8652f",
    "sshd.yaml": "5c42fda0a008cd0ee68f4bf5cfdf0753e736367e545987c37a81da2c2a4c4d3c",
}

# Target, target path form, policy reference (None for built-in observation),
# and the justification for this individual case. A reference can be shared.
PRIV = "privileges/privileges-raise.yaml"
LABELS = {
    "tmp-execs": ("exec", "other", None,
                  "Program launch with a directory substring test that can match anywhere in the path."),
    "sudo": ("exec", "unspecified", None,
             "Program launch selected by a name fragment without a target path."),
    "privileges-suid": ("exec", "unspecified", None,
                        "Program launch selected by a user identity attribute."),
    "privileges-fscaps": ("exec", "unspecified", None,
                          "Program launch selected by a capability attribute."),
    "privileges-setuid": ("other", None, PRIV,
                          "The event changes a process identity without requiring a new program launch."),
    "privileges-userns": ("other", None, PRIV,
                          "The case targets namespace creation."),
    "privileges-capset": ("other", None, PRIV,
                          "The case targets updates to a process capability set."),
    "exec-fileless": ("exec", "unspecified", None,
                      "The event is a program launch selected by its backing type."),
    "exec-unlinked": ("exec", "unspecified", None,
                      "The event is execution selected by the state of the executable."),
    "ebpf": ("file", "prefix", "bpf.yaml",
             "The policy includes filesystem access selected by an explicit path prefix alongside subsystem events."),
    "kernel-module": ("file", "unspecified", "modules.yaml",
                      "The policy includes a file read for module loading without a path restriction."),
    "library": ("file", "unspecified", "library.yaml",
                "The event loads a shared library file and records its path without filtering on it."),
    "ssh-network": ("network", None, "sshd.yaml",
                    "Socket events are the target. The daemon selector narrows the process context."),
    "egress-connections": ("network", None, "egress.yaml",
                           "The target is an outbound network connection."),
}

INDEX_REF = re.compile(r'^\s*-\s+\[[^]\n]+\]\(\{\{<\s*ref\s+"#([\w-]+)"\s*>\}\}\)\s*$', re.M)
HEADING = re.compile(r"^## [^\n]+ \{#([\w-]+)\}[ \t]*$", re.M)
POLICY_REF = re.compile(r"main/examples/policylibrary/([\w/-]+\.yaml)\)")


def classify(data: bytes, read_blob):
    """Match the pinned index to its sections and check every linked policy."""
    if sha256(data).hexdigest() != ENTRY_SHA256:
        raise ValueError("Tetragon catalog differs from the reviewed snapshot")
    text = data.decode("utf-8")
    headings = list(HEADING.finditer(text))
    index = INDEX_REF.findall(text[:headings[0].start()]) if headings else []
    keys = [m.group(1) for m in headings]
    if len(set(keys)) != len(keys) or set(keys) != set(LABELS) or set(keys) != set(index):
        raise ValueError("Tetragon index, unique section anchors and reviewed labels must agree")

    seen = set()
    rows = []
    for pos, heading in enumerate(headings):
        anchor = heading.group(1)
        end = headings[pos+1].start() if pos+1 < len(headings) else len(text)
        section = text[heading.end():end]
        target, form, ref, reason = LABELS[anchor]
        refs = set(POLICY_REF.findall(section))
        if refs != ({ref} if ref else set()):
            raise ValueError("Policy reference mismatch for " + anchor)
        if ref and ref not in seen:
            raw = read_blob("examples/policylibrary/" + ref)
            if sha256(raw).hexdigest() != POLICY_SHA256[ref]:
                raise ValueError("Policy content mismatch for " + ref)
            seen.add(ref)
        rows.append(dict(key=anchor, line=text.count("\n", 0, heading.start())+1,
                         targets=[target], exec_forms=[form] if target == "exec" else [],
                         file_forms=[form] if target == "file" else [], reason=reason,
                         context=anchor == "ssh-network"))
    if seen != set(POLICY_SHA256):
        raise ValueError("Incomplete Tetragon policy inventory")
    return rows
