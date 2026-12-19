"""Descriptive coding of the pinned Falco stable catalog for R1.4 E1.

One row per named rule. Source line numbers refer to the first line of the
YAML item, including the macro or list items cited in the review notes.
The label table is a manual reading of positive targets. It is not a general
Falco parser. Rule names are represented by SHA-256 of their UTF-8 bytes.
"""
from collections import Counter
import hashlib
import re

import yaml


ENTRY_SHA256 = "30a1a60263ab97650c851011468da03b17fc0096a7cfa3b6686eba5de73b865b"

# Manual review of the positive event alternatives. The source keys below
# identify each event declaration, including those in a shared macro.
# A boolean filter referring to a process is not itself a process launch.
EVENTS = {
    42: "file", 45: "file", 52: "file", 85: "exec", 88: "file", 91: "file",
    94: "other", 97: "other", 840: "network", 1013: "network",
    1114: "other", 1137: "other", 1222: "network",
}

# Rule line -> positive event declaration lines, target path forms, rationale.
# No target class is inferred from rule names, descriptions, tags or output.
LABELS = {
    318: ((45, 52), ("prefix", "glob", "other"),
          "File open alternatives. Prefix, wildcard and substring tests on target paths (101, 309, 312, 318)."),
    341: ((45,), ("exact", "prefix"),
          "File open. Literal files and containing directories (207, 213). Process names are context."),
    397: ((45,), ("exact", "prefix"),
          "File open. Literal files and containing directories (207, 213). Exclusions are outside the target."),
    577: ((85,), ("unspecified",),
          "Program launch. Process names and ancestry give no executable path."),
    702: ((85,), ("unspecified",),
          "Program launch. Parent and process names give no executable path."),
    726: ((85,), ("unspecified",),
          "Program launch. Name and terminal context give no executable path."),
    840: ((840,), (),
          "Connection event. The program running at the time is context."),
    859: ((85,), ("unspecified",),
          "Program launch. Arguments describe a command and do not establish another event class."),
    902: ((85,), ("unspecified",),
          "Program launch in both command alternatives. Arguments are outside the target path."),
    947: ((42,), ("prefix",),
          "File open. A containing directory selects a path prefix (922, 928). A basename adds no full path."),
    973: ((85,), ("unspecified",),
          "Program launch selected by process name (967). No executable path."),
    986: ((88,), ("exact",),
          "Filesystem link creation. Literal target membership (207, 210) matches the path itself, including directory names."),
    998: ((91,), ("exact",),
          "Filesystem link creation. A literal list selects complete source paths (207)."),
    1013: ((1013,), (),
           "Socket creation. An excluded program name does not add a launch target."),
    1042: ((97,), (),
           "Descriptor duplication. Socket type is a filter, with no socket creation or communication event."),
    1063: ((94,), (),
           "Kernel module operation. No program launch or separate filesystem event."),
    1077: ((85,), ("unspecified",),
           "Program launch selected by name and identity, with no executable path."),
    1090: ((42,), ("other",),
           "File open. A suffix test is a nonliteral path test and has no explicit wildcard."),
    1123: ((1114,), (),
           "Process tracing operation. A running process is context for this event."),
    1137: ((1137,), (),
           "Process tracing operation with a request filter. No program launch."),
    1158: ((85,), ("unspecified",),
           "Program launch in both alternatives. A command operand does not select the executable path."),
    1172: ((85,), ("prefix",),
           "Program launch with a direct executable prefix. Argument and working directory tests add no path form."),
    1198: ((85,), ("unspecified",),
           "Program launch with an executable origin attribute. No positive path selector."),
    1237: ((1222,), (),
           "Connection and message alternatives are network events. The process path is context."),
    1266: ((85,), ("unspecified",),
           "Program launch with a memory origin attribute. Excluded process values add no target path."),
}


def classify(data: bytes, read_blob):
    """Classify the single pinned stable file. All its references are local."""
    if hashlib.sha256(data).hexdigest() != ENTRY_SHA256:
        raise ValueError("Falco entry differs from the reviewed snapshot")
    records = yaml.safe_load(data)
    marks = yaml.compose(data, Loader=yaml.SafeLoader).value
    entries = [(node.start_mark.line + 1, record)
               for node, record in zip(marks, records, strict=True)]
    macros = {obj["macro"]: (line, obj["condition"]) for line, obj in entries if "macro" in obj}
    rules = [(line, obj) for line, obj in entries if "rule" in obj]
    excluded = Counter(next(iter(obj)) for _, obj in entries if "rule" not in obj)
    if excluded != {"list": 49, "macro": 88, "required_engine_version": 1,
                    "required_plugin_versions": 1} or len(macros) != 88:
        raise ValueError("Falco supporting declaration inventory")
    if len(rules) != len(LABELS) or {i for i, _ in rules} != set(LABELS):
        raise ValueError("Unreviewed or missing rule")
    seen = set()
    rows = []
    for line, rule in rules:
        name = rule["rule"]
        if not name or name in seen:
            raise ValueError("Missing or repeated stable rule name")
        seen.add(name)
        enabled = rule.get("enabled", True)
        if type(enabled) is not bool:
            raise ValueError("Invalid activation state")
        refs, forms, note = LABELS[line]
        # Verify the manually selected event declaration is present in this
        # rule or in a macro directly referenced by this rule at this pin.
        tokens = set(re.findall(r"\b\w+\b", rule["condition"]))
        sources = {i: condition for macro, (i, condition) in macros.items() if macro in tokens}
        sources[line] = rule["condition"]
        if any("evt.type" not in sources.get(i, "") for i in refs):
            raise ValueError(f"Unresolved event declaration for rule at {line}")
        targets = sorted({EVENTS[i] for i in refs})
        if bool(forms) != bool({"exec", "file"}.intersection(targets)):
            raise ValueError(f"Unexpected path annotation at {line}")
        rows.append(dict(key=hashlib.sha256(name.encode("utf-8")).hexdigest(),
                         line=line, targets=targets, enabled=enabled,
                         exec_forms=list(forms) if "exec" in targets else [],
                         file_forms=list(forms) if "file" in targets else [],
                         reason=note + " Event source " + ", ".join(map(str, refs)) + "."))
    return rows
