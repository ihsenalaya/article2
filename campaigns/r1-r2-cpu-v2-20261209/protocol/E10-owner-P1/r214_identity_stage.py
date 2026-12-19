"""Render fresh controller sources in memory before packaging or sealing them."""
import ast
from pathlib import Path
import re
from r214_identity import reference
from r214_stage import replace, require
from owner import digest, read


def render(commissioning, series, root, frozen):
    """Use the adapter's frozen commitment. Never accept pins supplied by the live guest."""
    info = read(root / "freeze.json")
    require(digest(info) == frozen, "owner freeze drift")
    expected = reference(root, info)
    # The private build embeds only the pinned UUID digest for the early SSH read.
    # No owner files, trust data or credentials are transferred to the guest.
    startup = replace(commissioning, '  try:prepare()', '''  try:
   from r214_identity import before_upload
   before_upload(sh, note, %r)
   prepare()''' % expected.uuid_sha256)
    require(startup.index('  note("tunnel")') < startup.index('   before_upload(sh, note,') <
            startup.index('   prepare()') < startup.index("  write('inspect',utc())") <
            startup.index("  note('closing')"), "unexpected deployment order")
    driver = replace(series, '    root,opa,tools,info=paths()\n    need(digest(read(root/"plan.json"))',
                     '''    root,opa,tools,info=paths()
    from r214_identity import CheckedSteps, reference
    enrolled = reference(root, info)
    need(FROZEN == %r, "unexpected owner freeze")
    need(digest(read(root/"plan.json"))''' % frozen)
    driver = replace(driver, '        prepare(c, a, owner, margin=margin,',
                     '        prepare(c, a, CheckedSteps(owner, c, enrolled), margin=margin,')
    require(driver.index('    enrolled = reference(') < driver.index('        owner.start_and_confirm()') <
            driver.index('        prepare(c, a, CheckedSteps(') < driver.index('            owner.stop_and_verify()'),
            "unexpected admission order")
    compile(startup, "commissioning_private.py", "exec")
    compile(driver, "series.py", "exec")
    return dict(commissioning=startup, series=driver)


def install(folder, series_name, root):
    """Apply once in a fresh private staging tree, before the controller manifest is built."""
    folder = Path(folder).resolve(strict=True)
    require(re.fullmatch(r"series_[a-z0-9_]+\.py", series_name), "unexpected series name")
    require(not any((d / "frozen.json").exists() for d in (folder, *folder.parents)),
            "sealed controller")
    launch = folder / "commissioning_private.py"
    series = folder / series_name
    adapter = folder / "p1_adapter.py"
    module = folder / "r214_identity.py"
    for path in (launch, series, adapter):
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1,
                "unexpected controller input")
    tree = ast.parse(adapter.read_text())
    pins = [node.value.value for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "FROZEN" for t in node.targets)
            and isinstance(node.value, ast.Constant)]
    require(len(pins) == 1, "missing or ambiguous owner freeze")
    updated = render(launch.read_text(), series.read_text(), root, pins[0])
    with module.open("xb") as f:
        f.write(Path(__file__).with_name(module.name).read_bytes())
    launch.write_text(updated["commissioning"])
    series.write_text(updated["series"])
