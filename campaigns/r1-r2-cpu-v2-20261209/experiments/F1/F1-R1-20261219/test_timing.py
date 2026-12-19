"""Synthetic timing tests and optional replay of archived F4 clock records."""
from collections import Counter
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

import clocks_legacy
import timing as clock
import replay_private_clocks

S = 10**9
PBOOT = "955e507b-923a-43e4-8dcc-e22831ee6fa5"
WBOOT = "cc254acc-e5ca-43bd-bd93-52c51d2e630c"
OFFSET = -2*S
WALL = 1_700_000_000*S
WINDOWS = [((10+i)*S, (10+i)*S+900_000_000) for i in range(8)]


def stamp(t, offset, packet):
    return dict(monotonic_ns=t, raw_ns=t+123, end_ns=t+10,
                realtime_ns=WALL+t-offset+(-5 if packet else 5))


def source(label, base, send=200_000, reply=50_000):
    def meta(name, boot, offset):
        return dict(host=name, boot_id=boot, sync=["NTP=yes", "NTPSynchronized=yes"],
                    kernel="linux", clocksource="tsc", clock_namespace="time:[99]",
                    resolution_ns=1, clock=stamp(base+offset, offset, False))

    rows = []
    spacing = 26_000_000 + send + reply
    for i in range(24):
        a = base + 1_000_000 + i*spacing
        b = a + send + OFFSET
        c = b + 8_000
        d = c - OFFSET + reply
        rows.append(dict(sample=i, status="observed", target="10.44.1.20",
                         t1=stamp(a, 0, True), t2=stamp(b, OFFSET, True),
                         t3=stamp(c, OFFSET, True), t4=stamp(d, 0, True)))
    obs = dict(node=clock.WORKER, pilot=meta(clock.PILOT, PBOOT, 0),
               worker=meta(clock.WORKER, WBOOT, OFFSET), samples=rows,
               workload_created_before_probes=label != "before",
               workload_created_after_probes=label != "before",
               pilot_end=stamp(base+2_000_000+24*spacing, 0, False))
    return dict(reference=clock.PILOT, label=label, observations=[obs], tools_sha256=clock.TOOLS)


class TestClocks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.d = self.root / "clocks"
        self.d.mkdir()
        for label, base in (("before", 10), ("during", 12), ("after", 20)):
            self.write(source(label, base*S))

    def write(self, src):
        label = src["label"]
        summary = replay_private_clocks.summarize(src)
        obs, = src["observations"]
        obs["pilot_replay"] = summary["nodes"][clock.WORKER]
        anchor = clocks_legacy.anchor(obs, obs["pilot_replay"])
        for postfix, obj in (("", src), ("-summary", summary), ("-anchors", {clock.WORKER: anchor})):
            (self.d/(label+postfix+".json")).write_text(json.dumps(obj), encoding="utf-8")

    def assess(self, windows=WINDOWS):
        return clock.assess(self.root, windows, WBOOT, PBOOT)

    def test_asymmetric_path_one_measurement_covered(self):
        rows = self.assess()
        self.assertEqual([r["label"] for r in rows], ["before", "during", "after"])
        self.assertEqual([r["during"] for r in rows], [0, 24, 0])
        self.assertEqual([r["covered_positions"] for r in rows], [0, 1, 0])
        for r in rows:
            self.assertEqual((r["observed"], r["timeouts"]), (24, 0))
            self.assertEqual((r["lower_ns"], r["upper_ns"]), (OFFSET-50_000, OFFSET+200_000))
            self.assertEqual((r["width_ns"], r["sample"]), (250_000, 0))
            self.assertEqual((r["worker_wall_span_ns"], r["pilot_wall_span_ns"]), (10, 10))
            self.assertTrue(all(type(v) in (str, int) for v in r.values()))
            self.assertEqual(r["position_1"], r["during"])
            self.assertEqual(r["position_8"], 0)
        self.assertEqual([r["delta_lower_ns"] for r in rows], [0, -250_000, -250_000])
        self.assertEqual([r["delta_upper_ns"] for r in rows], [0, 250_000, 250_000])

    def test_adjacent_windows_and_straddling_timestamp(self):
        sample = source("during", 12*S)["observations"][0]["samples"][12]
        b, c = [sample[k]["monotonic_ns"] for k in ("t2", "t3")]
        for edge, counts in ((b, (12, 12)), (c, (12, 11)), (c+1, (13, 11))):
            windows = [(10*S, edge), (edge, 11*S)] + WINDOWS[2:]
            row = self.assess(windows)[1]
            self.assertEqual((row["position_1"], row["position_2"]), counts)
            self.assertEqual(row["covered_positions"], 2)

    def test_gap_coverage_is_insufficient(self):
        sample = source("during", 12*S)["observations"][0]["samples"][0]
        b, c = [sample[k]["monotonic_ns"] for k in ("t2", "t3")]
        with self.assertRaisesRegex(ValueError, "no complete"):
            self.assess([(b, c)] + WINDOWS[1:])
        self.assertEqual(self.assess([(b, c+1)] + WINDOWS[1:])[1]["during"], 1)

    def test_windows_and_bracketing(self):
        for windows in (WINDOWS[:-1], list(reversed(WINDOWS)), [(1, 1)]+WINDOWS[1:],
                        [(True, 2)]+WINDOWS[1:], [(10*S, 12*S)]+WINDOWS[1:],
                        [(10*S, 10.1*S)]+WINDOWS[1:], [(8*S, 9*S)]+WINDOWS[1:],
                        WINDOWS[:-1]+[(17*S, 19*S)]):
            with self.subTest(windows=windows), self.assertRaises(ValueError):
                self.assess(windows)

    def test_admission_closure(self):
        for label in ("admission", "closure"):
            self.write(source(label, 30*S))
            row = clock.check_burst(self.root, label, WBOOT, PBOOT)
            self.assertEqual((row["observed"], row["during"]), (24, 0))
            self.assertEqual(set(row), set(self.assess()[0]))
        with self.assertRaises(ValueError):
            clock.check_burst(self.root, "before", WBOOT, PBOOT)
        with self.assertRaises(ValueError):
            clock.check_burst(self.root, "admission", PBOOT, WBOOT)

    def test_timeouts_retained_and_incomplete_rejected(self):
        src = source("during", 12*S)
        packets = src["observations"][0]["samples"]
        packets[0] = dict(sample=0, status="timeout", target="10.44.1.20")
        self.write(src)
        row = self.assess()[1]
        self.assertEqual((row["sample"], row["observed"], row["during"], row["timeouts"]), (1, 23, 23, 1))
        packets.pop()
        (self.d/"during.json").write_text(json.dumps(src), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "incomplete burst"):
            self.assess()

    def test_selected_width_limit(self):
        self.write(source("during", 12*S, send=clock.GUARD-50_000))
        self.assertEqual(self.assess()[1]["width_ns"], clock.GUARD)
        self.write(source("during", 12*S, send=clock.GUARD-49_999))
        with self.assertRaisesRegex(ValueError, "wider than"):
            self.assess()

    def test_identity_chronology_and_replay(self):
        path = self.d/"during.json"
        initial = path.read_bytes()
        for change in (
                lambda src, ob: src.update(tools_sha256={}),
                lambda src, ob: ob["worker"].update(boot_id=PBOOT),
                lambda src, ob: ob["worker"].update(clock_namespace="time:[98]"),
                lambda src, ob: ob["pilot"].update(sync=["NTPSynchronized=no"]),
                lambda src, ob: ob["worker"]["clock"].update(raw_ns=1),
                lambda src, ob: ob["worker"]["clock"].update(realtime_ns=WALL+13*S),
                lambda src, ob: ob["pilot_replay"].update(observed_exchanges=25),
                lambda src, ob: ob.update(planned_start_ns=13*S),
                lambda src, ob: ob["samples"][1]["t3"].update(monotonic_ns=1)):
            src = json.loads(initial)
            change(src, src["observations"][0])
            path.write_text(json.dumps(src), encoding="utf-8")
            with self.assertRaises(ValueError):
                self.assess()

    def test_sidecar_validation(self):
        for filename in ("before-anchors.json", "during-summary.json", "after.json"):
            path = self.d/filename
            original = path.read_bytes()
            for data in (b"{}", b'{"a":1,"a":2}'):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    self.assess()
            path.unlink()
            with self.assertRaises(ValueError):
                self.assess()
            path.write_bytes(original)


def replay_f4():
    """Exercise the reader with real bursts and artificial measurement boundaries."""
    sessions = Path(__file__).resolve().parents[2] / "F4/F4-R1-20261218/sessions"
    counts = Counter()
    for path in sorted(sessions.glob("*/attempts/slot-*/raw.tar.gz")):
        with tarfile.open(path) as archive, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root/"clocks"
            d.mkdir()
            for old, label in (("before", "before"), ("load1", "during"),
                               ("after", "after"), ("close", "closure")):
                for suffix in (".json", "-summary.json", "-anchors.json"):
                    raw = archive.extractfile(f"clocks/{old}{suffix}").read()
                    if suffix == ".json" and old != label:
                        src = json.loads(raw)
                        if src["label"] != old:
                            raise ValueError("unexpected F4 phase")
                        src["label"] = label
                        raw = json.dumps(src).encode()
                    (d/(label+suffix)).write_bytes(raw)
            invoked = json.load(archive.extractfile("invoked.json"))
            if invoked["clock"] != "CLOCK_MONOTONIC":
                raise ValueError("unexpected F4 clock")
            lo, hi = invoked["invocation"]["read_ns"]
            edges = [lo+((hi-lo)*i)//8 for i in range(9)]
            windows = list(zip(edges, edges[1:]))
            before = json.loads((d/"before.json").read_bytes())["observations"][0]
            worker, pilot = invoked["boot_id"], before["pilot"]["boot_id"]
            rows = clock.assess(root, windows, worker, pilot)
            rows.append(clock.check_burst(root, "closure", worker, pilot))
            counts.update(row["label"] for row in rows)
    for path in sorted(sessions.glob("*/clocks/admission.json")):
        obs = json.loads(path.read_bytes())["observations"][0]
        row = clock.check_burst(path.parents[1], "admission", obs["worker"]["boot_id"],
                                obs["pilot"]["boot_id"])
        counts[row["label"]] += 1
    expected = Counter(before=49, during=49, after=49, closure=49, admission=3)
    if counts != expected:
        raise ValueError(f"expected the complete F4 archive at {sessions}, replayed {counts}")
    print(f"F4 compatibility check passed for {sum(counts.values())} bursts", dict(counts))


if __name__ == "__main__":
    if sys.argv[1:] == ["--f4"]:
        replay_f4()
    else:
        unittest.main()
