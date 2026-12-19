"""Synthetic fixtures with known one-way delays and two distinct monotonic epochs."""
import json
from pathlib import Path
import tempfile
import unittest

import clocks_legacy
import f4_clockcheck as clock
import replay_private_clocks

S = 10**9
PBOOT = "955e507b-923a-43e4-8dcc-e22831ee6fa5"
WBOOT = "cc254acc-e5ca-43bd-bd93-52c51d2e630c"
OFFSET = -2*S
WALL = 1_700_000_000*S
CREATED = 11*S
WINDOW = [12*S+OFFSET, 13*S+OFFSET]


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
        for label, base in (("before", 10), ("load1", 12), ("after", 15), ("close", 50)):
            self.write(source(label, base*S))

    def write(self, src):
        label = src["label"]
        summary = replay_private_clocks.summarize(src)
        obs, = src["observations"]
        obs["pilot_replay"] = summary["nodes"][clock.WORKER]
        anchor = clocks_legacy.anchor(obs, obs["pilot_replay"])
        for postfix, obj in (("", src), ("-summary", summary), ("-anchors", {clock.WORKER: anchor})):
            (self.d/(label+postfix+".json")).write_text(json.dumps(obj), encoding="utf-8")

    def assess(self, window=WINDOW):
        return clock.assess(self.root, WBOOT, PBOOT, window, CREATED)

    def test_known_asymmetric_path(self):
        result = self.assess()
        self.assertEqual(result["offset_ns"], [OFFSET-50_000-clock.GUARD, OFFSET+200_000+clock.GUARD])
        self.assertEqual(result["worker_utc_offset_ns"], [WALL-OFFSET-5, WALL-OFFSET+5])
        self.assertEqual([x["observed"] for x in result["samples"]], [24]*4)
        self.assertEqual(result["during"], 24)
        self.assertGreater(result["during_full"], 0)
        self.assertLess(result["during_full"], result["during"])
        for x in range(10*S, 52*S, 21_045_678):
            lo, hi = result["project"](x)
            self.assertLessEqual(lo, x+OFFSET)
            self.assertLessEqual(x+OFFSET, hi)

    def test_strict_packet_causality(self):
        p = self.assess()["project"]
        rows = source("load1", 12*S)["observations"][0]["samples"]
        a, b, c, d = [rows[0][k]["monotonic_ns"] for k in ("t1","t2","t3","t4")]
        self.assertEqual(p(a-1)[1], b)
        self.assertGreater(p(a)[1], b)
        self.assertLess(p(d)[0], c)
        self.assertEqual(p(d+1)[0], c)

    def test_worker_endpoints_and_exchanges_are_different(self):
        row = source("load1", 12*S)["observations"][0]["samples"][0]
        b, c = [row[k]["monotonic_ns"] for k in ("t2","t3")]
        self.assertEqual(self.assess([b, c])["during"], 0)
        one = self.assess([b, c+1])
        self.assertEqual((one["during"], one["during_full"]), (1, 0))
        self.assertEqual(self.assess([14*S+OFFSET, 15*S+OFFSET])["during"], 0)

    def test_authoring_second_does_not_cap_signing_completion(self):
        r = self.assess()
        lo, hi = r["bounds"](WALL//S+12, 14*S, "uid")
        self.assertEqual(lo, 12*S+OFFSET-5-clock.GUARD)
        self.assertEqual(hi, r["project"](14*S)[1])
        self.assertGreater(hi, 13*S+OFFSET)
        self.assertEqual(r["bounds"](WALL//S+10, 14*S, "uid")[0], r["project"](CREATED)[0])
        with self.assertRaises(ValueError):
            r["bounds"](WALL//S+19, 14*S, "uid")
        with self.assertRaises(ValueError):
            r["bounds"](WALL//S+10, CREATED-1, "uid")

    def test_numbered_load_bursts_and_timeouts(self):
        src = source("load2", 13*S)
        obs = src["observations"][0]
        obs["samples"][4] = dict(sample=4, status="timeout", target="10.44.1.20")
        for r in obs["samples"][5:]:
            for label in ("t1", "t2", "t3", "t4"):
                for k in r[label]:
                    r[label][k] += 400_000_000
        for k in obs["pilot_end"]:
            obs["pilot_end"][k] += 400_000_000
        self.write(src)
        r = self.assess([12*S+OFFSET, 14*S+OFFSET+250_000_000])
        self.assertEqual([s["label"] for s in r["samples"]], ["before","load1","load2","after","close"])
        self.assertEqual(r["during"], 47)
        self.assertEqual(r["samples"][2]["observed"], 23)

    def test_missing_phase_or_number(self):
        self.write(source("load3", 13*S))
        with self.assertRaisesRegex(ValueError, "phase"):
            self.assess()
        for p in self.d.glob("load3*"):
            p.unlink()
        (self.d/"close-anchors.json").unlink()
        with self.assertRaisesRegex(ValueError, "phase"):
            self.assess()

    def test_phase_order_and_width(self):
        self.write(source("load2", 12*S+5))
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.assess()
        self.write(source("load2", 13*S))
        with self.assertRaisesRegex(ValueError, "bracketing"):
            self.assess([10*S+OFFSET, 15*S+OFFSET])
        for width in (clock.GUARD, clock.GUARD+1):
            self.write(source("load2", 13*S, send=width-50_000, reply=50_000))
            if width == clock.GUARD:
                self.assertEqual(self.assess()["samples"][2]["width_ns"], clock.GUARD)
            else:
                with self.assertRaisesRegex(ValueError, "wider than 50 ms"):
                    self.assess()

    def test_creation_order_and_clock_types(self):
        with self.assertRaisesRegex(ValueError, "invocation precedes"):
            clock.assess(self.root, WBOOT, PBOOT, WINDOW, 14*S)
        p = self.assess()["project"]
        for t in (1.0, -1, True, None):
            with self.subTest(t=t), self.assertRaises(ValueError):
                p(t)

    def test_malformed_timeout(self):
        src = source("load1", 12*S)
        src["observations"][0]["samples"][3]["status"] = "timeout"
        self.write(src)
        with self.assertRaisesRegex(ValueError, "timeout with timestamps"):
            self.assess()

    def test_altered_raw_fields(self):
        path = self.d/"load1.json"
        original = path.read_bytes()
        for field, value in (("reference", "another-pilot"), ("tools_sha256", {}), ("label", "load2")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                src = json.loads(original)
                src[field] = value
                path.write_text(json.dumps(src), encoding="utf-8")
                self.assess()

    def test_replay_and_structure(self):
        for name in ("after-anchors", "after-summary", "after"):
            path = self.d/(name+".json")
            data = path.read_bytes()
            with self.subTest(name=name), self.assertRaises(ValueError):
                obj = json.loads(data)
                if name == "after":
                    obj["observations"][0]["pilot_replay"] = {}
                else:
                    obj["extra"] = 0
                path.write_text(json.dumps(obj), encoding="utf-8")
                self.assess()
            path.write_bytes(data)
        path.write_text('{"label":"before","label":"after"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.assess()

    def test_host_boot_sync_and_wall_jump(self):
        path = self.d/"load1.json"
        original = path.read_bytes()
        for field, value in (("host", clock.PILOT), ("boot_id", PBOOT), ("sync", ["NTPSynchronized=no"]),
                             ("clocksource", "different"), ("clock_namespace", "different")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                src = json.loads(original)
                src["observations"][0]["worker"][field] = value
                path.write_text(json.dumps(src), encoding="utf-8")
                self.assess()
        src = json.loads(original)
        src["observations"][0]["worker"]["clock"]["realtime_ns"] += clock.GUARD
        path.write_text(json.dumps(src), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "realtime offset"):
            self.assess()

    def test_packet_time_jump_even_with_matching_replay(self):
        src = source("load1", 12*S)
        src["observations"][0]["samples"][5]["t3"]["realtime_ns"] += S
        self.write(src)
        with self.assertRaisesRegex(ValueError, "packet realtime"):
            self.assess()


if __name__ == "__main__":
    unittest.main()
