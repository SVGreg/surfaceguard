"""Tests for the sweep ledger's revisit budgets (issue #400).

Run: python3 -m unittest discover -s evaluation/tests

Nothing here touches the network or the real ledger: the fetcher's registry
calls are replaced with stubs and the ledger is an in-memory dict.
"""
import contextlib
import datetime
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import corpus_ledger as cl  # noqa: E402
import fetch_clawhub  # noqa: E402

PACKS_NOW = {"core-injection": "1.12.0", "core-exec": "1.4.0"}
PACKS_OLD = {"core-injection": "1.11.0", "core-exec": "1.4.0"}


def day(n_ago):
    return (datetime.date.today() - datetime.timedelta(days=n_ago)).isoformat()


def entry(source, n_ago, packs=PACKS_OLD, commit=None):
    return {"source": source, "last_fetched": day(n_ago), "packs": dict(packs),
            "repo_commit": commit}


class KindOf(unittest.TestCase):
    def test_reasons(self):
        self.assertEqual(cl.kind_of("not seen before"), "new")
        self.assertEqual(cl.kind_of("regression anchor (never skipped)"), "new")
        self.assertEqual(cl.kind_of(""), "new")
        self.assertEqual(cl.kind_of(None), "new")
        self.assertEqual(cl.kind_of("packs moved: core-injection"), "rescore")
        self.assertEqual(cl.kind_of("TTL: last seen 61d ago"), "rescore")
        self.assertEqual(cl.kind_of("source repo has new commits"), "drift")

    def test_every_fetch_reason_decide_returns_is_classified(self):
        # A reason kind_of does not know would fall through to "new" and count
        # toward WANT, the exact bug this budget exists to fix.
        cases = [
            (None, None),
            (entry("x", 1), None),
            (entry("x", 90, PACKS_NOW), None),
            (entry("x", 1, PACKS_NOW, commit="a"), "b"),
        ]
        kinds = set()
        for e, head in cases:
            fetch, why = cl.decide("x/k", e, PACKS_NOW, repo_head=head, source="x")
            self.assertTrue(fetch, why)
            kinds.add(cl.kind_of(why))
        self.assertEqual(kinds, {"new", "rescore", "drift"})


class DecidePrecedence(unittest.TestCase):
    def test_moved_repo_wins_over_moved_packs(self):
        # Packs move every few days, so a drifted skill is almost always
        # "packs moved" too. Reported that way it would be capped as a rescore.
        e = entry("skillssh", 3, PACKS_OLD, commit="aaa")
        fetch, why = cl.decide("skillssh/s", e, PACKS_NOW, repo_head="bbb", source="skillssh")
        self.assertTrue(fetch)
        self.assertEqual(cl.kind_of(why), "drift")

    def test_without_head_packs_moved_is_a_rescore(self):
        e = entry("skillssh", 3, PACKS_OLD, commit="aaa")
        fetch, why = cl.decide("skillssh/s", e, PACKS_NOW, repo_head=None, source="skillssh")
        self.assertTrue(fetch)
        self.assertEqual(cl.kind_of(why), "rescore")

    def test_unchanged_repo_and_packs_is_skipped(self):
        e = entry("skillssh", 3, PACKS_NOW, commit="aaa")
        self.assertEqual(cl.decide("skillssh/s", e, PACKS_NOW, repo_head="aaa",
                                   source="skillssh")[0], False)
        self.assertEqual(cl.decide("skillssh/s", e, PACKS_NOW, repo_head=None,
                                   source="skillssh"), (False, "deferred"))


class PickRescores(unittest.TestCase):
    def setUp(self):
        self.led = {
            "clawhub/a": entry("clawhub", 5),
            "clawhub/b": entry("clawhub", 20),
            "clawhub/c": entry("clawhub", 12),
            "clawhub/d": entry("clawhub", 2, PACKS_NOW),      # unchanged: not due
            "clawhub/e": entry("clawhub", 20),                # ties b on age
            "skillssh/z": entry("skillssh", 40),              # another source
        }

    def test_least_recently_scanned_first_ties_by_rank(self):
        keys = ["clawhub/a", "clawhub/e", "clawhub/b", "clawhub/c", "clawhub/d", "clawhub/new"]
        self.assertEqual(cl.pick_rescores(self.led, "clawhub", PACKS_NOW, keys, cap=2),
                         {"clawhub/e", "clawhub/b"})
        self.assertEqual(cl.pick_rescores(self.led, "clawhub", PACKS_NOW, keys, cap=3),
                         {"clawhub/e", "clawhub/b", "clawhub/c"})

    def test_only_candidates_in_the_pool(self):
        self.assertEqual(cl.pick_rescores(self.led, "clawhub", PACKS_NOW, ["clawhub/a"], cap=9),
                         {"clawhub/a"})

    def test_whole_ledger_for_the_source_when_no_pool(self):
        self.assertEqual(cl.pick_rescores(self.led, "clawhub", PACKS_NOW, None, cap=9),
                         {"clawhub/a", "clawhub/b", "clawhub/c", "clawhub/e"})

    def test_cap_zero_means_none(self):
        self.assertEqual(cl.pick_rescores(self.led, "clawhub", PACKS_NOW, None, cap=0), set())


class BudgetCounts(unittest.TestCase):
    def test_only_new_fills_want(self):
        b = cl.Budget(2, {"s/r"}, cap=1)
        for kind in ("rescore", "drift", "drift", "new"):
            b.took(kind)
            self.assertFalse(b.full())
        b.took("new")
        self.assertTrue(b.full())
        self.assertEqual(b.total, 5)

    def test_admission(self):
        b = cl.Budget(2, {"s/r"}, cap=1)
        self.assertTrue(b.admits("new", "s/x"))
        self.assertTrue(b.admits("drift", "s/x"))
        self.assertTrue(b.admits("rescore", "s/r"))
        self.assertTrue(b.admits("rescore", "s/x-new-key", "s/r"))   # legacy key
        self.assertFalse(b.admits("rescore", "s/x"))
        self.assertEqual(b.capped, 1)
        self.assertIn("1 pack-moved/TTL revisits left", b.summary())


class ClawHubWalksPastTheHead(unittest.TestCase):
    """The 2026-10-06 sweep, replayed: the top 150 are all in the ledger with
    older packs, so every one of them is a pack-moved revisit. Before #400 the
    fetcher spent WANT on them and saved 0 new skills."""

    def test_new_ground_reaches_want_and_revisits_are_capped(self):
        want, cap = 40, 50
        ranked = [(f"s{i:03d}", 10_000 - i) for i in range(400)]
        # the head: seen 1..150 days ago, oldest at the bottom of the head
        led = {f"clawhub/s{i:03d}": entry("clawhub", 1 + i % 30 if i < 100 else 40 + i)
               for i in range(150)}
        with tempfile.TemporaryDirectory() as out, \
                mock.patch.object(fetch_clawhub, "LEDGER_SOURCE", "clawhub"), \
                mock.patch.object(fetch_clawhub, "WANT", want), \
                mock.patch.object(fetch_clawhub, "OUT_DIR", out), \
                mock.patch.object(fetch_clawhub, "SKIP_DIRS", []), \
                mock.patch.object(fetch_clawhub, "ranked_slugs", lambda n: ranked[:n]), \
                mock.patch.object(fetch_clawhub, "resolve_owner", lambda slug: "owner"), \
                mock.patch.object(fetch_clawhub, "download_bundle", lambda *a: True), \
                mock.patch.object(fetch_clawhub.time, "sleep", lambda s: None), \
                mock.patch.object(cl, "REVISIT_MAX", cap), \
                mock.patch.object(cl, "load", lambda: {"version": 1, "skills": led}), \
                mock.patch.object(cl, "pack_versions", lambda binary=None: dict(PACKS_NOW)):
            with contextlib.redirect_stdout(io.StringIO()) as log:
                fetch_clawhub.main()
            manifest = json.loads(pathlib.Path(out, "_manifest.json").read_text())

        slugs = [m["slug"] for m in manifest]
        new = [s for s in slugs if f"clawhub/{s}" not in led]
        revisits = [s for s in slugs if f"clawhub/{s}" in led]
        self.assertEqual(len(new), want, log.getvalue()[-400:])
        self.assertEqual(new, [f"s{i:03d}" for i in range(150, 150 + want)])
        self.assertEqual(len(revisits), cap)
        # the oldest-scanned 50 of the head: s100..s149 (40+ days old)
        self.assertEqual(sorted(revisits), [f"s{i:03d}" for i in range(100, 150)])
        self.assertIn(f"{want}/{want} new, {cap} pack-moved/TTL revisits", log.getvalue())


if __name__ == "__main__":
    unittest.main()
