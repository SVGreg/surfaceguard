#!/usr/bin/env python3
"""Remember which skills a sweep already saw, so the next one goes somewhere new.

A registry's install ranking barely moves between sweeps, so an uncapped
"fetch the top 150" fetches almost the same 150 every cycle: the same bundles
re-scanned, the long tail never seen. This ledger fixes that, and the fix has a
second, more valuable half — a bundle we have already scanned is worth
*re-*scanning exactly when something changed, and "something" is one of three
things:

  1. our detections moved   — the rule packs are at different versions
  2. the skill moved        — its source repo has new commits
  3. enough time passed     — the TTL backstop

Rule 1 is the one that actually fires. A wall-clock TTL asks "is this stale?"
when the question we care about is "would we score it differently now?", and
that changes when a pack version changes, not when a calendar page turns.

Rule 2 makes drift visible: a popular skill whose bytes changed since we last
looked is the single most security-relevant thing a repeated sweep can produce,
and it is this project's own thesis — a scan claim binds to a content hash, not
to a name. The `git ls-remote` check is coarse (it sees any commit to the repo,
not to the bundle) so it over-fetches rather than under-fetches; the precise
answer is the `drift_hash` comparison this script records after the fetch.

Drift asks "did the *publisher* change the skill?", which is not the same as
"did any byte move". A registry can ship files it generates itself: ClawHub
regenerates `skill-card.md` constantly, and on a 150-bundle re-fetch 130 of 132
changed bundles differed *only* there (issue #322), so a whole-bundle hash
reported ~96% drift, all of it registry churn. `drift_hash` is the bundle hash
minus the files in REGISTRY_GENERATED; `content_hash` (the canonical hash,
which is what a provenance claim binds to) is still recorded alongside it.

Ledger lives at `.claude/maintenance/corpus-seen.json` — per-machine loop state,
git-ignored, the same class of thing as `state.json`. Losing it costs one
redundant sweep, nothing more.

Usage:
    corpus_ledger.py record --source skillssh --raw-dir sweep-2026-09-07-skillssh
    corpus_ledger.py stats
    corpus_ledger.py prune

The three fetchers import `decide()`, `pack_versions()` and the budget helpers
from here when LEDGER_SOURCE is set; nothing consults the ledger unless a sweep asks it to, so
building a pinned corpus stays deterministic.

Two budgets, not one (issue #400). The packs move every few days, so rule 1
fires for nearly every seen bundle; when revisits counted toward a fetcher's
WANT, a download-ranked source with a stable head re-fetched the same top 150
every sweep and never reached a new skill (ClawHub, 2026-09-27 and 2026-10-06:
150 of 150 were pack-moved revisits). So a fetcher now spends three allowances:

  new      not seen before        counts toward WANT, which ends the walk
  rescore  rule 1 or rule 3       capped at REVISIT_MAX, least recently scanned first
  drift    rule 2                 uncapped: a moved skill is the security signal

`kind_of()` sorts a decide() reason into one of those, `pick_rescores()` chooses
which rescore revisits a sweep may spend, and `Budget` keeps the counts.

Env:
    CORPUS_LEDGER  path to the ledger (default .claude/maintenance/corpus-seen.json)
    LEDGER_TTL_DAYS  revisit backstop in days (default 60)
    REVISIT_MAX  pack-moved / TTL revisits one sweep may spend (default 50; 0 = none)
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEDGER = pathlib.Path(os.environ.get("CORPUS_LEDGER")
                      or ROOT / ".claude" / "maintenance" / "corpus-seen.json")
TTL_DAYS = int(os.environ.get("LEDGER_TTL_DAYS", "60"))
REVISIT_MAX = max(0, int(os.environ.get("REVISIT_MAX", "50")))
VERSION = 1

# Sources whose bundles are always re-fetched. `orgs` is the regression anchor:
# its whole job is being re-scanned every cycle, so it must never be skipped.
NEVER_SKIP = {"orgs"}


def today():
    return datetime.date.today().isoformat()


def load():
    try:
        d = json.loads(LEDGER.read_text())
        if d.get("version") == VERSION and isinstance(d.get("skills"), dict):
            return d
    except (OSError, ValueError):
        pass
    return {"version": VERSION, "skills": {}}


def save(d):
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")


def pack_versions(binary=None):
    """{pack: semver} as reported by the scanner that will do the scanning."""
    binary = binary or str(ROOT / "surfaceguard")
    out = {}
    try:
        r = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return out
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("rulepack ") and "@" in line:
            name, _, rest = line[len("rulepack "):].partition("@")
            out[name] = rest.split()[0]
    return out


# Files a registry writes into every bundle it serves, by source, as paths
# relative to the bundle root. They are not the publisher's, so they are left
# out of the drift hash. `_meta.json` (ClawHub) stays in: it holds the published
# version and changes only when the publisher publishes.
REGISTRY_GENERATED = {
    "clawhub": {"skill-card.md"},
}


def drift_hash(bundle_dir, source):
    """sha256 over the bundle's publisher-authored files: every regular file
    (symlinks and .git skipped, as the loader does) except REGISTRY_GENERATED.
    None when the directory cannot be read."""
    skip = REGISTRY_GENERATED.get(source, set())
    root = pathlib.Path(bundle_dir)
    entries = []
    try:
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs
                             if d != ".git" and not os.path.islink(os.path.join(dirpath, d)))
            for name in files:
                full = pathlib.Path(dirpath, name)
                if full.is_symlink() or not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                if rel in skip:
                    continue
                entries.append((rel, hashlib.sha256(full.read_bytes()).hexdigest()))
    except OSError:
        return None
    if not entries:
        return None
    h = hashlib.sha256()
    for rel, digest in sorted(entries):
        h.update(f"{rel}\0{digest}\n".encode())
    return "sha256:" + h.hexdigest()


def content_hash(bundle_dir, binary=None):
    """The bundle's canonical content hash, via `guard --no-scan` (~2 ms)."""
    binary = binary or str(ROOT / "surfaceguard")
    try:
        r = subprocess.run([binary, "guard", str(bundle_dir), "--no-scan",
                            "--format", "json", "--no-color"],
                           capture_output=True, text=True, timeout=60)
        return (json.loads(r.stdout) or {}).get("content_hash")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def days_since(iso):
    try:
        d = datetime.date.fromisoformat(iso)
    except (TypeError, ValueError):
        return 10**6
    return (datetime.date.today() - d).days


def decide(key, entry, packs, repo_head=None, ttl_days=TTL_DAYS, source=None):
    """(fetch?, reason) for one candidate. Cheap checks first — repo_head last.

    Pass repo_head=None to defer the network check: a caller that wants to avoid
    an `ls-remote` for a bundle already condemned by a cheaper rule can call
    twice, once without it and once with.

    When the caller does pass repo_head, a moved repo wins over the cheaper
    reasons: packs move every few days, so a bundle is almost always "packs
    moved" as well, and reporting that would file a drift revisit under the
    capped rescore budget (see kind_of) and could leave it unfetched.
    """
    if source in NEVER_SKIP:
        return True, "regression anchor (never skipped)"
    if not entry:
        return True, "not seen before"
    if repo_head is not None and entry.get("repo_commit") and repo_head != entry["repo_commit"]:
        return True, "source repo has new commits"
    age = days_since(entry.get("last_fetched"))
    if age >= ttl_days:
        return True, f"TTL: last seen {age}d ago"
    if packs and entry.get("packs") and entry["packs"] != packs:
        moved = sorted(p for p in set(packs) | set(entry["packs"])
                       if packs.get(p) != entry["packs"].get(p))
        return True, "packs moved: " + ", ".join(moved[:3])
    if repo_head is None:
        return False, "deferred"          # caller still owes the ls-remote check
    return False, f"unchanged, seen {age}d ago"


def kind_of(reason):
    """Which budget a fetch decided by decide() spends: 'new', 'rescore' or 'drift'.

    An empty reason (a fetcher running without the ledger) is new ground, and so
    is the regression anchor, which is re-fetched every time by design.
    """
    reason = reason or ""
    if reason.startswith("source repo has new commits"):
        return "drift"
    if reason.startswith(("packs moved", "TTL")):
        return "rescore"
    return "new"


def pick_rescores(led, source, packs, keys=None, cap=None):
    """The ledger keys whose rescore revisit this sweep may spend.

    `keys` is the sweep's candidate pool in ranking order; leave it None when
    the pool is not known up front (a paged listing), and every entry of the
    source in the ledger is a candidate. Of the candidates that decide() would
    revisit for a rescore reason, the `cap` least recently scanned are chosen,
    ties broken by ranking order, so successive sweeps rotate through the head
    instead of re-reading the same top of it.
    """
    cap = REVISIT_MAX if cap is None else max(0, cap)
    if not cap:
        return set()
    if keys is None:
        keys = sorted(k for k, e in led.items() if e.get("source") == source)
    due, seen = [], set()
    for rank, key in enumerate(keys):
        if key in seen:
            continue
        seen.add(key)
        entry = led.get(key)
        fetch, why = decide(key, entry, packs, repo_head=None, source=source)
        if fetch and kind_of(why) == "rescore":
            due.append((entry.get("last_fetched") or "", rank, key))
    due.sort()
    return {key for _, _, key in due[:cap]}


class Budget:
    """A sweep's three allowances: WANT new bundles end the walk, rescore
    revisits are admitted only when pick_rescores() chose them, and drift
    revisits are always admitted."""

    def __init__(self, want, rescores=(), cap=None):
        self.want = want
        self.rescores = set(rescores)
        self.cap = REVISIT_MAX if cap is None else cap
        self.counts = {"new": 0, "rescore": 0, "drift": 0}
        self.capped = 0

    def admits(self, kind, *keys):
        """True when a candidate of this kind may be fetched. A rescore is
        admitted when any of `keys` (a bundle can have a legacy key) was picked."""
        if kind != "rescore":
            return True
        if any(k in self.rescores for k in keys):
            return True
        self.capped += 1
        return False

    def took(self, kind):
        self.counts[kind] += 1

    @property
    def total(self):
        return sum(self.counts.values())

    def full(self):
        return self.counts["new"] >= self.want

    def summary(self):
        c = self.counts
        out = (f"{c['new']}/{self.want} new, {c['rescore']} pack-moved/TTL revisits "
               f"(cap {self.cap}), {c['drift']} drift revisits")
        if self.capped:
            out += f", {self.capped} pack-moved/TTL revisits left for a later sweep"
        return out


def bundle_identity(commit, skill_path):
    """What makes two listed bundles the same bundle: one commit, one path in it.

    A registry keys a skill on its listed repo path, and a renamed repo stays
    listed under both names while GitHub redirects the old one — so the 2026-09-17
    skillssh sweep fetched `shadcn-ui/ui` and `shadcn/ui` as two bundles, and 28%
    of its findings were one skill counted twice (issue #315). The path strings
    differ; the commit does not. The commit alone is not enough either: every
    skill in a multi-skill repo shares it. Returns None when either half is
    unknown, so an unidentified bundle is never collapsed into another.
    """
    if not commit or commit == "unknown" or not skill_path:
        return None
    return commit, skill_path.strip("/")


def identities(skills, source):
    """{bundle_identity: ledger key} for one source's entries."""
    out = {}
    for k, e in skills.items():
        if e.get("source") != source:
            continue
        ident = bundle_identity(e.get("repo_commit"), e.get("skill_path"))
        if ident and ident not in out:
            out[ident] = k
    return out


def repo_head(repo, timeout=25):
    """Current HEAD sha of a GitHub repo — one round trip, no clone."""
    try:
        r = subprocess.run(["git", "ls-remote", f"https://github.com/{repo}", "HEAD"],
                           capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        line = r.stdout.strip().split("\n")[0]
        return line.split()[0] if line else None
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


# ─── record: fold one sweep's scan results back into the ledger ───

def cmd_record(a):
    raw = ROOT / "evaluation" / "reports" / a.raw_dir
    if not raw.is_dir():
        sys.exit(f"no such raw report dir: {raw}")

    manifest = {}
    if a.manifest and pathlib.Path(a.manifest).is_file():
        for e in json.loads(pathlib.Path(a.manifest).read_text()):
            manifest[e.get("slug")] = e

    led = load()
    packs = pack_versions(a.binary)
    drifted, changed_verdict, new, baseline = [], [], 0, 0

    for f in sorted(raw.glob("*.json")):
        try:
            rep = json.loads(f.read_text())
        except ValueError:
            continue
        slug, path = rep.get("_slug"), rep.get("_path")
        if not slug or not path:
            continue
        key = f"{a.source}/{slug}"
        prior = led["skills"].get(key)
        h = content_hash(path, a.binary)
        dh = drift_hash(path, a.source)
        verdict = rep.get("verdict")
        n = len(rep.get("findings") or [])

        if prior is None:
            new += 1
        else:
            # Compare drift hashes only. An entry recorded before drift_hash
            # existed has no baseline: comparing its content_hash instead would
            # report every registry-churned bundle once more, which is exactly
            # the noise drift_hash exists to remove.
            if not prior.get("drift_hash"):
                baseline += 1
            elif dh and dh != prior["drift_hash"]:
                drifted.append((key, prior.get("last_fetched"), prior.get("verdict"), verdict))
                if verdict != prior.get("verdict"):
                    changed_verdict.append(key)

        m = manifest.get(slug, {})
        led["skills"][key] = {
            "source": a.source,
            "repo": m.get("source") or (prior or {}).get("repo"),
            "repo_commit": m.get("commit") or (prior or {}).get("repo_commit"),
            "skill_path": m.get("skill_path") or (prior or {}).get("skill_path"),
            "content_hash": h or (prior or {}).get("content_hash"),
            "drift_hash": dh or (prior or {}).get("drift_hash"),
            "last_fetched": today(),
            "packs": packs or (prior or {}).get("packs") or {},
            "verdict": verdict,
            "findings": n,
        }

    save(led)
    total = sum(1 for k in led["skills"] if k.startswith(a.source + "/"))
    if baseline:
        print(f"[ledger] {baseline} previously seen without a drift hash: baseline recorded, "
              "drift reported from the next sweep")
    print(f"[ledger] {a.source}: {new} new, {len(drifted)} drifted, "
          f"{total} known; {len(led['skills'])} entries total -> {LEDGER}")
    if drifted:
        print("\nD — drift (publisher-authored files changed since the ledger last saw it):")
        for key, seen, old_v, new_v in drifted:
            mark = "  <- VERDICT CHANGED" if old_v != new_v else ""
            print(f"  {key}\n      last seen {seen}: {old_v} -> {new_v}{mark}")
    if changed_verdict:
        print(f"\n{len(changed_verdict)} of those now scan differently — read these first.")


def cmd_stats(a):
    led = load()
    by_source, ages = {}, []
    for k, e in led["skills"].items():
        by_source[e.get("source", "?")] = by_source.get(e.get("source", "?"), 0) + 1
        ages.append(days_since(e.get("last_fetched")))
    print(f"{LEDGER} — {len(led['skills'])} entries")
    for s, n in sorted(by_source.items(), key=lambda kv: -kv[1]):
        print(f"  {s:<12} {n:>5}")
    if ages:
        ages.sort()
        print(f"  age (days): min {ages[0]}, median {ages[len(ages) // 2]}, max {ages[-1]}")
        due = sum(1 for x in ages if x >= TTL_DAYS)
        print(f"  {due} past the {TTL_DAYS}d TTL and due for a revisit")


def cmd_prune(a):
    """Drop entries so old that a revisit is guaranteed anyway."""
    led = load()
    cutoff = a.older_than or TTL_DAYS * 2
    before = len(led["skills"])
    led["skills"] = {k: e for k, e in led["skills"].items()
                     if days_since(e.get("last_fetched")) < cutoff}
    save(led)
    print(f"[ledger] pruned {before - len(led['skills'])} entries older than {cutoff}d; "
          f"{len(led['skills'])} remain")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("record", help="fold a sweep's scan results into the ledger")
    r.add_argument("--source", required=True)
    r.add_argument("--raw-dir", required=True, help="dir under evaluation/reports/")
    r.add_argument("--manifest", help="the sweep's _manifest.json, for repo/commit")
    r.add_argument("--binary", help="surfaceguard binary (default ./surfaceguard)")
    r.set_defaults(func=cmd_record)

    s = sub.add_parser("stats", help="what the ledger knows")
    s.set_defaults(func=cmd_stats)

    p = sub.add_parser("prune", help="drop entries a revisit would refetch anyway")
    p.add_argument("--older-than", type=int)
    p.set_defaults(func=cmd_prune)

    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
