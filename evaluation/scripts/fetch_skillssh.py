#!/usr/bin/env python3
"""Fetch the most-installed skills.sh skills into <OUTROOT>/<OUTDIR>/<slug>.

skills.sh indexes tens of thousands of Agent Skills and reports an *install*
count per skill, which is a different popularity signal from ClawHub's download
count and from GitHub stars — so this corpus is a third independent slice, not a
re-cut of `clawhub/`.

The install ranking is dominated by multi-skill vendor bundles: an uncapped
top-150 measured 25 distinct repos, with five of them supplying 83 bundles. That
makes rates per *bundle* rather than per *author*, and lets one publisher's house
style move a rule by tens of points. MAX_PER_REPO caps how many skills any single
repo contributes, the same way `fetch_skillsmp.py` does, trading a little install
fidelity for the author diversity a false-positive corpus actually needs.

Pipeline:
  1. GET /api/search?q=<term>&limit=100 for each seed term -> ranked candidates
     (there is no list-all endpoint; a seed sweep is how you approximate one)
  2. dedup by id, sort by installs desc, keep WANT
  3. shallow-clone each distinct source repo once, copy out the skill directory
  4. drop a bundle whose (commit, path) another listed repo already supplied:
     a renamed repo stays listed under its old name, GitHub redirects it, and
     the same bytes would otherwise be fetched and counted twice (issue #315)

Safety (this fetches third-party content that may be hostile):
  - nothing is ever executed: clone runs with hooks disabled, no submodules,
    no checkout of anything but the default branch tip; no install step
  - symlinks and non-regular files are never copied
  - per-file, per-bundle and file-count caps bound what lands on disk
  - only directories that actually contain a SKILL.md are kept

Env:
  WANT        how many NEW skills to keep      (default 200)
  MAX_PER_REPO  cap of skills taken from any one repo (default 5; 0 = no cap)
  LEDGER_SOURCE when set (e.g. "skillssh"), consult the sweep ledger and skip
                bundles already seen — see corpus_ledger.py. Unset by default,
                so building a pinned corpus stays deterministic.
  REVISIT_MAX   pack-moved / TTL revisits one sweep may spend, least recently
                scanned first (default 50). WANT counts new skills only, and a
                skill whose repo moved is always revisited (issue #400).
  OUTROOT     root the corpus dir lives under  (default evaluation/)
  OUTDIR      corpus dir name under OUTROOT    (default skillssh)
  SKIP_DIRS   comma-separated corpus dirs whose slugs are already loaded
  SEEDS       comma-separated search terms overriding the default sweep
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus_ledger  # noqa: E402  (same directory, not a package)

API = "https://skills.sh/api/search"
UA = "surfaceguard-eval/0.1"

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_ROOT = os.environ.get("OUTROOT") or os.path.join(HERE, "..")
OUT_NAME = os.environ.get("OUTDIR", "skillssh")
OUT_DIR = os.path.join(OUT_ROOT, OUT_NAME)
WANT = int(os.environ.get("WANT", "200"))
MAX_PER_REPO = int(os.environ.get("MAX_PER_REPO", "5"))
SKIP_DIRS = [d for d in os.environ.get("SKIP_DIRS", "").split(",") if d]
LEDGER_SOURCE = os.environ.get("LEDGER_SOURCE") or None

# The search API needs a query of >= 2 characters and has no "list everything"
# mode, so popularity is approximated by sweeping broad terms and ranking the
# union. Terms are deliberately generic — they are a net, not a topic filter.
SEEDS = [s for s in os.environ.get("SEEDS", "").split(",") if s] or [
    "code", "test", "review", "web", "api", "data", "docs", "git",
    "python", "typescript", "react", "database", "cloud", "deploy",
    "security", "debug", "design", "agent", "build", "search",
    "write", "analysis", "workflow", "mcp", "shell", "ui",
]

# Caps on what a single bundle may drop on disk.
MAX_FILE_BYTES = 1 << 20        # 1 MiB per file
MAX_BUNDLE_BYTES = 10 << 20     # 10 MiB per bundle
MAX_BUNDLE_FILES = 1000


def search(term, limit=100):
    """Return the raw skill records the API reports for one term."""
    params = urllib.parse.urlencode({"q": term, "limit": str(limit)})
    req = urllib.request.Request(f"{API}?{params}",
                                 headers={"Accept": "application/json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        return (json.loads(r.read()) or {}).get("skills", []) or []


def ranked(want):
    """[(id, source_repo, skill_id, installs)] over the seed sweep, best first."""
    seen = {}
    for term in SEEDS:
        try:
            hits = search(term)
        except Exception as e:                       # one dead term must not stop the sweep
            print(f"    ! search({term!r}) failed: {e}", file=sys.stderr)
            continue
        for h in hits:
            sid, src = h.get("id"), h.get("source")
            if not sid or not src or src.count("/") != 1:
                continue                             # only owner/repo sources are fetchable
            seen[sid] = (sid, src, h.get("skillId") or sid.rsplit("/", 1)[-1],
                         h.get("installs") or 0)
        time.sleep(0.15)
    return sorted(seen.values(), key=lambda r: -r[3])[:want]


def slug_for(sid):
    """Directory name for a skill id — also the ledger key, so the two agree."""
    return "".join(c if (c.isalnum() or c in "_.-") else "_" for c in sid.replace("/", "__"))


def load_skip():
    """Slugs already present in other corpus dirs (SKIP_DIRS)."""
    skip = set()
    for d in SKIP_DIRS:
        base = os.path.join(HERE, "..", d)
        if os.path.isdir(base):
            for name in os.listdir(base):
                if os.path.exists(os.path.join(base, name, "SKILL.md")):
                    skip.add(name)
    return skip


def clone(repo, dest):
    """Shallow-clone a repo with hooks disabled and nothing executed."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", GCM_INTERACTIVE="never")
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
           "clone", "--depth", "1", "--single-branch", "--no-tags",
           "--recurse-submodules=no", "--quiet",
           f"https://github.com/{repo}", dest]
    return subprocess.run(cmd, env=env, timeout=180,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def head_sha(repo_dir):
    try:
        out = subprocess.run(["git", "-C", repo_dir, "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=20)
        return out.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def find_bundle(repo_dir, skill_id):
    """Directory of the SKILL.md whose folder is named skill_id, else the first one."""
    hits = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d != ".git"]
        if "SKILL.md" in files:
            hits.append(root)
    if not hits:
        return None
    for h in hits:
        if os.path.basename(h) == skill_id:
            return h
    return hits[0]


def copy_bundle(src, dest):
    """Copy a bundle, refusing symlinks and anything over the caps."""
    total = files = 0
    staged = []
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d != ".git" and not os.path.islink(os.path.join(root, d))]
        for n in names:
            p = os.path.join(root, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue                             # never follow a link out of the bundle
            size = os.path.getsize(p)
            if size > MAX_FILE_BYTES:
                continue
            files += 1
            total += size
            if files > MAX_BUNDLE_FILES or total > MAX_BUNDLE_BYTES:
                return False
            staged.append((p, os.path.relpath(p, src)))
    if not any(rel == "SKILL.md" for _, rel in staged):
        return False
    shutil.rmtree(dest, ignore_errors=True)
    for p, rel in staged:
        target = os.path.normpath(os.path.join(dest, rel))
        if not target.startswith(os.path.normpath(dest) + os.sep):
            continue                                 # path-traversal guard, as in fetch_clawhub
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(p, target)
    return True


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    skip = load_skip()
    # With a per-repo cap most candidates are discarded, so the ranked pool has to
    # be far larger than WANT or the sweep comes up short.
    pool = WANT + len(skip) + 40
    if MAX_PER_REPO:
        pool = max(pool, WANT * 4)
    if LEDGER_SOURCE:
        # Most of the top of the ranking is already in the ledger, so the sweep
        # walks *down* it — that only works if the pool reaches far enough down.
        pool = max(pool, WANT * 8)
    print(f"[*] sweeping {len(SEEDS)} seed terms; want {WANT} skills by installs, "
          f"max {MAX_PER_REPO or 'unlimited'}/repo "
          f"(skipping {len(skip)} already loaded) -> {OUT_DIR}", flush=True)
    candidates = ranked(pool)
    print(f"[*] {len(candidates)} distinct candidates ranked", flush=True)

    # Group by repo so a repo publishing 30 skills is cloned once, not 30 times,
    # then cap each repo's contribution. Entries arrive install-ranked, so the cap
    # keeps each publisher's most-installed skills and drops its long tail.
    by_repo = {}
    for sid, src, skill_id, installs in candidates:
        entries = by_repo.setdefault(src, [])
        if MAX_PER_REPO and len(entries) >= MAX_PER_REPO:
            continue
        entries.append((sid, skill_id, installs))
    if MAX_PER_REPO:
        print(f"[*] {sum(len(v) for v in by_repo.values())} candidates after the "
              f"{MAX_PER_REPO}/repo cap, across {len(by_repo)} repos", flush=True)

    led = packs = None
    # bundle_identity -> the slug that supplied it, this run first, then the
    # ledger's memory of earlier runs (a renamed repo's first name may have been
    # skipped as unchanged, so this run never cloned it).
    taken, known, dupes = {}, {}, 0
    if LEDGER_SOURCE:
        led = corpus_ledger.load()["skills"]
        packs = corpus_ledger.pack_versions()
        known = corpus_ledger.identities(led, LEDGER_SOURCE)
        print(f"[*] ledger: {len(led)} skills known, "
              f"{sum(1 for k in led if k.startswith(LEDGER_SOURCE + '/'))} from this source",
              flush=True)

    rescores = ()
    if led is not None:
        rescores = corpus_ledger.pick_rescores(
            led, LEDGER_SOURCE, packs,
            keys=[f"{LEDGER_SOURCE}/{slug_for(sid)}"
                  for entries in by_repo.values() for sid, _, _ in entries])
        print(f"[*] revisit budget: {len(rescores)} pack-moved/TTL revisits "
              f"(REVISIT_MAX={corpus_ledger.REVISIT_MAX}), least recently scanned first",
              flush=True)
    budget = corpus_ledger.Budget(WANT, rescores)
    manifest, skipped = [], 0
    tmp = tempfile.mkdtemp(prefix="sg-skillssh-")
    try:
        for repo, entries in by_repo.items():
            if budget.full():
                break

            # Ledger pass, cheapest first. Everything decidable without the
            # network is decided here; `ls-remote` runs once per repo, and only
            # if some bundle in it is still undecided. A rescore revisit the
            # budget did not pick is undecided too: if its repo moved, it is a
            # drift revisit, and those are never capped.
            if led is not None:
                pending, head_needed = [], False
                for sid, skill_id, installs in entries:
                    key = f"{LEDGER_SOURCE}/{slug_for(sid)}"
                    fetch, why = corpus_ledger.decide(key, led.get(key), packs,
                                                      repo_head=None, source=LEDGER_SOURCE)
                    if fetch and (corpus_ledger.kind_of(why) != "rescore" or key in rescores):
                        pending.append((sid, skill_id, installs, why))
                    else:
                        head_needed = True
                        pending.append((sid, skill_id, installs, None))
                if head_needed:
                    head = corpus_ledger.repo_head(repo)
                    resolved = []
                    for sid, skill_id, installs, why in pending:
                        if why is not None:
                            resolved.append((sid, skill_id, installs, why))
                            continue
                        key = f"{LEDGER_SOURCE}/{slug_for(sid)}"
                        fetch, why = corpus_ledger.decide(key, led.get(key), packs,
                                                          repo_head=head, source=LEDGER_SOURCE)
                        if not fetch:
                            skipped += 1
                        elif budget.admits(corpus_ledger.kind_of(why), key):
                            resolved.append((sid, skill_id, installs, why))
                    pending = resolved
                if not pending:
                    continue                     # whole repo already seen and unchanged
                entries = [(sid, skill_id, installs) for sid, skill_id, installs, _ in pending]
                reasons = {sid: why for sid, _, _, why in pending}
            else:
                reasons = {}

            repo_dir = os.path.join(tmp, repo.replace("/", "__"))
            if not clone(repo, repo_dir):
                print(f"    - {repo:<40} SKIP (clone failed)")
                continue
            sha = head_sha(repo_dir)
            for sid, skill_id, installs in entries:
                if budget.full():
                    break
                slug = slug_for(sid)
                if slug in skip:
                    continue
                bundle = find_bundle(repo_dir, skill_id)
                if not bundle:
                    print(f"    - {sid:<50} SKIP (no SKILL.md)")
                    continue
                skill_path = os.path.relpath(bundle, repo_dir)
                ident = corpus_ledger.bundle_identity(sha, skill_path)
                twin = (taken.get(ident) or known.get(ident)) if ident else None
                if twin and twin.rsplit("/", 1)[-1] != slug:
                    dupes += 1
                    print(f"    - {sid:<50} SKIP (same commit and path as {twin}: renamed repo)")
                    continue
                dest = os.path.join(OUT_DIR, slug)
                if not copy_bundle(bundle, dest):
                    print(f"    - {sid:<50} SKIP (over caps / no SKILL.md)")
                    continue
                budget.took(corpus_ledger.kind_of(reasons.get(sid)))
                if ident:
                    taken[ident] = slug
                manifest.append({
                    "slug": slug,
                    "dir": f"{OUT_NAME}/{slug}",
                    "source": repo,
                    "skill_id": skill_id,
                    "skill_path": skill_path,
                    "commit": sha,
                    "installs": installs,
                    "registry": "skills.sh",
                    "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                })
                note = f"  [{reasons[sid]}]" if reasons.get(sid) else ""
                print(f"[{budget.total:>3}] {sid:<50} OK  ({installs:,} installs){note}")
            shutil.rmtree(repo_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    with open(os.path.join(OUT_DIR, "_manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    tail = f", {skipped} skipped as already-seen-and-unchanged" if LEDGER_SOURCE else ""
    tail += f", {dupes} skipped as duplicates of another listed repo" if dupes else ""
    print(f"\n[done] {budget.total} bundles saved ({budget.summary()}){tail} -> {OUT_DIR}")
    if LEDGER_SOURCE:
        print("[*] record the results afterwards: "
              f"corpus_ledger.py record --source {LEDGER_SOURCE} --raw-dir <RAW_DIR> "
              f"--manifest {os.path.join(OUT_DIR, '_manifest.json')}")


if __name__ == "__main__":
    main()
