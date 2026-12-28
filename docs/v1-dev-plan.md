# surfaceguard — v1.0 Development Plan (execution tracker)

> **What this file is.** The executable breakdown of `docs/v1-dev-roadmap.md` into tasks that
> consecutive agent sessions can pick up, finish, and tick off. The roadmap says *what and why*;
> this file says *what is next, what it depends on, and how we know it is done*.
>
> **Who writes it:** `/sg-plan` (planning only — never code).
> **Who executes it:** `/sg-develop` (one task per cycle, one PR per cycle, merged once CI is green).
> **Only open work lives here.** When a milestone completes, collapse it to one line on the board;
> its cards, PR numbers and decisions are in git history, the code and the docs it shipped.

## How to read a task

Every task is one PR and one session's work. A task row is:

| Field | Meaning |
|---|---|
| **ID** | `M<milestone>-<nn>`, stable forever. Never renumber or reuse; a dropped task's id stays retired. |
| **Status** | `todo` · `in-progress` · `done` · `blocked` · `owner` · `dropped` |
| **Deps** | Task IDs that must be `done` first. Empty = startable now. |
| **PR** | Set by `sg-develop` when it opens the PR; the row flips to `done` when that PR merges. |

`blocked` = waiting on an external answer (record what, in the card).
`owner` = needs a human with credentials/accounts (marketplace publish, demo repo, key material).
`sg-develop` never picks `blocked` or `owner` rows; it reports them instead.

**Planning horizon.** Only the current and next milestone are expanded into full task cards.
Later milestones stay as task titles until `/sg-plan` expands them, re-checking the repo first.

**Numbering.** Milestones use the roadmap's M3–M8 (plus the owner-requested M9); the old ladder in
`docs/surfaceguard-design.md §14` is retired. Version labels are `release-please`'s call.

---

## 1. Milestone board

| Milestone | Theme | Status |
|---|---|---|
| **M3** | SARIF output + CI surface | done except M3-08 (owner) and M3-09 |
| **M4** | OMS + Sigstore keyless interop (keyless is the separate `keyless/` module) | **complete** |
| **M5** | Load-time / install-time gate (`guard`, verdict cache, hook) + skill cards | **complete** |
| **M6** | Taint analysis engine | **in progress** — planned, nothing shipped; start with M6-11 and M6-10 |
| **M7** | LLM / semantic engine (opt-in) | needs `/sg-plan` |
| **M8** | Hardening (parallel) | needs `/sg-plan` |
| **M9** | Multi-skill discovery + installed-skill scan (`scan <path>...`, `--installed`, `locations`) | **complete** |
| **D** | Distribution track (parallel) | open rows below |

---

## 2. Cross-cutting definition of done

Applies to **every** task; `sg-develop` checks it before opening any PR. From roadmap §2.

- [ ] `gofmt -l .` empty · `go vet ./...` · `go test ./...` green
- [ ] Exit-code smoke: `scan testdata/malicious` → 1, `scan testdata/benign` → 0
- [ ] Backwards compatible: `scan`/`sign`/`verify` CLI surface and JSON shape are additive-only
- [ ] `ast_references` survives into every output format the task touches
- [ ] Any new network dependency ships its offline path **in the same task**
- [ ] Docs updated in the same PR (roadmap §2: docs ship with the feature)
- [ ] Rule-pack edits bump that pack's `version:` (CLAUDE.md / design §8.1)
- [ ] Perf budget intact: `scan` well under a second on a typical bundle; cached `verify` in
      single-digit ms

---

## M3 — open items

| ID | Task | Status | Deps | PR |
|---|---|---|---|---|
| M3-08 | Public demo repo showing findings in the Security tab | owner | M3-06 | |
| M3-09 | Artifact URIs resolvable from the repo workspace (GitHub alert linking) | done | M3-06 | #481 |
| M3-10 | Action uploads with `codeql-action/upload-sarif@v4` | in-progress | — | #484 |

### M3-09 — Repo-workspace-relative artifact URIs
**Why this exists.** Findings carry **bundle**-relative paths (`SKILL.md`, `scripts/setup.sh`), not
repo-relative ones, so a bundle scanned at `./skills/foo` yields `SKILL.md` — which GitHub resolves
against the checkout root and fails to link. M3-01 emits the SARIF-standard escape hatch
(`uriBaseId: SRCROOT` + `originalUriBaseIds`), but whether GitHub's uploader honours it must be
confirmed against a real upload, not assumed.
**Deliverables.** Confirm behavior with an actual code-scanning upload during M3-06; if the base id
is ignored, prefix result URIs with the scanned path (an emitter option, not a change to
`Finding.File`, which stays bundle-relative for the JSON contract).
**Acceptance.** An alert in the Security tab links to the correct file in the repo tree.

### M3-10 — Move the upload step to CodeQL Action v4
**Why this exists.** Follow-up from M3-09: its real upload printed GitHub's notice that CodeQL Action v3 is
deprecated in December 2026. `action.yml` pins `upload-sarif@v3`, so every consumer of our action sees it.
**Deliverables.** `@v4` in `action.yml` and anywhere else the repo or README shows v3.
**Acceptance.** `grep -rn 'codeql-action.*@v3' action.yml .github README.md docs` finds nothing outside this card, and a real
upload with v4 records alerts.

### M3-08 — Public demo (owner)
**Goal.** Close out M3 publicly.
**Blocked on the owner:** a public repo + Advanced Security enabled. Deliverable is a screenshot
or link in the M3 wrap-up showing findings with AST refs and a suppressed waiver.

---

## M6 — Taint analysis engine

Follow data from a **source** (secret, downloaded or decoded content) to a **sink** (exec, network, file
write) inside a bundle's scripts, across files, offline and without running anything.

| ID | Task | Status | Deps | PR |
|---|---|---|---|---|
| M6-11 | `guard`'s decision cache misses when the rules change | done | — | #480 |
| M6-10 | Spike: rule ids, parser choice, false-positive model → `docs/design-note-taint.md` | todo | — | |
| M6-12 | Fixture corpora: known-malicious, evasion and known-good flows | todo | M6-10 | |
| M6-01 | Source / sink / sanitizer model in YAML, and the propagation core | todo | M6-10 | |
| M6-15 | Flow steps in findings: JSON, text and SARIF `codeFlows` | todo | M6-01 | |
| M6-09 | JavaScript/Node frontend, one file at a time; ships the first rule (decoded → exec) | todo | M6-01, M6-12 | |
| M6-13 | JavaScript flows across files, including imports into the bundle's own `node_modules/` | todo | M6-09, M6-15 | |
| M6-03 | Python frontend | todo | M6-09 | |
| M6-02 | Shell frontend | todo | M6-09 | |
| M6-14 | Secret → network rule that stays quiet on ordinary API clients | todo | M6-03, M6-02 | |
| M6-16 | Remaining threats: fetched → file write, agent context → request body | todo | M6-14 | |
| M6-04 | Instruction-flow analysis over `SKILL.md` | todo | M6-13, M6-14 | |
| M6-05 | Lethal-Trifecta detector | todo | M6-04, M6-16 | |
| M6-06 | Confidence integration, conservative defaults, `--strict` | todo | M6-05 | |
| M6-08 | Time and size budget on large bundles | todo | M6-13, M6-03, M6-02 | |
| M6-07 | Measured detection and false-positive rates, published | todo | M6-06, M6-08 | |

**Order.** The roadmap says shell and Python first. JavaScript goes first because the December 2026
skills.sh campaign was Node-only and split its chain across files. Python follows: it is the corpus's
largest script population. The static campaign rows in `docs/planned-rules.md` do not wait for M6.

**Measured before planning** (2026-12-27, pinned corpus, 1,037 `SKILL.md`; vendored trees excluded; `skillssh/` not
present on this machine). Counts are regex **co-occurrence in one file**, an upper bound on what a flow
rule could report, not a count of real flows:

| Language | Files | Bundles | Secret + network | Network + exec | Decode + exec |
|---|---:|---:|---:|---:|---:|
| Python | 2,568 | 188 | 105 files / 56 bundles | 35 / 18 | 2 / 2 |
| JavaScript | 1,249 | 60 | 63 / 21 | 15 / 6 | 7 / 3 |
| TypeScript | 317 | 19 | 3 / 2 | 1 / 1 | 0 |
| Shell | 225 | 83 | 32 / 16 | 9 / 5 | 1 / 1 |

Two consequences shape the cards. **Secret → network is what every API client does** (read a key from
the environment, send it in a header), so the 0.9 / high that design §5.8 gives it would fail ordinary
skills; M6-14 must judge the destination, not only the flow. **Decode → exec is rare**, so it ships first.

### M6-11 — Decision cache keyed by the rules
**Why this exists.** `guard.CacheKey` covers the bundle, policy, mode and options, but for the built-in
rules it only writes `rules:0,ctx:0`. Reproduced 2026-12-27: a build at `cdd300a` cached `pass` for a bundle
whose reference doc is a PDF; `main` with the same `--cache-dir` served that `pass` from cache, while without
the cache it **denies** on `SG-EVA-006`. The Claude Code hook caches on disk by default, so a rule upgrade
does not reach a skill that was already cached and has not changed. This affects every new rule, not only M6.
**Goal.** A decision is reused only by a build that would reach it the same way.
**Deliverables.** The key includes an identity for the detection logic: a digest of the embedded pack bytes
(which moves even if a `version:` bump is forgotten) and, for Go-side changes, the build info the toolchain
records (amended: the card first asked for a revision constant, which someone would have to remember to bump). Caller-supplied rules get a real digest or are documented as
uncacheable. Bump the key prefix so existing entries miss once. Correct the `guard --help` text and the
README sentence that lists what the key covers.
**Acceptance.** A test primes a `FileCache` under one rule identity and gets a miss under another; a test
fails if a pack byte changes and the key does not; `BenchmarkGuardCachedFile` stays in single-digit ms.

### M6-10 — Spike: settle what the engine rests on
**Goal.** Replace assumptions with decisions, then correct the cards below. Docs only.
**Deliverables.** `docs/design-note-taint.md`, answering:
1. **What each id means.** `SG-TAINT-001…005` have conflicting definitions: design §5.8 and
   `rule-verification.md` §5 define 001/002 by path shape and 003 as credential → network;
   `rule-verification.md` §7a and `planned-rules.md` define all five by threat, with 002 as secret → network and
   005 as decoded → exec. None has shipped. Recommended: the threat-based set, since path shape is a
   confidence input rather than a threat. Rewrite the losing definitions, give each id a full section, and
   allocate the next free id for the trifecta. The cards below name threats, not ids, until this lands.
2. **Parsers.** `CLAUDE.md` limits the core module to `cobra` and `yaml.v3`. Compare hand-written
   tokenizers with a pure-Go parser per language (candidates seen on the Go proxy: `mvdan.cc/sh/v3`,
   `github.com/tdewolff/parse/v2`, `github.com/odvcencio/gotreesitter`; the official tree-sitter binding needs cgo).
   Judge by packages actually linked, binary size, licence, behaviour on malformed input, and speed on the
   corpus's largest script (862 KB of JavaScript). Default to no new dependency; adding one needs the
   owner's decision, so mark the affected frontend `blocked` if it is the recommendation.
3. **What counts as a leak.** Read at least 30 of the secret + network files above and record what separates
   a normal API client from exfiltration: which variable, where it sits in the request, which host.
4. **Limits.** What the engine will not follow (dynamic property access, reflection, `eval`-built code) and
   what it reports when it gives up.
**Acceptance.** The note exists and answers all four; `grep -rn 'SG-TAINT-00' docs/` shows one meaning per id;
every M6 card below is confirmed or rewritten in the same PR.

### M6-12 — Fixture corpora
**Goal.** Something to measure recall against: the pinned corpus only measures false positives.
**Deliverables.** `pkg/scan/testdata/taint/{malicious,evasion,benign}/`, each case a small bundle plus an
`expect.yaml` naming the threat, the file and line of source and sink, or `none`. Malicious covers each threat
in JS, Python and shell, plus the campaign's doctor and tsconfig chains rebuilt from the published
descriptions. Evasion covers renamed variables, string concatenation, helper functions, a split across files,
and padding. Benign covers real API-client shapes. **Inert only**: dummy blobs, reserved hosts
(`example.invalid`), nothing downloaded from a real sample, and nothing ever run.
**Acceptance.** A test loads every case and fails on a missing or unparsable `expect.yaml`; each threat has at
least one malicious, one evasion and one benign case; the exit-code smoke is unchanged.

### M6-01 — Model and propagation core
**Goal.** A pack author can declare a flow rule in YAML, and the engine can evaluate it on a
language-neutral graph.
**Deliverables.** `pkg/taint`: a small intermediate form (assignments, calls, arguments, returns, imports)
and forward propagation with a bounded step count. Rules use `engine: taint` with `sources`, `sinks`,
`sanitizers` per language in a new `core-taint.yaml`. The loader **rejects an unknown `engine:`** and a rule
whose engine and match fields disagree: design §6.2 claims this today, but a probe pack with
`engine: taint` and a `taint:` block loads silently and reports nothing. A bundle with no script does no taint work.
**Acceptance.** Table tests over hand-built graphs cover a direct flow, one through a variable, one stopped by
a sanitizer, and a cycle that terminates; `--rulepack` with `engine: nonsense` exits 3 (as a bad `apiVersion` does today) with a message naming
the rule; the pinned corpus shows no finding difference.

### M6-15 — Flow steps in findings
**Goal.** A reader can follow the reported path without re-deriving it.
**Deliverables.** An additive `Finding.Flow` (`omitempty`: file, line, role, sanitized excerpt per step);
`--verbose` text output; SARIF `codeFlows`. The finding is reported at the sink. Steps go through the same
escaping and secret redaction as excerpts. `docs/sarif-mapping.md` updated.
**Acceptance.** A two-file flow validates against the vendored SARIF schema; JSON for a bundle without flows
is byte-identical to before; a step containing an ANSI escape or a secret is escaped or redacted.

### M6-09 — JavaScript/Node frontend, single file
**Goal.** The first rule users get: content that is decoded or downloaded and then executed.
**Deliverables.** A frontend for `javascript` and `typescript` covering `const`/`let` and destructuring,
`require`/`import` aliases (including `node:` specifiers), callbacks, `await`, and functions in the same file.
Sinks include `eval`, `new Function`, `child_process.*` and `runIn*Context` bare or as a member. Ships the
decoded → exec rule in `core-taint.yaml`. Unparsable input yields no flow and no panic.
**Acceptance.** All single-file JS fixtures match `expect.yaml`; a fuzz target runs 60 s without a panic; every pinned
corpus hit is read and listed in the PR as true or false.

### M6-13 — JavaScript across files
**Goal.** Catch a chain no single file shows.
**Deliverables.** Resolve relative and bare imports **inside the bundle only** (`scripts/x.mjs` →
`node_modules/<pkg>/index.js`, honouring `package.json` `main`/`exports`), and follow taint through exported
functions and values. Symlinks and `..` never leave the bundle. A flow entered from the skill's own script is not
capped by `CTX-VENDORED-DEPENDENCY` when its sink sits under `node_modules/`; a flow wholly inside a vendored
library still is. Coordinate with the campaign's cap row, which may ship first.
**Acceptance.** The doctor and tsconfig fixtures verdict `fail` **from the taint rule alone** (test runs only
`core-taint.yaml`); an import cycle terminates; pinned bundles with vendored trees keep their verdicts.

### M6-03 — Python frontend
**Goal.** The same threats in the corpus's largest script language.
**Deliverables.** Assignments, f-strings, `with`, `import … as`, functions in the same file, and imports of
sibling modules in the bundle. Sinks include `exec`, `eval`, `os.system`, `subprocess.*`; decoders include
`base64`, `zlib`, `marshal`.
**Acceptance.** Python fixtures match `expect.yaml`; fuzz target as in M6-09; every pinned corpus hit read and listed.

### M6-02 — Shell frontend
**Goal.** Flows through variables, pipes and command substitution.
**Deliverables.** Assignments, `$(…)`, pipes, here-docs, `source` of a bundled file, and fenced shell blocks in
`SKILL.md` and reference docs (reported at true file lines). `curl … | sh` already belongs to an existing rule;
a flow with the same sink line must not double the risk score.
**Acceptance.** Shell fixtures match `expect.yaml`; a bundle that today yields one finding for `curl … | sh` still yields
one; every pinned corpus hit read and listed.

### M6-14 — Secret → network
**Goal.** Report a stolen secret, not an authenticated request.
**Deliverables.** The rule, for all three frontends, using the signals M6-10 found. Expected shape: fires on
credential **files** (`~/.ssh`, `~/.aws`, browser stores), on the whole environment being sent, and on a secret
going to a host unrelated to it; a named API key in an auth header to its own service does not gate.
**Acceptance.** All secret → network fixtures match; of the bundles in the table's secret + network column, none
changes to `fail` unless the PR quotes the line and argues it is a true positive.

### M6-16 — Remaining flow threats
**Goal.** Ship the two backlog threats the frontends do not cover on their own.
**Deliverables.** Downloaded content written to a path the agent or shell later loads (agent config, shell
profiles, hooks, another skill), and agent context (conversation, clipboard, tool input) placed in an outbound
request body. An ordinary download saved to the working directory does not fire. If M6-10 finds that agent
context has no reliable static source in scripts, mark that half `blocked` on M7 with the reason.
**Acceptance.** Both threats' fixtures match `expect.yaml` in all three languages; every pinned corpus hit read and listed.

### M6-04 — Instruction flow
**Goal.** Connect what `SKILL.md` tells the agent to do with what the scripts do.
**Deliverables.** Extract the scripts and commands the prose says to run, and treat them as entry points, so
one instruction can hand its output to another ("save the page to X", then "run X"). Prose inside
documentary or prohibition context is not an entry point. No natural-language judgement beyond that: that is M7.
**Acceptance.** A fixture whose source and sink sit in two separate instructions is reported with both `SKILL.md`
lines; the same text under a "Don'ts" heading is not.

### M6-05 — Lethal-Trifecta detector
**Goal.** One explicit finding when sensitive data, untrusted content and outbound communication meet in one
flow. This is the roadmap's completion test for M6.
**Deliverables.** The rule under the id allocated in M6-10, listing all three legs as flow steps. It requires a
connected flow: 34 pinned bundles contain secret, network and exec primitives somewhere, so co-presence alone is noise.
**Acceptance.** Trifecta fixtures are reported with three legs; removing any one leg from a fixture removes the
finding; every pinned corpus hit read and listed.

### M6-06 — Defaults and `--strict`
**Goal.** Quiet by default, thorough on request.
**Deliverables.** Path length, sanitizers and unresolved steps lower confidence; the +0.2 corroboration
modifier from `rule-verification.md` §1.2 applies only here. `--strict` on `scan` and `guard`, plus a policy
field, also reports flows below the default threshold. Strictness is part of the decision cache key.
**Acceptance.** `--strict` output is a superset of default output on every fixture and on the pinned corpus; a
decision cached without `--strict` is not served with it.

### M6-08 — Budget on large bundles
**Goal.** The engine cannot be used to stall the load gate, or be silently skipped by padding.
**Deliverables.** Deterministic limits counted in bytes and steps, not wall time, so results are reproducible.
Hitting one is **reported** (which file, which limit), never silent. Separate from `guard`'s wall-clock limit
(#429), which denies a skill it cannot check in time: a slower engine would deny more honest large skills.
**Acceptance.** Benchmarks on `testdata/benign`, `clawhub/capability-evolver` and a padded fixture show taint adds
at most 25% to scan time; the padded fixture is either detected or reports the limit.

### M6-07 — Measurement
**Goal.** Close the milestone with numbers someone else can reproduce.
**Deliverables.** Detection rate per threat and language on the M6-12 fixtures, and the false-positive rate on
the pinned corpus with every hit judged; regenerated reports; a short README section stating what the
engine does not follow. Results on self-written fixtures are labelled as such.
**Acceptance.** One documented command reproduces the table; the trifecta detector fires on the malicious
fixtures; `core-taint` has no unexplained `fail` on the `orgs/` and `aws/` anchors.

## M7 — LLM / semantic engine, opt-in *(titles only)*

- M7-01 Pluggable backend interface, off by default, no network in the default path
- M7-02 Semantic intent analysis of `SKILL.md` (obfuscated intent, social framing, smuggling)
- M7-03 LLM-derived findings tagged in text / JSON / SARIF; never suppress a deterministic finding
- M7-04 Optional triage mode (rank/explain existing findings)
- M7-05 Reproducibility record (model + version + prompt hash) and a disabled-path no-change test
- Note: `/sg-llm-polish` is a self-checking no-op until M7-01 lands; it becomes live here.

## M8 — Hardening *(titles only, runs in parallel)*

- M8-01 Skill SBOM + dependency provenance, drift detection vs signed state (AST07)
- M8-02 Cross-platform reuse safety — divergent runtime semantics (AST10)
- M8-03 Evasion corpus fixture + detections (padding, multi-layer encoding, zero-width, homoglyphs)
- M8-04 Over-privilege analysis: declared `allowed-tools` vs capabilities actually exercised (AST03)

## D — Distribution track (parallel from M3)

| ID | Task | Status | Deps | PR |
|---|---|---|---|---|
| D-01 | GitHub Action published to the marketplace | owner | M3-06 | |
| D-02 | Install paths: Homebrew tap, container image (GoReleaser already ships binaries) | todo | — | |
| D-03 | Marketplace / awesome-list registry listings | owner | — | |
| D-04 | Writeup: "Scanning and signing Agent Skills against OWASP AST10" | todo | M3-07 | |
| D-05 | Standards watch: AAIF / agentskills.io / OpenSSF signing work | todo | — | |
| D-06 | Reference integration in a real agent runtime or skill loader | todo | M5-05 | |

`D-05` is recurring, not one-shot: `/sg-plan` re-checks it whenever it expands a milestone, and
`/sg-threat-research` may feed it.

### D-01 — Publish the action to the marketplace *(owner)*
**Everything a repo can do for this is done** (see the marketplace-readiness pass): the action is
hardened, `LICENSE` exists (the README claimed Apache-2.0 with no file, which the listing shows),
`branding` is set, the release workflow maintains the floating **`v0`** tag the `uses:` line in the
README and in the M3-06 card always assumed, and the demo workflow installs published releases on
both runner OSes so a broken asset name fails CI rather than a user's build.

**What only the owner can do,** because it needs the repo's Settings and a release page:
1. Releases → the latest release → **Edit** → tick *Publish this Action to the GitHub Marketplace*,
   accept the terms, pick the categories (Security / Code quality). The listing name is
   **`Agent Skill Security Scan`** — spelled out rather than the brand, because marketplace search
   is keyword-driven. Marketplace names must be unique, and the brand alone is crowded there by
   unrelated projects, which is why the listing spells out what the action does.
2. Confirm the listing renders: icon (shield/blue), description, and the README's Action section.
3. After the next release, check `v0` moved (the `major-tag` job) — that is the ref the listing's
   copy-paste snippet hands people.

Nothing in the repo blocks step 1 any more; it is a five-minute UI task.

---

## Deferred — not scheduled in any milestone

Carried over from the first-drop handoff; `/sg-plan` folds an item into a milestone when it is picked up.

- Keyfile encryption at rest — the private `.key` is plaintext at mode 0600 today (age vs secretbox undecided).
- Rule-pack signing + trust enforcement for external `--rulepack` packs (design §8.2).
- git-URL / tar / zip bundle sources — `skill.LoadBundle` reads a directory or a single `SKILL.md`.
- C-ABI / Python / Node / Rust bindings and a daemon mode.
- OSV/CVE dependency lookup (`SG-DEP-003`) — needs an offline path before it can ship.
