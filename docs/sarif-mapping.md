# SARIF 2.1.0 mapping

How surfaceguard concepts land in a SARIF log (`scan --format sarif`), and which
of those choices are contracts a consumer may rely on.

The emitter lives in [`pkg/report/sarif.go`](../pkg/report/sarif.go); the wire
format is pinned by golden files and validated against the vendored official
schema in `pkg/report/testdata/` (offline — the test suite never needs the
network).

---

## Document shape

```
sarifLog
└── runs[0]
    ├── tool.driver         name, version, informationUri, rules[]
    ├── taxonomies[0]       OWASP Agentic Skills Top 10 (AST01–AST10)
    ├── originalUriBaseIds  SRCROOT → what URIs are relative to
    ├── results[]           one per finding, waived ones included but suppressed
    └── properties          verdict, risk_score, risk_tier, counts
```

One run per scan. No timestamps are emitted anywhere: two scans of an unchanged
bundle produce byte-identical logs, so a diff always means a real change.

## Severity → `level`

SARIF has three levels; surfaceguard has five severities. The raw value is kept
in `properties.severity` so nothing is lost.

| surfaceguard | SARIF `level` |
|---|---|
| `critical` | `error` |
| `high` | `error` |
| `medium` | `warning` |
| `low` | `note` |
| `info` | `note` |

`results[].level` is the severity of **that hit** — after any context demotion.
`rules[].defaultConfiguration.level` is the rule's own severity, undemoted, and
is the worst severity that rule reached in the run. A demoted hit also carries
`properties.demoted_by` and `properties.original_severity`, so a reader sees
the judgment rather than a quietly lower number.

## Findings → `results[]`

| SARIF | Source |
|---|---|
| `ruleId` / `ruleIndex` | `Finding.RuleID`, resolved against the sorted `rules[]` |
| `message.text` | `Finding.Title` |
| `locations[].physicalLocation.artifactLocation.uri` | `Finding.File` behind the scanned path, relative to the working directory, with `uriBaseId: "SRCROOT"` ([details](#artifact-uris)) |
| `locations[].physicalLocation.region.startLine` / `endLine` | `Finding.StartLine` / `EndLine` (`endLine` omitted when equal) |
| `region.startColumn` / `endColumn` | `Finding.Column` / `EndColumn` — 1-based characters, `endColumn` exclusive per the SARIF spec, both omitted when the finding carries no column |
| `region.snippet.text` | `Finding.LineText`, the matched source line, omitted when empty |
| `properties.severity`, `.confidence`, `.engine`, `.layer`, `.ast` | the finding's own fields |

Columns and the snippet are what make a viewer highlight the matched span
rather than the whole line, and let one that does not have the source file
still show what matched. They do **not** enter the fingerprint (below): a
finding that shifts sideways on its line is the same finding.

`rules[]` is built from the findings themselves — they carry title, rationale,
fix and AST ids — so an external `--rulepack` needs no special handling, and the
array is sorted by id and deduplicated.

`rules[].helpUri` points at the OWASP page for the rule's first AST id;
`fullDescription` is the rule's rationale and `help` its suggested fix.

## `partialFingerprints`

Key `surfaceGuard/v1`, value the first 8 bytes of
`sha256(ruleId | file | whitespace-normalized excerpt)`.

**The line number is deliberately excluded.** Inserting a paragraph above a
finding must not close its alert and open an identical one. Reflowing the
matched text is likewise ignored, since whitespace is normalized out. Two
identical hits in the same file are disambiguated by a deterministic occurrence
counter, so they stay two alerts rather than collapsing into one.

The key is versioned: a change to how the fingerprint is computed will land as
`surfaceGuard/v2` rather than silently re-opening every existing alert.
The rename from the pre-0.5 key is itself such a change: alerts opened under it
are re-keyed once, which is why it happened before anyone consumed the output.

## OWASP taxonomy

`runs[].taxonomies[0]` describes all ten risks (`isComprehensive: true`) with a
fixed GUID, populated from `model.ASTAll()` — the single place the catalog is
defined.

- `rules[].relationships[]` → `kinds: ["relevant"]`, targeting the taxa the rule maps to.
- `results[].taxa[]` → the same references, per finding.
- `rules[].properties.tags` → `["security", "AST01", …]`. The `security` tag is
  what makes GitHub treat the alert as a security finding; the ids are there for
  consumers that ignore `taxonomies[]`.

An id outside the catalog (possible via `--rulepack`) stays visible in `tags`
but is not given a taxa reference, so no index ever dangles.

## Waivers → `suppressions`

A finding waived by `.surfaceguard.yaml` policy is **emitted, not dropped**:

```json
"suppressions": [{ "kind": "external", "justification": "reviewed: internal mirror" }]
```

`external` is SARIF's value for "suppressed outside the tool's own
configuration", which is what a policy waiver is. The justification is the
waiver's `reason`. Run-level `counts` continue to exclude waived findings, so
gating behavior is unchanged — the waiver is visible to review without
re-entering the verdict.

## Run properties

`runs[].properties` carries `verdict` (`pass`/`warn`/`fail`), `risk_score`,
`risk_tier`, and `counts` (waived excluded).

## Exit codes and CI gating

The format never changes the verdict; `--format sarif` exits exactly as `text`
and `json` do.

| Code | Meaning | In CI |
|---|---|---|
| `0` | pass or warn | job proceeds |
| `1` | verdict **fail** | gate the build here |
| `3` | usage error | fix the workflow — not a finding |
| `4` | internal error | fix or report — not a finding |

Because `1` is a *finding* and `3`/`4` are *broken workflows*, treat them
differently: the bundled GitHub Action uploads the SARIF and then fails on `1`,
but fails immediately on `3`/`4` rather than reporting a clean scan. If you wire
it by hand, put `continue-on-error: true` on the scan step, upload, then assert
the outcome — otherwise a failing scan never delivers the findings that explain
the failure.

## Artifact URIs

`Finding.File` is relative to the scanned bundle; the JSON output keeps it that way. In SARIF the CLI puts the
scanned path in front of it, relative to the **working directory**: scanning `./skills/foo` reports
`skills/foo/SKILL.md`. `originalUriBaseIds.SRCROOT` is then `./`.

The path has to be in the URI because GitHub code scanning ignores `originalUriBaseIds`. Measured on 2026-12-27
with a real upload of the same two results in three forms:

| `SRCROOT` | `uri` | Path GitHub recorded |
|---|---|---|
| `testdata/malicious` | `SKILL.md` | `SKILL.md` (no such file) |
| `testdata/malicious/` | `SKILL.md` | `SKILL.md` (no such file) |
| `./` | `testdata/malicious/SKILL.md` | `testdata/malicious/SKILL.md` |

- **Run the scan from the repository root**, as the action does. A step that changes `working-directory` gets
  paths relative to that directory, which GitHub cannot link.
- A path **outside** the working directory has no repository-relative form. Its URIs stay relative to the
  scanned path, recorded in `SRCROOT`.
- A single file scanned under a name other than `SKILL.md` is still reported as `SKILL.md`.
- Fingerprints do not include the added prefix.
- Library callers set `report.Options.URIPrefix`; without it, URIs stay relative to `Source`.

## Many bundles in one log

When `scan` covers more than one bundle (a folder of skills, several paths, or
`--installed`), the log is still **one run**, so a repository of skills uploads
as a single code-scanning analysis. Several runs under one category would
overwrite each other.

- **URIs follow the same rule as a single bundle** ([above](#artifact-uris)):
  they start at the working directory, so a finding in `skills/foo/SKILL.md`
  carries that whole path whether the scan was given `.` or `skills`.
- **Every result carries `properties.bundle`**, the bundle's directory relative
  to the root. It still identifies the skill when a finding has no location.
- **Fingerprints hash the path relative to the discovery root**, so the same rule and excerpt in
  two bundles stay two alerts.
- **`tool.driver.rules[]` lists each rule once** for the whole set.
- **A bundle that could not be loaded** has no results. It is reported in
  `invocations[0].toolExecutionNotifications` at level `error`, with
  `executionSuccessful: false`, so it can't read as "scanned clean".
- **Run properties** are `mode: "multi"`, `verdict` (the worst of the set, where
  a load error counts as `fail`), `risk_score_max`, `counts`, `bundles` and
  `errors`.
