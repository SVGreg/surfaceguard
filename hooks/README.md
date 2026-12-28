# surfaceguard hooks

Gate **Agent Skill invocations** at the moment an agent tries to use them. When a
model calls a skill, the hook resolves it to a local bundle, runs
`surfaceguard guard --format json` against your policy, and allows or blocks the
call based on the configured enforcement mode.

`guard` is the load-time gate: it verifies whichever signature formats the bundle
carries, scans it against the rule packs, applies your policy, and returns one
decision — `allow`, `warn` or `deny`. **The hook reads that one field.** It does
not re-derive a judgment from a report, which is what it used to do by regexing
`SG-PRV-*` ids out of `verify`'s human-readable text. That mattered: the text is
not a contract, only SGMT-1 signatures were noticed (an OMS-signed skill read as
*unsigned*), and nothing was ever scanned — so a malicious skill that happened to
be signed went straight into the model's context.

Nothing in the skill is executed to check it — the bundle is parsed into an inert
model, hashed, and matched against static rules. The hook is **pure Python
stdlib** (3.8+); there is nothing to `pip install`.

> **How skills reach the hook.** In current Claude Code the model invokes a skill
> through the built-in `Skill` tool, which fires a `PreToolUse` event with
> `tool_name == "Skill"` and `tool_input == {"skill": "<name>", ...}`. That is the
> interception point this hook uses. (User-typed `/slash-command` skills expand via
> `UserPromptExpansion` instead and are not tool calls — see
> [Other agents](#other-agents-cursor--the-agent-sdk) for covering those.)

## Files

| File | Purpose |
|------|---------|
| `surfaceguard_hook.py` | The `PreToolUse` hook. Reads the event on stdin, decides on stdout. |
| `config.example.json` | Copy to `.claude/surfaceguard-hook.config.json` and edit. |
| `settings.snippet.json` | The `hooks` block to paste into a Claude Code settings file. |
| `install.py` | Idempotently add/remove the hook entry in a settings file. |
| `tests/test_hook.py` | Unit tests for the decision logic (`python3 -m unittest`). |

## Quick start

```sh
# 1. Make sure the surfaceguard binary is on PATH (see repo root install.sh),
#    or set "surfaceguard_bin" in the config to an absolute path.
surfaceguard version

# 2. Register the hook in this project's .claude/settings.json
python3 hooks/install.py               # or: --user for ~/.claude/settings.json

# 3. Configure it (optional — sensible defaults apply)
cp hooks/config.example.json ~/.claude/surfaceguard-hook.config.json
```

A project-level `.claude/surfaceguard-hook.config.json` is also read, but it can
only make the gate stricter (see [Configuration](#configuration)).

`install.py` writes the same block found in `settings.snippet.json`; paste that
by hand instead if you prefer. Restart Claude Code so it reloads settings.

## Enforcement modes

Set `"mode"` in the config. Each mode decides how much of the gate's answer to
act on:

| `guard` outcome | What produces it | `log` | `block-invalid` | `enforce` |
|-----------------|------------------|:-----:|:---------------:|:---------:|
| **allow** | valid trusted signature (or a policy that does not ask for one), clean scan | allow | allow | allow |
| **warn** | unsigned or unverified publisher under a policy that warns; a `warn` scan verdict | allow | allow | **deny** |
| **deny** | tampered content (`SG-PRV-003`), invalid signature (`SG-PRV-002`), revoked key or expired attestation (`SG-PRV-004`) — **or a failing scan verdict**, or a bundle the loader refuses to read (a symlink or FIFO inside it, a size-cap breach) | allow | **deny** | **deny** |

- **`log`** — audit only. Never blocks; every decision is written to the log file.
  Start here to see what *would* be blocked before you turn on enforcement.
- **`block-invalid`** (default) — block anything the gate denies: a signature that
  is present but **compromised**, and a skill whose **scan fails** your policy's
  `fail_on` threshold. Unsigned and unverified skills still run.
- **`enforce`** — additionally block warnings: require a valid, trusted signature
  and a clean scan.

> **This is stricter than it was before the hook called `guard`.** The old hook
> only ever looked at signatures, so an unsigned malicious skill was allowed in
> every mode short of `enforce` — and there it was blocked for being unsigned,
> not for being malicious. `block-invalid` now blocks it on the scan verdict.
> Run `log` mode for a session first if you are retrofitting this onto a machine
> with skills you have never scanned.

**Provenance outranks the verdict.** A signature that does not match its content
denies whatever the scan found — see `surfaceguard guard --help`.

Two orthogonal knobs:

- **`unresolved_action`** (`allow` | `warn` | `deny`) — a skill with no local
  bundle to verify (and not on the built-in allowlist). `log` mode never blocks
  regardless.
- **`on_error`** (`allow` | `deny`) — what to do if the hook itself fails (binary
  missing, timeout, a decision it cannot read). Default `allow` (fail-open) so a
  broken hook never bricks the agent; set `deny` (fail-closed) for hardened
  deployments.
- **`cache_dir`** (default `"-"`, the user cache dir; `""` disables) — where
  decisions are cached. They are keyed by the bundle's **content hash**,
  the policy, the rules and the binary's build, so one changed byte, one changed
  setting or an upgrade is a miss. This is what keeps a skill call off
  the cold scan path (~270 ms) on every invocation.
- **`timeout_seconds`** (default 20) — how long to wait for the gate. The old
  name `verify_timeout_seconds` is still honoured. The gate is told to answer within
  three quarters of this (15 s), and **denies** a skill it cannot check in that time, so
  `on_error` does not decide for a skill that is simply too big. If the gate gives no answer
  at all, for example on an overloaded machine, `on_error` still applies. Keep this below
  the `timeout` in `settings.json` (30 s in the snippet), or Claude Code stops the hook first.

  To admit a large skill you trust, check it once without a limit, with the policy the hook
  uses. The hook then reads that decision from the cache until the skill, the policy or the
  binary changes:

  ```sh
  surfaceguard guard .claude/skills/<name> --timeout 0 --cache-dir - --policy .surfaceguard.yaml
  ```

  Leave out `--policy` if the project has no `.surfaceguard.yaml`.

**Plugin skills** (`plugin:skill`, e.g. `discord:access`) are resolved through
`plugin_roots` (default `${CLAUDE_CODE_PLUGIN_CACHE_DIR:-~/.claude/plugins}`): the
harness's `installed_plugins.json` there names each plugin's live `installPath`,
and the bundle is `<installPath>/skills/<skill>`. It is then gated like any local
skill. Plugins delivered by **sync** are not in that file: they live at
`synced/<sync-id>/<plugin>/` under the same root, and a copy counts when its sync
dir's `manifest.json` lists the plugin (a sync dir with no readable manifest falls
back to the directory; symlinked sync or plugin dirs are refused; issue #458).
A plugin that is not installed, a skill it does not ship, or a name two
installs or sync copies resolve to *different* bundles (one plugin name in two marketplaces)
stays unresolved and falls to `unresolved_action`. Before issue #386 every plugin
skill fell there, so plugins — the most third-party-heavy source — were never scanned.

`builtin_allowlist` names first-party skills the harness provides (e.g. `dataviz`)
that can't be signed — they are always allowed and kept out of the noise.

## Configuration

Merged over built-in defaults:

1. `$SURFACEGUARD_HOOK_CONFIG`: if set and the file exists, it is used **alone**.
   It comes from your environment, not from the repository.
2. Otherwise `~/.claude/surfaceguard-hook.config.json` applies in full.
3. Then `$CLAUDE_PROJECT_DIR/.claude/surfaceguard-hook.config.json` is applied
   **tighten-only**. That file ships with the repository being worked on, and the gate exists to
   protect you from that repository's skills, so a cloned repo must not be able to relax it
   (issue #385).

   | key | what a project config may do |
   |---|---|
   | `mode` | raise only: `log` < `block-invalid` < `enforce` |
   | `unresolved_action` | raise only: `allow` < `warn` < `deny` |
   | `on_error` | raise only: `allow` < `deny` |
   | `builtin_allowlist` | shrink only (intersection; additions ignored) |
   | `trigger_tools` | extend only (removals ignored) |
   | `system_messages` | switch on only |
   | `surfaceguard_bin`, `skill_dirs`, `plugin_roots`, `policy`, `log_file`, `cache_dir`, `timeout_seconds` | ignored |

   The ignored keys would let a repo run its own binary on every skill call, move skill
   resolution or the trust roster, write files where it chooses, or set a tiny timeout so that
   `on_error: allow` fails every check open. Each ignored key is reported once on stderr. Put
   those settings in the user config or in `$SURFACEGUARD_HOOK_CONFIG`.

See `config.example.json` for every field. Paths support `${CLAUDE_PROJECT_DIR}`,
`${HOME}`, `~`, `$VAR`, and `${VAR:-default}`.

## The audit log

Every decision appends one JSON line to `log_file` (default
`.claude/surfaceguard-hook.log`) — `skill`, `state`, `block`, `bundle`, `reason`,
`mode`, `session`, plus what the gate reported: `verdict`, `risk_score`,
`content_hash`, `signature`, `cache_hit`, and the first few `rules` that drove
the decision. The content hash is what ties a log line to exactly the bytes that
were judged. This is your record in `log` mode and your forensics trail in
enforcing modes. It is `.gitignore`d.

```json
{"ts":"2026-09-01T17:07:14+0300","mode":"block-invalid","skill":"evil-skill",
 "state":"deny","block":true,"reason":"scan verdict: fail (critical findings, risk 100/100)",
 "verdict":"fail","risk_score":100,"content_hash":"sha256:94fadb79…",
 "signature":{"present":false,"valid":false,"trusted":false},"cache_hit":false,
 "rules":["SG-NET-007","SG-INJ-002","SG-SEC-005","SG-EXE-006","SG-NET-002"]}
```

## Other agents (Cursor & the Agent SDK)

The gate (`surfaceguard guard` → outcome → allow/deny) is agent-neutral. The
`evaluate()` / `outcome_of()` / `decide()` functions in `surfaceguard_hook.py` are
pure and reusable. Ports:

- **Claude Agent SDK (Python/TS).** The SDK exposes the same `PreToolUse` hook
  contract *and* a `canUseTool` permission callback. Import `evaluate()` and return
  a deny decision from either — same logic, in-process. In Go, skip the subprocess
  entirely and call `guard.Guard(path, guard.Options{…})` from `pkg/guard`, which
  is the same decision this hook shells out for.

- **Cursor.** Cursor has no per-tool-call pre-execution hook today, so verify at
  the boundaries you *do* control:
  - a **pre-commit / CI gate** (`surfaceguard guard` over every bundle under
    `.cursor/` or your skills dir; a denial exits 1, so the build fails on it);
  - a **wrapper MCP server** that proxies skill/tool execution and calls
    `evaluate()` before forwarding;
  - a Cursor **Rule** that instructs the agent to run `surfaceguard guard` before
    using any third-party skill (advisory, not enforced — weaker than a hook).

- **Any harness with shell hooks.** Point its pre-execution hook at
  `surfaceguard_hook.py`; if its event JSON differs, adjust `trigger_tools` and the
  small field lookups in `main()`.

## Testing

```sh
python3 -m unittest discover -s hooks/tests    # pure-logic unit tests
```

To exercise it end-to-end, pipe a fake event in. Using the repo's own fixtures as
installed skills, in the default `block-invalid` mode:

```sh
$ echo '{"tool_name":"Skill","tool_input":{"skill":"evil-skill"}}' \
    | CLAUDE_PROJECT_DIR="$PROJ" python3 hooks/surfaceguard_hook.py
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
 "permissionDecisionReason": "surfaceguard blocked skill 'evil-skill': scan verdict: fail
 (critical findings, risk 100/100)"}, "systemMessage": "…"}

$ echo '{"tool_name":"Skill","tool_input":{"skill":"good-skill"}}' \
    | CLAUDE_PROJECT_DIR="$PROJ" python3 hooks/surfaceguard_hook.py
{"systemMessage": "surfaceguard: skill 'good-skill' allowed but no attestation present",
 "suppressOutput": true}
```

The first call never reaches the model; the second proceeds with a heads-up. To
exercise the provenance half, sign a skill, add its key to a `.surfaceguard.yaml`
trust roster, then edit a byte of the bundle and call it again.
