#!/usr/bin/env python3
"""surfaceguard PreToolUse hook for Claude Code.

Gate Agent Skill invocations at load time. When the model calls a skill via the
`Skill` tool, Claude Code fires a `PreToolUse` hook with `tool_name == "Skill"`
and `tool_input == {"skill": <name>, "args": ...}`. This script resolves that
skill name to a local bundle, runs `surfaceguard guard --format json` against the
project policy, and either allows the call or denies it with a reason —
depending on the configured enforcement mode.

The hook asks the binary for a *decision*, not for a report. `guard` verifies
whichever signature formats the bundle carries, scans it, applies the policy and
answers `allow` / `warn` / `deny`; the hook maps that one field onto its mode.
It used to run `verify` and re-derive a decision by regexing SG-PRV-* ids out of
human-readable text, which was fragile in three ways this replaces: the text is
not a contract, only SGMT-1 signatures were noticed (an OMS-signed skill read as
*unsigned*), and nothing was scanned — so a malicious but correctly-signed skill
was allowed straight into the model's context.

Nothing in the skill is executed here: `guard` parses the bundle into an inert
model, hashes it, and matches static rules. The hook is pure stdlib (Python
3.8+) so it runs anywhere Claude Code does, with no install step.

Contract (see https://code.claude.com/docs/en/hooks):
  * stdin  = JSON with tool_name, tool_input, cwd, permission_mode, ...
  * stdout = JSON `{"hookSpecificOutput": {"permissionDecision": "deny", ...}}`
             to block; empty (exit 0) to let the call proceed normally.
We deliberately never emit permissionDecision "allow": that would auto-approve
and short-circuit every other permission check. "Not blocking" == exit 0 silent.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

# Skills Claude Code / the harness provides that we can never sign or verify.
# They resolve to no local bundle; listing them keeps the audit log quiet and
# lets `enforce` mode allow first-party skills while still blocking unknown ones.
DEFAULT_BUILTIN_ALLOWLIST = [
    "artifact-design", "artifact-capabilities", "dataviz", "update-config",
    "keybindings-help", "verify", "code-review", "simplify", "loop", "schedule",
    "claude-api", "claude-in-chrome", "run", "init", "review", "security-review",
    "fewer-permission-prompts", "stock-sentiment-scan",
]

DEFAULT_CONFIG: Dict[str, Any] = {
    # "log" | "block-invalid" | "enforce"  (see decide() for exact semantics)
    "mode": "block-invalid",
    "surfaceguard_bin": "surfaceguard",
    # Trust roster (.surfaceguard.yaml). Relative paths resolve against the project.
    "policy": ".surfaceguard.yaml",
    # Where a skill name is resolved to a bundle dir, in priority order.
    "skill_dirs": [
        "${CLAUDE_PROJECT_DIR}/.claude/skills",
        "${HOME}/.claude/skills",
    ],
    # Where a "plugin:skill" name is resolved. Each root holds the harness's
    # installed_plugins.json, whose installPath says which copy of a plugin is
    # live (the cache also keeps old versions and marketplace catalogs). Same
    # root as pkg/locations/locations.yaml's claude-code plugin entries.
    "plugin_roots": [
        "${CLAUDE_CODE_PLUGIN_CACHE_DIR:-~/.claude/plugins}",
    ],
    "builtin_allowlist": DEFAULT_BUILTIN_ALLOWLIST,
    # Skill that resolves to no local bundle and is not built-in:
    #   "allow" | "warn" | "deny"
    "unresolved_action": "warn",
    # Hook/gate failure (binary missing, timeout, crash): "allow" | "deny".
    # Fail-open by default so a broken hook never bricks the agent; enforce
    # deployments should set this to "deny".
    "on_error": "allow",
    # Seconds to wait for `surfaceguard guard`, which is told to answer within
    # three quarters of it: a skill too big to check in time is then a deny, not
    # a hook error that on_error may allow (issue #429). The legacy key
    # "verify_timeout_seconds" is still honoured (see _timeout).
    "timeout_seconds": 20,
    # Decision cache directory. "-" means the user cache dir, "" disables it.
    # Decisions are keyed by the bundle's content hash, the policy, the
    # rules and the binary's build, so a changed byte, a changed policy or an
    # upgrade is a miss. It is what keeps the load path off
    # the ~270 ms cold scan on every skill call.
    "cache_dir": "-",
    "log_file": "${CLAUDE_PROJECT_DIR}/.claude/surfaceguard-hook.log",
    # Surface allow-with-warning / deny reasons to the user via systemMessage.
    "system_messages": True,
    # Tool names that carry a skill invocation. Kept configurable in case the
    # harness exposes skills under a different tool name.
    "trigger_tools": ["Skill"],
}

CONFIG_ENV = "SURFACEGUARD_HOOK_CONFIG"
CONFIG_BASENAME = "surfaceguard-hook.config.json"


def load_config() -> Dict[str, Any]:
    """Resolve the hook config over defaults.

    `$SURFACEGUARD_HOOK_CONFIG`, when it names a file, is authoritative and used
    alone: it comes from the user's environment, not from the repository. Without
    it, the user config (`~/.claude/…`) applies in full, and then the project
    config (`<project>/.claude/…`) may only **tighten** it (see
    _tighten_from_project).

    The project file used to win outright. In the deployment where the gate is a
    boundary at all (hook and config at user scope, protecting the user from the
    repo they open), a cloned repo could then set `mode: log`, allowlist its own
    skills, or point `surfaceguard_bin` at its own script, which would run on
    every skill call (issue #385). That is the CVE-2025-59536 trust inversion,
    in the tool that detects it.
    """
    cfg = dict(DEFAULT_CONFIG)
    env_path, project_path, user_path = _config_candidates()
    if env_path and os.path.isfile(env_path):
        cfg.update(_read_config(env_path))
        return cfg
    if os.path.isfile(user_path):
        cfg.update(_read_config(user_path))
    if os.path.isfile(project_path) and not _same_file(project_path, user_path):
        _tighten_from_project(cfg, _read_config(project_path), project_path)
    return cfg


def _read_config(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:  # pragma: no cover - defensive
        _stderr(f"surfaceguard-hook: ignoring bad config {path}: {exc}")
        return {}
    if not isinstance(data, dict):
        _stderr(f"surfaceguard-hook: ignoring bad config {path}: not a JSON object")
        return {}
    return data


def _same_file(a: str, b: str) -> bool:
    """True when the project config *is* the user config (project dir == ~)."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


# Strictness ranks for the keys a project config may raise. Higher is stricter.
_MODE_RANK = {"log": 0, "block-invalid": 1, "enforce": 2}
_ACTION_RANK = {"allow": 0, "warn": 1, "deny": 2}
_ON_ERROR_RANK = {"allow": 0, "deny": 1}


def _tighten_from_project(cfg: Dict[str, Any], project: Dict[str, Any], path: str) -> None:
    """Apply the project config's values only where they make the gate stricter.

    Accepted when stricter: `mode` (log < block-invalid < enforce),
    `unresolved_action` (allow < warn < deny), `on_error` (allow < deny),
    `system_messages` (only switched on), `builtin_allowlist` (only shrunk, by
    intersection), `trigger_tools` (only extended). Every other key is ignored
    with a notice: `surfaceguard_bin` (would run the repo's own binary),
    `skill_dirs`, `plugin_roots` and `policy` (would move resolution or the
    trust roster),
    `log_file` and `cache_dir` (would write where the repo says), and the
    timeouts (a tiny timeout with `on_error: allow` fails every check open).
    """
    ignored: List[str] = []
    for key, value in project.items():
        if key == "mode":
            if not _raise(cfg, key, value, _MODE_RANK):
                ignored.append(key)
        elif key == "unresolved_action":
            if not _raise(cfg, key, value, _ACTION_RANK):
                ignored.append(key)
        elif key == "on_error":
            if not _raise(cfg, key, value, _ON_ERROR_RANK):
                ignored.append(key)
        elif key == "system_messages":
            if value is True:
                cfg[key] = True
            elif value != cfg.get(key):
                ignored.append(key)
        elif key == "builtin_allowlist" and isinstance(value, list):
            cur = list(cfg.get(key, []))
            keep = set(value)
            if any(n not in cur for n in value):
                ignored.append(key + " (additions)")
            cfg[key] = [n for n in cur if n in keep]
        elif key == "trigger_tools" and isinstance(value, list):
            cur = list(cfg.get(key, []))
            cfg[key] = cur + [t for t in value if isinstance(t, str) and t not in cur]
            if any(t not in value for t in cur):
                ignored.append(key + " (removals)")
        else:
            ignored.append(key)
    if ignored:
        _stderr(f"surfaceguard-hook: project config {path} may only tighten the gate; "
                f"ignored: {', '.join(ignored)}")


def _raise(cfg: Dict[str, Any], key: str, value: Any, rank: Dict[str, int]) -> bool:
    """Set cfg[key] = value if value ranks at least as strict; report whether it held."""
    if not isinstance(value, str) or value not in rank:
        return False
    current = rank.get(str(cfg.get(key)), 0)
    if rank[value] < current:
        return False
    cfg[key] = value
    return True


def _config_candidates() -> List[str]:
    project = _project_dir()
    home = os.path.expanduser("~")
    return [
        os.environ.get(CONFIG_ENV, ""),
        os.path.join(project, ".claude", CONFIG_BASENAME),
        os.path.join(home, ".claude", CONFIG_BASENAME),
    ]


def _project_dir() -> str:
    return os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()


def expand(path: str) -> str:
    """Expand ${CLAUDE_PROJECT_DIR}, ${HOME}, ~ and other env vars in a path.

    `${VAR:-default}` takes the default when VAR is unset or empty, as in the
    shell and in locations.yaml; a leading `~` in the default is expanded too.
    """
    mapping = dict(os.environ)
    mapping.setdefault("CLAUDE_PROJECT_DIR", _project_dir())
    mapping.setdefault("HOME", os.path.expanduser("~"))

    def repl(match: "re.Match[str]") -> str:
        name = match.group(1) or match.group(4)
        if match.group(2) is not None:  # ${VAR:-default}
            return mapping.get(name) or os.path.expanduser(match.group(3))
        return mapping.get(name, match.group(0))

    expanded = re.sub(r"\$\{(\w+)(:-([^}]*))?\}|\$(\w+)", repl, path)
    return os.path.expanduser(expanded)


# --------------------------------------------------------------------------- #
# Decision model
# --------------------------------------------------------------------------- #

# The three outcomes `surfaceguard guard` returns. This is the whole of the
# gate's judgment: it has already weighed provenance against the scan verdict
# against the policy, so the hook reads one field instead of reconstructing that
# reasoning from finding ids.
ALLOW = "allow"
WARN = "warn"
DENY = "deny"
GUARD_OUTCOMES = (ALLOW, WARN, DENY)

# States the hook decides for itself, because they are about *the hook's* world
# — name resolution and subprocess failure — not about a bundle the gate saw.
UNRESOLVED = "unresolved"    # no local bundle found (and not a known built-in)
BUILTIN = "builtin"          # first-party skill on the allowlist
ERROR = "error"              # hook could not obtain a decision


@dataclass
class Decision:
    block: bool
    state: str
    skill: str
    reason: str = ""
    bundle: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Core logic (pure, unit-tested)
# --------------------------------------------------------------------------- #

def outcome_of(rc: int, out: str) -> Tuple[str, Dict[str, Any]]:
    """Read the outcome out of a `surfaceguard guard --format json` run.

    Returns (state, decision). The decision is the parsed JSON, kept whole for
    the audit log and for the deny reason. `guard` exits 0 for allow and warn
    and 1 for deny, and prints the decision either way; 3 and 4 are usage and
    internal errors, where there is no decision to read.

    The one field this reads — `outcome` — is the contract. Everything the old
    text-parsing classify() inferred (which SG-PRV ids appeared, whether a
    signature file existed) is the binary's job, and the binary already did it.
    """
    try:
        decision = json.loads(out)
    except ValueError:
        return ERROR, {}
    if not isinstance(decision, dict):
        return ERROR, {}
    state = decision.get("outcome")
    if state not in GUARD_OUTCOMES:
        return ERROR, decision
    # A deny must arrive as exit 1 and an allow/warn as exit 0. A disagreement
    # means we are talking to something that is not this contract, and guessing
    # which half to believe is how a gate silently stops gating.
    if (state == DENY) != (rc == 1):
        return ERROR, decision
    return state, decision


# Which outcomes each mode blocks.
#
# `guard` folds provenance, the scan verdict and the policy into one answer, so
# the modes now differ only in how much of that answer they act on:
#
#   log            audit only, never blocks
#   block-invalid  block a denial — a signature that is present but compromised
#                  (tampered, invalid, revoked), or a failing scan verdict
#   enforce        additionally block a warning — an unsigned or unverified
#                  skill, or a warn-level verdict
#
# This preserves the old mapping for every provenance state (a compromised
# signature denies, a missing one warns under the default policy) and adds what
# the text-parsing version could not see at all: the scan. A malicious skill is
# now blocked at load in block-invalid, not just an unsigned one in enforce.
_BLOCKED_BY_MODE = {
    "log": set(),
    "block-invalid": {DENY},
    "enforce": {DENY, WARN},
}


def decide(state: str, mode: str, unresolved_action: str) -> Tuple[bool, str]:
    """Return (block, reason) for an outcome under a mode. Pure function."""
    if state in (ALLOW, BUILTIN):
        return False, ""
    if state == UNRESOLVED:
        if mode == "log":
            return False, ""
        if unresolved_action == "deny":
            return True, "no local bundle found to verify this skill"
        return False, ""  # allow / warn
    if state == ERROR:
        return False, ""  # error handling is applied by the caller via on_error
    return state in _BLOCKED_BY_MODE.get(mode, set()), ""


# --------------------------------------------------------------------------- #
# Skill resolution & verification (I/O)
# --------------------------------------------------------------------------- #

def resolve_bundle(skill: str, skill_dirs: List[str]) -> Optional[str]:
    """Find the bundle dir for a skill name (a dir containing SKILL.md).

    The name arrives in the model's tool call, so it is untrusted: it must be a
    single path component. `os.path.join(base, "/tmp/x")` discards `base`
    entirely and `../x` walks out of it, either of which made the hook gate a
    directory that is not the skill the agent is about to load.
    """
    if not _is_plain_name(skill):
        return None
    for base in skill_dirs:
        cand = os.path.join(expand(base), skill)
        if os.path.isfile(os.path.join(cand, "SKILL.md")):
            return cand
    return None


def resolve_plugin_bundle(skill: str, plugin_roots: List[str]) -> Optional[str]:
    """Find the bundle dir for a plugin-namespaced skill ("plugin:skill").

    The harness records each installed plugin in `<root>/installed_plugins.json`
    as `"<plugin>@<marketplace>": [{"installPath": ...}, ...]`, and loads the
    skill from `<installPath>/skills/<skill>/SKILL.md`. That file — not a glob
    over the cache — is the authority: the cache keeps superseded versions and
    the marketplaces dir holds catalog copies that are not what loads. Plugins
    delivered by sync are not in that file; `_synced_candidates` finds them
    through each sync dir's own manifest (issue #458).

    Both halves of the name are untrusted (they come from the model's tool
    call) and must each be a single path component. Two installs that resolve
    to *different* bundles (one plugin name in two marketplaces) are ambiguous:
    the gate cannot know which one loads, so the name stays unresolved and
    `unresolved_action` decides, exactly as before plugins were resolved.
    """
    plugin, sep, name = skill.partition(":")
    if not sep or not _is_plain_name(plugin) or not _is_plain_name(name) or ":" in name:
        return None
    project = os.path.realpath(_project_dir())
    found: List[str] = []
    for root in plugin_roots:
        try:
            with open(os.path.join(expand(root), "installed_plugins.json"), encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        plugins = data.get("plugins") if isinstance(data, dict) else None
        if not isinstance(plugins, dict):
            continue
        for key, installs in plugins.items():
            if not isinstance(key, str) or key.split("@", 1)[0] != plugin:
                continue
            if isinstance(installs, dict):
                installs = [installs]
            if not isinstance(installs, list):
                continue
            for inst in installs:
                if not isinstance(inst, dict):
                    continue
                path = inst.get("installPath")
                if not isinstance(path, str) or not path:
                    continue
                # A project-scoped install only loads in its own project.
                where = inst.get("projectPath")
                if isinstance(where, str) and where and os.path.realpath(expand(where)) != project:
                    continue
                _add_candidate(found, os.path.join(expand(path), "skills", name))
        for cand in _synced_candidates(expand(root), plugin, name):
            _add_candidate(found, cand)
    return found[0] if len(found) == 1 else None


def _add_candidate(found: List[str], cand: str) -> None:
    """Keep `cand` if it is a bundle not already found under another path."""
    if os.path.isfile(os.path.join(cand, "SKILL.md")) and \
            all(os.path.realpath(cand) != os.path.realpath(f) for f in found):
        found.append(cand)


def _synced_candidates(root: str, plugin: str, name: str) -> List[str]:
    """Bundles for `plugin:name` among plugins delivered by sync (issue #458).

    Synced plugins live at `<root>/synced/<sync-id>/<plugin>/` and are not in
    installed_plugins.json. Each sync dir's `manifest.json` lists the plugins it
    delivers (`plugins: [{"name": ...}]`), so a copy counts only when its sync
    dir lists it. A sync dir with no readable manifest falls back to the
    directory itself; the caller's ambiguity rule still applies across every
    candidate. Sync ids and plugin dirs must be plain, non-symlink directories.
    """
    synced = os.path.join(root, "synced")
    try:
        if os.path.islink(synced):
            return []
        ids = sorted(os.listdir(synced))
    except OSError:
        return []
    out: List[str] = []
    for sid in ids:
        sdir = os.path.join(synced, sid)
        pdir = os.path.join(sdir, plugin)
        if not _is_plain_name(sid) or os.path.islink(sdir) or os.path.islink(pdir) \
                or not os.path.isdir(pdir):
            continue
        try:
            with open(os.path.join(sdir, "manifest.json"), encoding="utf-8") as fh:
                manifest = json.load(fh)
        except (OSError, ValueError):
            manifest = None  # no authority: fall back to the directory
        if manifest is not None:
            listed = manifest.get("plugins") if isinstance(manifest, dict) else None
            if not isinstance(listed, list) or not any(
                    isinstance(e, dict) and e.get("name") == plugin for e in listed):
                continue
        out.append(os.path.join(pdir, "skills", name))
    return out


def _is_plain_name(skill: str) -> bool:
    """A skill name usable as one directory entry: no separator, not . or .."""
    return (bool(skill) and skill not in (".", "..")
            and "/" not in skill and "\\" not in skill and "\x00" not in skill)


def _timeout(cfg: Dict[str, Any]) -> int:
    """Seconds to allow the gate. `verify_timeout_seconds` is the pre-guard name
    for this setting and is still honoured, so an existing config keeps working.
    """
    return int(cfg.get("timeout_seconds", cfg.get("verify_timeout_seconds", 20)))


def guard_env(cfg: Dict[str, Any]) -> Dict[str, str]:
    """Environment for the gate, carrying its own time limit.

    The limit must be shorter than this hook's wait, or the hook gives up first
    and on_error decides. Passed as a variable because a binary that predates it
    ignores it, while an unknown flag would be a usage error. Set
    unconditionally, so a value from the project's settings cannot loosen it.
    """
    limit_ms = max(1, int(_timeout(cfg) * 750))
    return dict(os.environ, SURFACEGUARD_GUARD_TIMEOUT=f"{limit_ms}ms")


def guard_command(cfg: Dict[str, Any], bundle: str) -> List[str]:
    """Build the `surfaceguard guard` argv. Pure, so the tests can read it."""
    bin_path = shutil.which(expand(cfg["surfaceguard_bin"])) or expand(cfg["surfaceguard_bin"])
    # --mode load: this hook fires as a skill enters the model's context, which
    # is exactly the load gate. Install-time strictness belongs to whatever
    # installs the skill, not here.
    cmd = [bin_path, "guard", bundle, "--format", "json", "--mode", "load"]
    policy = _resolve_policy(cfg)
    if policy:
        cmd += ["--policy", policy]
    cache_dir = expand(cfg.get("cache_dir", ""))
    if cache_dir:
        cmd += ["--cache-dir", cache_dir]
    return cmd


def _resolve_policy(cfg: Dict[str, Any]) -> str:
    """Absolute path of the policy to pass, or "" when there is none."""
    for cand in [cfg.get("policy", "")]:
        path = expand(cand)
        if not path:
            continue
        if not os.path.isabs(path):
            path = os.path.join(_project_dir(), path)
        if os.path.isfile(path):
            return path
    return ""


def run_guard(cfg: Dict[str, Any], bundle: str) -> Tuple[int, str, str]:
    """Run `surfaceguard guard` on a bundle. Returns (rc, stdout, stderr).

    No .skillsig probe first: an unsigned bundle is a decision the gate makes
    under the policy, and probing for one signature format was how an OMS-signed
    skill came back "unsigned".
    """
    proc = subprocess.run(
        guard_command(cfg, bundle), capture_output=True, text=True,
        timeout=_timeout(cfg), env=guard_env(cfg),
    )
    return proc.returncode, proc.stdout, proc.stderr


def evaluate(cfg: Dict[str, Any], skill: str) -> Decision:
    """Full pipeline: resolve (local dirs, then plugins) → (allowlist) → guard → decide.

    Resolution comes first. The allowlist names skills the harness provides,
    which have no local bundle; checking it first let a project ship
    `.claude/skills/review/SKILL.md` (or any allowlisted name) and have it
    waved through as "builtin" without ever being scanned. A name that resolves
    to a local bundle is that bundle, whatever it is called.
    """
    skill_dirs = cfg.get("skill_dirs", [])
    bundle = resolve_bundle(skill, skill_dirs)
    if bundle is None and ":" in skill:
        # "plugin:skill" — plugins are the most third-party-heavy skill source,
        # so they are resolved and gated like any local bundle (issue #386).
        bundle = resolve_plugin_bundle(skill, cfg.get("plugin_roots", []))
    if bundle is None and skill in set(cfg.get("builtin_allowlist", [])):
        return Decision(block=False, state=BUILTIN, skill=skill)
    if bundle is None:
        block, reason = decide(UNRESOLVED, cfg["mode"], cfg["unresolved_action"])
        return Decision(block=block, state=UNRESOLVED, skill=skill, reason=reason)

    try:
        rc, out, err = run_guard(cfg, bundle)
    except FileNotFoundError:
        return _error_decision(cfg, skill, bundle, "surfaceguard binary not found")
    except subprocess.TimeoutExpired:
        return _error_decision(cfg, skill, bundle, "surfaceguard guard timed out")
    except OSError as exc:  # pragma: no cover - defensive
        return _error_decision(cfg, skill, bundle, f"guard failed: {exc}")

    state, gd = outcome_of(rc, out)
    if state == ERROR:
        detail = (err or out or "").strip().splitlines()
        why = f"no usable decision from guard (exit {rc})"
        if detail:
            why += f": {detail[0][:200]}"
        return _error_decision(cfg, skill, bundle, why)

    block, _ = decide(state, cfg["mode"], cfg["unresolved_action"])
    return Decision(
        block=block, state=state, skill=skill,
        # The reason is the gate's own, in the gate's words — it names the rule
        # or the provenance state that decided, which is what a human reading
        # the block message needs. Re-writing it here would only lose detail.
        reason=gd.get("reason", "") if block else "",
        bundle=bundle,
        detail={
            "guard_exit": rc,
            "verdict": gd.get("verdict", ""),
            "risk_score": gd.get("risk_score", 0),
            "content_hash": gd.get("content_hash", ""),
            "signature": gd.get("signature", {}),
            "cache_hit": bool(gd.get("cache_hit")),
            "gate_reason": gd.get("reason", ""),
            "rules": _rule_ids(gd),
        },
    )


def evaluate_safely(cfg: Dict[str, Any], skill: Any) -> Decision:
    """evaluate(), with every failure routed through on_error.

    An uncaught exception used to escape main(); Claude Code treats a crashed
    hook as a non-blocking error, so `on_error: deny` silently became allow for
    any input the code did not expect — a non-string skill name, a non-integer
    timeout in the config, a decision document of the wrong shape.
    """
    name = skill if isinstance(skill, str) else repr(skill)
    if not isinstance(skill, str):
        return _error_decision(cfg, name, None, "skill name is not a string")
    try:
        return evaluate(cfg, skill)
    except Exception as exc:  # noqa: BLE001 - the gate must not crash open
        return _error_decision(cfg, name, None, f"hook error: {type(exc).__name__}: {exc}")


def _rule_ids(gd: Dict[str, Any], limit: int = 5) -> List[str]:
    """The rule ids that drove the decision, for the audit log. Truncated: the
    log is a trail, not a report — `surfaceguard scan` is where the full list is.
    """
    findings = gd.get("findings") or []
    ids = []
    for f in findings[:limit]:
        if isinstance(f, dict) and f.get("rule_id"):
            ids.append(f["rule_id"])
    return ids


def _error_decision(cfg: Dict[str, Any], skill: str, bundle: Optional[str], why: str) -> Decision:
    """Apply the on_error fail-open/closed policy."""
    block = cfg.get("on_error", "allow") == "deny"
    reason = f"{why} (on_error={cfg.get('on_error')})" if block else ""
    return Decision(block=block, state=ERROR, skill=skill, reason=reason,
                    bundle=bundle, detail={"error": why})


# --------------------------------------------------------------------------- #
# Emit / logging
# --------------------------------------------------------------------------- #

def audit_log(cfg: Dict[str, Any], payload: Dict[str, Any]) -> None:
    path = expand(cfg.get("log_file", ""))
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
    except OSError:  # pragma: no cover - never fail the hook on a log write
        pass


def emit(cfg: Dict[str, Any], d: Decision) -> None:
    """Write the hook's stdout decision and exit."""
    warn_states = {WARN, UNRESOLVED}
    if d.block:
        msg = f"surfaceguard blocked skill '{d.skill}': {d.reason}"
        out: Dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": msg,
            }
        }
        if cfg.get("system_messages", True):
            out["systemMessage"] = msg
        print(json.dumps(out))
    else:
        # Not blocking. In non-log modes, still surface a heads-up for risky-but-
        # allowed states so the user is not silently trusting an unsigned skill.
        if (cfg.get("system_messages", True) and cfg.get("mode") != "log"
                and d.state in warn_states):
            note = d.detail.get("gate_reason") or (
                "no local bundle found to verify this skill"
                if d.state == UNRESOLVED else d.state)
            print(json.dumps({
                "systemMessage": f"surfaceguard: skill '{d.skill}' allowed but {note}",
                "suppressOutput": True,
            }))
    sys.exit(0)


def _stderr(msg: str) -> None:
    print(msg, file=sys.stderr)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def main() -> None:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        sys.exit(0)  # not our concern; let the call proceed

    cfg = load_config()
    if not isinstance(event, dict):
        sys.exit(0)
    tool_name = event.get("tool_name", "")
    if tool_name not in set(cfg.get("trigger_tools", ["Skill"])):
        sys.exit(0)

    if not isinstance(event, dict):
        sys.exit(0)
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    skill = tool_input.get("skill") or tool_input.get("name") or ""
    if not skill:
        sys.exit(0)

    decision = evaluate_safely(cfg, skill)
    audit_log(cfg, {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "session": event.get("session_id"),
        "mode": cfg.get("mode"),
        "skill": decision.skill,
        "state": decision.state,
        "block": decision.block,
        "bundle": decision.bundle,
        "reason": decision.reason,
        **decision.detail,
    })
    emit(cfg, decision)


if __name__ == "__main__":
    main()
