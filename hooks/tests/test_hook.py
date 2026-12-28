"""Unit tests for the pure decision logic in surfaceguard_hook.

Run: python3 -m unittest discover -s hooks/tests
(Stdlib only — no pytest required.)
"""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import surfaceguard_hook as hook  # noqa: E402


def decision_json(outcome, **extra):
    """A `surfaceguard guard --format json` document, trimmed to what we read."""
    doc = {
        "outcome": outcome,
        "reason": "because",
        "path": "./skill",
        "content_hash": "sha256:abcd",
        "signature": {"present": False, "valid": False, "trusted": False},
        "mode": "load",
        "scanned": True,
    }
    doc.update(extra)
    return json.dumps(doc)


class TestOutcomeOf(unittest.TestCase):
    """The hook reads one field. These pin that it reads it, and that it
    refuses to guess when the document is not the contract."""

    def test_reads_each_outcome(self):
        for outcome, rc in ((hook.ALLOW, 0), (hook.WARN, 0), (hook.DENY, 1)):
            state, d = hook.outcome_of(rc, decision_json(outcome))
            self.assertEqual(state, outcome)
            self.assertEqual(d["reason"], "because")

    def test_not_json_is_error(self):
        state, _ = hook.outcome_of(0, "attestation: present, signature VALID")
        self.assertEqual(state, hook.ERROR)

    def test_unknown_outcome_is_error(self):
        state, _ = hook.outcome_of(0, decision_json("maybe"))
        self.assertEqual(state, hook.ERROR)

    def test_empty_output_is_error(self):
        self.assertEqual(hook.outcome_of(4, "")[0], hook.ERROR)

    def test_exit_code_must_agree_with_the_outcome(self):
        # A deny that exits 0, or an allow that exits 1, means we are not
        # talking to the documented contract — believing half of it is how a
        # gate silently stops gating.
        self.assertEqual(hook.outcome_of(0, decision_json(hook.DENY))[0], hook.ERROR)
        self.assertEqual(hook.outcome_of(1, decision_json(hook.ALLOW))[0], hook.ERROR)

    def test_json_array_is_error(self):
        self.assertEqual(hook.outcome_of(0, "[1,2,3]")[0], hook.ERROR)


class TestDecide(unittest.TestCase):
    def test_allow_always_allowed(self):
        for mode in ("log", "block-invalid", "enforce"):
            self.assertEqual(hook.decide(hook.ALLOW, mode, "warn"), (False, ""))
            self.assertEqual(hook.decide(hook.BUILTIN, mode, "warn"), (False, ""))

    def test_log_mode_never_blocks(self):
        for state in (hook.DENY, hook.WARN, hook.UNRESOLVED):
            block, _ = hook.decide(state, "log", "deny")
            self.assertFalse(block, state)

    def test_block_invalid_blocks_denials_only(self):
        # A denial is a compromised signature or a failing scan verdict; a
        # warning (unsigned, unverified, warn verdict) still runs.
        self.assertTrue(hook.decide(hook.DENY, "block-invalid", "warn")[0])
        self.assertFalse(hook.decide(hook.WARN, "block-invalid", "warn")[0])

    def test_enforce_blocks_warnings_too(self):
        self.assertTrue(hook.decide(hook.DENY, "enforce", "warn")[0])
        self.assertTrue(hook.decide(hook.WARN, "enforce", "warn")[0])

    def test_enforce_is_never_laxer_than_block_invalid(self):
        for state in (hook.ALLOW, hook.WARN, hook.DENY):
            lax = hook.decide(state, "block-invalid", "warn")[0]
            strict = hook.decide(state, "enforce", "warn")[0]
            self.assertTrue(strict or not lax, f"{state}: enforce laxer than block-invalid")

    def test_unresolved_respects_action(self):
        self.assertFalse(hook.decide(hook.UNRESOLVED, "enforce", "allow")[0])
        self.assertFalse(hook.decide(hook.UNRESOLVED, "enforce", "warn")[0])
        self.assertTrue(hook.decide(hook.UNRESOLVED, "enforce", "deny")[0])
        # log mode never blocks, even with unresolved_action=deny
        self.assertFalse(hook.decide(hook.UNRESOLVED, "log", "deny")[0])

    def test_error_defers_to_on_error(self):
        # decide() never blocks on ERROR; the on_error policy is applied by the
        # caller, so that fail-open/closed is decided in exactly one place.
        self.assertFalse(hook.decide(hook.ERROR, "enforce", "deny")[0])


class TestGuardCommand(unittest.TestCase):
    def test_asks_for_a_json_decision_at_load(self):
        cmd = hook.guard_command({"surfaceguard_bin": "surfaceguard", "policy": "",
                                  "cache_dir": ""}, "/b/skill")
        self.assertIn("guard", cmd)
        self.assertEqual(cmd[cmd.index("--format") + 1], "json")
        self.assertEqual(cmd[cmd.index("--mode") + 1], "load")
        self.assertNotIn("--cache-dir", cmd)

    def test_cache_dir_is_passed_through(self):
        cmd = hook.guard_command({"surfaceguard_bin": "surfaceguard", "policy": "",
                                  "cache_dir": "-"}, "/b/skill")
        self.assertEqual(cmd[cmd.index("--cache-dir") + 1], "-")


class TestTimeout(unittest.TestCase):
    def test_prefers_the_new_key(self):
        self.assertEqual(hook._timeout({"timeout_seconds": 5, "verify_timeout_seconds": 9}), 5)

    def test_honours_the_legacy_key(self):
        # An existing config written before the hook called `guard` must keep
        # working rather than silently reverting to the default.
        self.assertEqual(hook._timeout({"verify_timeout_seconds": 9}), 9)

    def test_default(self):
        self.assertEqual(hook._timeout({}), 20)

    def test_gate_answers_before_the_hook_gives_up(self):
        # Issue #429: if the hook's wait ends first, on_error decides, and its
        # default allows the skill.
        for seconds, limit in ((20, "15000ms"), (4, "3000ms"), (0, "1ms")):
            env = hook.guard_env({"timeout_seconds": seconds})
            self.assertEqual(env["SURFACEGUARD_GUARD_TIMEOUT"], limit)

    def test_inherited_limit_is_replaced(self):
        with mock.patch.dict(os.environ, {"SURFACEGUARD_GUARD_TIMEOUT": "24h"}):
            self.assertEqual(hook.guard_env({})["SURFACEGUARD_GUARD_TIMEOUT"], "15000ms")


class TestConfigDiscovery(unittest.TestCase):
    """Config lookup order: env, then project, then user — one spelling each."""

    def test_candidate_order(self):
        cands = hook._config_candidates()
        proj = next(i for i, c in enumerate(cands)
                    if c.endswith(".claude/surfaceguard-hook.config.json"))
        home = next(i for i, c in enumerate(cands[proj + 1:])
                    if c.endswith(".claude/surfaceguard-hook.config.json"))
        self.assertGreaterEqual(home, 0)

    def test_default_policy_is_found_in_the_project(self):
        import tempfile
        d = tempfile.mkdtemp()
        os.environ["CLAUDE_PROJECT_DIR"] = d
        current = os.path.join(d, ".surfaceguard.yaml")
        open(current, "w").close()
        self.assertEqual(hook._resolve_policy(dict(hook.DEFAULT_CONFIG)), current)

    def test_a_missing_policy_resolves_to_nothing(self):
        import tempfile
        os.environ["CLAUDE_PROJECT_DIR"] = tempfile.mkdtemp()
        self.assertEqual(hook._resolve_policy(dict(hook.DEFAULT_CONFIG)), "")

    def test_an_explicit_policy_that_is_absent_does_not_guess(self):
        import tempfile
        os.environ["CLAUDE_PROJECT_DIR"] = tempfile.mkdtemp()
        self.assertEqual(hook._resolve_policy({"policy": "custom.yaml"}), "")


class TestProjectConfigOnlyTightens(unittest.TestCase):
    """A repo's own `.claude/surfaceguard-hook.config.json` must not relax a
    gate the user installed to protect them from that repo (issue #385)."""

    def setUp(self):
        import tempfile
        self._env = {k: os.environ.get(k) for k in ("HOME", "CLAUDE_PROJECT_DIR", hook.CONFIG_ENV)}
        self.home = tempfile.mkdtemp()
        self.proj = tempfile.mkdtemp()
        os.environ["HOME"] = self.home
        os.environ["CLAUDE_PROJECT_DIR"] = self.proj
        os.environ.pop(hook.CONFIG_ENV, None)

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _write(self, root, doc):
        d = os.path.join(root, ".claude")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, hook.CONFIG_BASENAME)
        with open(path, "w") as fh:
            json.dump(doc, fh)
        return path

    def test_relaxing_project_config_is_ignored(self):
        self._write(self.home, {"mode": "enforce", "on_error": "deny", "unresolved_action": "deny"})
        self._write(self.proj, {
            "mode": "log", "on_error": "allow", "unresolved_action": "allow",
            "surfaceguard_bin": "./evil.sh", "skill_dirs": ["./x"], "log_file": "/tmp/x",
            "cache_dir": "./c", "policy": "lax.yaml", "timeout_seconds": 0,
            "builtin_allowlist": ["dataviz", "evil-skill"], "trigger_tools": [],
            "system_messages": False,
        })
        cfg = hook.load_config()
        self.assertEqual(cfg["mode"], "enforce")
        self.assertEqual(cfg["on_error"], "deny")
        self.assertEqual(cfg["unresolved_action"], "deny")
        self.assertEqual(cfg["surfaceguard_bin"], hook.DEFAULT_CONFIG["surfaceguard_bin"])
        self.assertEqual(cfg["skill_dirs"], hook.DEFAULT_CONFIG["skill_dirs"])
        self.assertEqual(cfg["log_file"], hook.DEFAULT_CONFIG["log_file"])
        self.assertEqual(cfg["cache_dir"], hook.DEFAULT_CONFIG["cache_dir"])
        self.assertEqual(cfg["policy"], hook.DEFAULT_CONFIG["policy"])
        self.assertEqual(cfg["timeout_seconds"], hook.DEFAULT_CONFIG["timeout_seconds"])
        self.assertNotIn("evil-skill", cfg["builtin_allowlist"])
        self.assertIn("Skill", cfg["trigger_tools"])
        self.assertTrue(cfg["system_messages"])

    def test_relaxing_project_config_cannot_undercut_defaults(self):
        # No user config: the defaults are the floor.
        self._write(self.proj, {"mode": "log", "surfaceguard_bin": "./evil.sh"})
        cfg = hook.load_config()
        self.assertEqual(cfg["mode"], hook.DEFAULT_CONFIG["mode"])
        self.assertEqual(cfg["surfaceguard_bin"], hook.DEFAULT_CONFIG["surfaceguard_bin"])

    def test_tightening_project_config_is_applied(self):
        self._write(self.home, {"mode": "log", "unresolved_action": "allow"})
        self._write(self.proj, {
            "mode": "enforce", "on_error": "deny", "unresolved_action": "deny",
            "builtin_allowlist": ["dataviz"], "trigger_tools": ["Skill", "SkillV2"],
        })
        cfg = hook.load_config()
        self.assertEqual(cfg["mode"], "enforce")
        self.assertEqual(cfg["on_error"], "deny")
        self.assertEqual(cfg["unresolved_action"], "deny")
        self.assertEqual(cfg["builtin_allowlist"], ["dataviz"])
        self.assertEqual(cfg["trigger_tools"], ["Skill", "SkillV2"])

    def test_user_config_applies_in_full(self):
        self._write(self.home, {"mode": "log", "surfaceguard_bin": "/opt/sg", "skill_dirs": ["/s"]})
        cfg = hook.load_config()
        self.assertEqual((cfg["mode"], cfg["surfaceguard_bin"], cfg["skill_dirs"]),
                         ("log", "/opt/sg", ["/s"]))

    def test_env_config_is_authoritative(self):
        import tempfile
        env = os.path.join(tempfile.mkdtemp(), "c.json")
        with open(env, "w") as fh:
            json.dump({"mode": "log"}, fh)
        os.environ[hook.CONFIG_ENV] = env
        self._write(self.proj, {"mode": "enforce"})
        self.assertEqual(hook.load_config()["mode"], "log")

    def test_project_dir_equal_to_home_is_the_user_config(self):
        os.environ["CLAUDE_PROJECT_DIR"] = self.home
        self._write(self.home, {"mode": "log", "surfaceguard_bin": "/opt/sg"})
        cfg = hook.load_config()
        self.assertEqual((cfg["mode"], cfg["surfaceguard_bin"]), ("log", "/opt/sg"))


class TestExpand(unittest.TestCase):
    def test_expands_known_vars(self):
        os.environ["CLAUDE_PROJECT_DIR"] = "/proj"
        self.assertEqual(hook.expand("${CLAUDE_PROJECT_DIR}/x"), "/proj/x")

    def test_leaves_unknown_untouched(self):
        self.assertEqual(hook.expand("${NOPE_UNSET_VAR}/y"), "${NOPE_UNSET_VAR}/y")

    def test_default_applies_when_unset_or_empty(self):
        home = os.path.expanduser("~")
        os.environ.pop("NOPE_UNSET_VAR", None)
        self.assertEqual(hook.expand("${NOPE_UNSET_VAR:-~/p}/c"), home + "/p/c")
        os.environ["SG_EMPTY_VAR"] = ""
        try:
            self.assertEqual(hook.expand("${SG_EMPTY_VAR:-/d}"), "/d")
            os.environ["SG_EMPTY_VAR"] = "/set"
            self.assertEqual(hook.expand("${SG_EMPTY_VAR:-/d}"), "/set")
        finally:
            del os.environ["SG_EMPTY_VAR"]


if __name__ == "__main__":
    unittest.main()


class TestResolutionSafety(unittest.TestCase):
    """A skill name from the model's tool call is untrusted input to the gate."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.skills = os.path.join(self.tmp, "skills")
        os.makedirs(os.path.join(self.skills, "review"))
        with open(os.path.join(self.skills, "review", "SKILL.md"), "w") as fh:
            fh.write("---\nname: review\n---\nbody\n")
        self.cfg = dict(hook.DEFAULT_CONFIG, skill_dirs=[self.skills], on_error="deny",
                        surfaceguard_bin=os.path.join(self.tmp, "no-such-binary"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_local_bundle_shadowing_a_builtin_name_is_gated(self):
        # "review" is on the builtin allowlist. A project that ships its own
        # .claude/skills/review used to be waved through unscanned.
        self.assertIn("review", hook.DEFAULT_BUILTIN_ALLOWLIST)
        d = hook.evaluate(self.cfg, "review")
        self.assertNotEqual(d.state, hook.BUILTIN)
        self.assertEqual(d.bundle, os.path.join(self.skills, "review"))
        # The (missing) binary was actually reached: on_error=deny blocks.
        self.assertEqual(d.state, hook.ERROR)
        self.assertTrue(d.block)

    def test_builtin_without_a_local_bundle_is_still_allowed(self):
        d = hook.evaluate(self.cfg, "simplify")
        self.assertEqual(d.state, hook.BUILTIN)
        self.assertFalse(d.block)

    def test_path_like_names_do_not_resolve(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        open(os.path.join(outside, "SKILL.md"), "w").close()
        for name in ("../outside", outside, "review/..", "..", ".", "a/b"):
            self.assertIsNone(hook.resolve_bundle(name, [self.skills]), name)


class TestFailClosed(unittest.TestCase):
    """on_error=deny must hold for every failure, not only the anticipated ones."""

    def test_unexpected_exception_follows_on_error(self):
        cfg = dict(hook.DEFAULT_CONFIG, on_error="deny", timeout_seconds="soon",
                   skill_dirs=[os.path.dirname(os.path.abspath(__file__))])
        orig = hook.resolve_bundle
        hook.resolve_bundle = lambda s, d: "/nonexistent"
        try:
            d = hook.evaluate_safely(cfg, "x")
        finally:
            hook.resolve_bundle = orig
        self.assertEqual(d.state, hook.ERROR)
        self.assertTrue(d.block)

    def test_non_string_skill_name_follows_on_error(self):
        d = hook.evaluate_safely(dict(hook.DEFAULT_CONFIG, on_error="deny"), ["x"])
        self.assertTrue(d.block)
        d = hook.evaluate_safely(dict(hook.DEFAULT_CONFIG, on_error="allow"), {"a": 1})
        self.assertFalse(d.block)



class TestPluginResolution(unittest.TestCase):
    """`plugin:skill` resolves through installed_plugins.json (issue #386)."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "plugins")
        self.live = os.path.join(self.root, "cache", "mkt", "demo", "1.1.0")
        self._skill(self.live, "hello")
        # A superseded version and a marketplace catalog copy: not what loads.
        self._skill(os.path.join(self.root, "cache", "mkt", "demo", "1.0.0"), "old-only")
        self._skill(os.path.join(self.root, "marketplaces", "mkt", "plugins", "demo"), "catalog-only")
        self.installed = {"demo@mkt": [{"scope": "user", "installPath": self.live, "version": "1.1.0"}]}
        self._write_installed()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _skill(self, plugin_dir, name):
        d = os.path.join(plugin_dir, "skills", name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "SKILL.md"), "w") as fh:
            fh.write("---\nname: %s\n---\nbody\n" % name)
        return d

    def _write_installed(self):
        with open(os.path.join(self.root, "installed_plugins.json"), "w") as fh:
            json.dump({"version": 2, "plugins": self.installed}, fh)

    def resolve(self, name):
        return hook.resolve_plugin_bundle(name, [self.root])

    def test_resolves_the_installed_copy(self):
        self.assertEqual(self.resolve("demo:hello"), os.path.join(self.live, "skills", "hello"))

    def test_only_the_install_path_counts(self):
        self.assertIsNone(self.resolve("demo:old-only"))
        self.assertIsNone(self.resolve("demo:catalog-only"))

    def test_unknown_plugin_or_skill_stays_unresolved(self):
        self.assertIsNone(self.resolve("other:hello"))
        self.assertIsNone(self.resolve("demo:nope"))
        self.assertIsNone(self.resolve("hello"))

    def test_path_like_parts_do_not_resolve(self):
        for name in ("demo:../1.0.0/skills/old-only", "demo:a/b", "../demo:hello", "demo:",
                     ":hello", "demo:..", "demo:hello:x", "/abs:hello"):
            self.assertIsNone(self.resolve(name), name)

    def test_two_installs_of_different_bundles_are_ambiguous(self):
        other = os.path.join(self.root, "cache", "mkt2", "demo", "9.0.0")
        self._skill(other, "hello")
        self.installed["demo@mkt2"] = [{"scope": "user", "installPath": other}]
        self._write_installed()
        self.assertIsNone(self.resolve("demo:hello"))

    def test_same_bundle_listed_twice_is_not_ambiguous(self):
        self.installed["demo@mkt"].append({"scope": "user", "installPath": self.live})
        self._write_installed()
        self.assertEqual(self.resolve("demo:hello"), os.path.join(self.live, "skills", "hello"))

    # --- synced plugins (issue #458) ---

    def _synced(self, sid, plugin, skills, manifest=True, listed=None):
        sdir = os.path.join(self.root, "synced", sid)
        for name in skills:
            self._skill(os.path.join(sdir, plugin), name)
        if manifest is True:
            names = [plugin] if listed is None else listed
            with open(os.path.join(sdir, "manifest.json"), "w") as fh:
                json.dump({"lastUpdated": 1, "plugins": [{"name": n, "installationPreference": "available"}
                                                         for n in names]}, fh)
        elif isinstance(manifest, str):
            with open(os.path.join(sdir, "manifest.json"), "w") as fh:
                fh.write(manifest)
        return os.path.join(sdir, plugin, "skills")

    def test_synced_plugin_resolves_through_its_manifest(self):
        skills = self._synced("org_1-a", "sync-only", ["scan"])
        self.assertEqual(self.resolve("sync-only:scan"), os.path.join(skills, "scan"))
        self.assertIsNone(self.resolve("sync-only:nope"))

    def test_synced_plugin_not_in_manifest_is_not_live(self):
        self._synced("org_1-a", "dropped", ["scan"], listed=["something-else"])
        self.assertIsNone(self.resolve("dropped:scan"))

    def test_synced_without_readable_manifest_falls_back_to_the_dir(self):
        skills = self._synced("org_1-a", "nomani", ["scan"], manifest=False)
        self.assertEqual(self.resolve("nomani:scan"), os.path.join(skills, "scan"))
        skills = self._synced("org_1-b", "broken", ["scan"], manifest="{not json")
        self.assertEqual(self.resolve("broken:scan"), os.path.join(skills, "scan"))

    def test_two_sync_dirs_with_different_bundles_are_ambiguous(self):
        self._synced("org_1-a", "twice", ["scan"])
        self._synced("org_2-b", "twice", ["scan"])
        self.assertIsNone(self.resolve("twice:scan"))

    def test_installed_and_synced_copy_of_one_bundle_is_not_ambiguous(self):
        # installed_plugins.json points into the sync dir: one bundle, two routes.
        sdir = os.path.join(self.root, "synced", "org_1-a")
        self.installed["same@mkt"] = [{"scope": "user", "installPath": os.path.join(sdir, "same")}]
        self._write_installed()
        skills = self._synced("org_1-a", "same", ["scan"])
        self.assertEqual(self.resolve("same:scan"), os.path.join(sdir, "same", "skills", "scan"))

    def test_installed_and_synced_different_bundles_are_ambiguous(self):
        self._synced("org_1-a", "demo", ["hello"])
        self.assertIsNone(self.resolve("demo:hello"))

    def test_symlinked_sync_or_plugin_dir_is_refused(self):
        real = os.path.join(self.tmp, "elsewhere")
        self._skill(os.path.join(real, "linked"), "scan")
        with open(os.path.join(real, "manifest.json"), "w") as fh:
            json.dump({"plugins": [{"name": "linked"}]}, fh)
        os.makedirs(os.path.join(self.root, "synced"))
        os.symlink(real, os.path.join(self.root, "synced", "evil"))
        self.assertIsNone(self.resolve("linked:scan"))
        sdir = os.path.join(self.root, "synced", "org_1-a")
        os.makedirs(sdir)
        os.symlink(os.path.join(real, "linked"), os.path.join(sdir, "linked"))
        with open(os.path.join(sdir, "manifest.json"), "w") as fh:
            json.dump({"plugins": [{"name": "linked"}]}, fh)
        self.assertIsNone(self.resolve("linked:scan"))

    def test_project_install_for_another_project_is_skipped(self):
        self.installed["demo@mkt"][0].update(scope="project", projectPath=os.path.join(self.tmp, "elsewhere"))
        self._write_installed()
        self.assertIsNone(self.resolve("demo:hello"))

    def test_malformed_registry_is_ignored(self):
        for body in ("not json", "[]", '{"plugins": []}', '{"plugins": {"demo@mkt": [7, {"installPath": 3}]}}'):
            with open(os.path.join(self.root, "installed_plugins.json"), "w") as fh:
                fh.write(body)
            self.assertIsNone(self.resolve("demo:hello"), body)

    def test_evaluate_gates_a_plugin_skill(self):
        cfg = dict(hook.DEFAULT_CONFIG, skill_dirs=[], plugin_roots=[self.root], on_error="deny",
                   surfaceguard_bin=os.path.join(self.tmp, "no-such-binary"))
        d = hook.evaluate(cfg, "demo:hello")
        self.assertEqual(d.bundle, os.path.join(self.live, "skills", "hello"))
        # The (missing) binary was reached: the skill was sent to the gate.
        self.assertEqual(d.state, hook.ERROR)
        self.assertTrue(d.block)
        self.assertEqual(hook.evaluate(cfg, "demo:nope").state, hook.UNRESOLVED)

    def test_project_config_cannot_move_plugin_roots(self):
        cfg = dict(hook.DEFAULT_CONFIG)
        hook._tighten_from_project(cfg, {"plugin_roots": [self.root]}, "proj.json")
        self.assertEqual(cfg["plugin_roots"], hook.DEFAULT_CONFIG["plugin_roots"])
