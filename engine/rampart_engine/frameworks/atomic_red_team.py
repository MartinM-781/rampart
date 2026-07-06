"""Real Atomic Red Team adapter.

RAMPART only *orchestrates* the framework: it builds a parameterized invocation
of an audited atomic test and shells out to ART. It NEVER implements the attack
itself — ``execute`` only ever runs ``Invoke-AtomicTest`` (no side-channel attack
code). The resulting logs live on the target and are read back through the SIEM
connector, so ``events`` is empty here and ``attempts`` records the launch.

Safety properties (the scope guard runs BEFORE execute, in the orchestrator —
this framework is never invoked without prior authorization):
  * established-framework only — the command delegates entirely to ART;
  * cleanup ALWAYS runs (try/finally), even on a partial failure, and an optional
    verify command asserts the planted artifact is gone — no backdoor left behind.

NOTE: not exercised in the build sandbox; runs on the user's host against the lab.
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from ..config import ArtConfig, TargetConfig
from ..core.models import AttackInvocation, ExecutionResult, Scope
from ..scope.guard import ScopeGuard
from .base import Ability, AttackFramework


@dataclass
class RunResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0


class SubprocessRunner:
    def run(self, args: list[str], timeout: int = 180) -> RunResult:
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)  # noqa: S603
            return RunResult(ok=(proc.returncode == 0), stdout=proc.stdout,
                             stderr=proc.stderr, returncode=proc.returncode)
        except Exception as exc:  # noqa: BLE001 - surface any runner failure as not-ok
            return RunResult(ok=False, stderr=str(exc), returncode=-1)


class AtomicRedTeamFramework(AttackFramework):
    name = "atomic_red_team"

    def __init__(self, art_cfg: ArtConfig, target_cfg: TargetConfig,
                 runner: Optional[SubprocessRunner] = None,
                 default_input_args: Optional[dict] = None) -> None:
        self.art = art_cfg
        self.target = target_cfg
        self.runner = runner or SubprocessRunner()
        # Deployment-level atomic input overrides (config-driven, e.g. a password that
        # meets the target domain's policy, or a localized group name). Merged UNDER the
        # invocation's own input_args (the invocation wins). Trusted config — not LLM input.
        self.default_input_args = dict(default_input_args or {})

    def list_abilities(self) -> list[Ability]:
        return [Ability(id="art.invoke", technique_id="*",
                        description="Invoke an audited Atomic Red Team test by technique id")]

    # -- input allow-list (the command is string-built -> validate before use) -- #
    _TECH_RE = re.compile(r"T\d{4}(\.\d{3})?$")
    _TESTS_RE = re.compile(r"\d+(,\d+)*$")
    _ARGKEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
    _ARGVAL_BAD = re.compile(r"""[;&|`$<>(){}\n\r"']""")

    def _validate_inputs(self, invocation: AttackInvocation) -> None:
        """Allow-list everything that goes into the string-built pwsh command, so a
        crafted test_numbers / input_args can never inject PowerShell. technique_id
        comes from the trusted registry but is re-checked (defence in depth)."""
        if not self._TECH_RE.fullmatch(invocation.ttp.technique_id or ""):
            raise ValueError(f"invalid technique_id: {invocation.ttp.technique_id!r}")
        tests = str(invocation.params.get("test_numbers", "1"))
        if not self._TESTS_RE.fullmatch(tests):
            raise ValueError(f"invalid test_numbers: {tests!r}")
        for k, v in (invocation.params.get("input_args") or {}).items():
            if not self._ARGKEY_RE.fullmatch(str(k)):
                raise ValueError(f"invalid input_arg key: {k!r}")
            if self._ARGVAL_BAD.search(str(v)):
                raise ValueError(f"unsafe input_arg value for {k!r}: {v!r}")

    # -- pure ART invocation (no attack logic of our own) ------------------- #
    def _atomic_script(self, invocation: AttackInvocation, cleanup: bool) -> str:
        """A single PowerShell line that delegates ENTIRELY to ART. The only verbs
        are Import-Module + Invoke-AtomicTest — never our own attack commands."""
        tests = str(invocation.params.get("test_numbers", "1"))
        # Config defaults first, invocation input_args override (invocation wins).
        input_args = {**self.default_input_args, **(invocation.params.get("input_args") or {})}
        parts = [
            f"Import-Module {self.art.module_path} -Force;",
            f"Invoke-AtomicTest {invocation.ttp.technique_id}",
            f"-PathToAtomicsFolder {self.art.atomics_path}",
            f"-TestNumbers {tests}",
        ]
        if input_args:
            # Invoke-AtomicTest -InputArgs takes a PowerShell HASHTABLE (@{k='v';...}),
            # NOT a "k=v" string (a string is silently ignored -> the atomic falls back to
            # its defaults). Values are single-quoted literals; keys are allow-listed
            # (_ARGKEY_RE) and invocation values reject quotes/metachars (_ARGVAL_BAD), so
            # the literal can't break out. (Found live 2026-06-13: a string InputArgs let
            # T1136.002-3 use its policy-failing default password and create nothing.)
            kv = ";".join(f"{k}='{v}'" for k, v in input_args.items())
            parts.append(f"-InputArgs @{{{kv}}}")
        if cleanup:
            parts.append("-Cleanup")
        parts.append("-Confirm:$false")
        return " ".join(parts)

    def _invoke(self, script: str, timeout: int = 180) -> RunResult:
        # invoke_cmd is the exec prefix ending in `pwsh ... -Command`; the script is
        # ONE trailing argument (never split), so ART runs on the target as intended.
        return self.runner.run(self.art.invoke_cmd.split() + [script], timeout=timeout)

    def build_command(self, invocation: AttackInvocation) -> list[str]:
        # Exposed for inspection/tests: the exact argv RAMPART will run (test phase).
        return self.art.invoke_cmd.split() + [self._atomic_script(invocation, cleanup=False)]

    def execute(self, invocation: AttackInvocation, scope: Scope,
                label: str = "initial") -> ExecutionResult:
        # Structural authorization gate: NO attack runs against an out-of-scope
        # target, whatever the caller. Defence in depth — the orchestrator also
        # authorizes (with audit) before reaching here; this can never be bypassed.
        ScopeGuard().assert_in_scope(invocation, scope)
        self._validate_inputs(invocation)
        started = time.time()
        ran = RunResult(ok=False)
        confirmed_present: Optional[bool] = None
        try:
            ran = self._invoke(self._atomic_script(invocation, cleanup=False))
            if ran.ok:
                # Non-vacancy proof (BEFORE cleanup, while the artifact is present):
                # the per-helper verify MUST detect what the atomic just planted, or
                # the later "clean" verdict is meaningless. Inside the try so cleanup
                # still runs if this raises.
                confirmed_present = self._verify_present(invocation)
        finally:
            # Cleanup ALWAYS — unconditional (no flag), even if the test errored
            # mid-way — so the lab is never left with a planted artifact (e.g. an
            # SSH backdoor key or a cron job). Cleanup is a safety invariant, so its
            # result is CHECKED (a silently-failed cleanup is a hard failure), then
            # the per-helper verify confirms the artifact is actually gone.
            cleanup = self._invoke(self._atomic_script(invocation, cleanup=True))
            if not cleanup.ok:
                raise RuntimeError(
                    f"ART cleanup command failed (rc={cleanup.returncode}): "
                    f"{(cleanup.stderr or '')[:160]} — the lab may be left dirty")
            self._verify_clean(invocation)
        ended = time.time()
        return ExecutionResult(
            invocation=invocation, host=invocation.target_host, started_at=started,
            ended_at=ended, events=[], success=ran.ok, framework=self.name,
            label=label, attempts=1, artifact_confirmed_present=confirmed_present,
        )

    def _verify_present(self, invocation: AttackInvocation) -> Optional[bool]:
        """Prove the per-helper verify is NON-VACANT. Right after a successful plant
        and BEFORE cleanup, the SAME existence check (``cleanup_verify``) must DETECT
        the artifact (exit 0). If it doesn't, the pattern doesn't match the name the
        atomic actually creates — a vacant verify that would always report "clean"
        post-cleanup, even on a failed cleanup (advisor review 2026-06-09) — OR the
        atomic silently failed to plant. Either way the later "clean" verdict would be
        meaningless, so fail LOUD. Returns True when confirmed; None when N/A (a
        non-planting helper, or one with no verify — those have nothing to confirm)."""
        if not (invocation.plants_artifact and invocation.cleanup_verify):
            return None
        res = self._invoke(invocation.cleanup_verify)
        if res.returncode < 0:
            raise RuntimeError(
                f"cleanup_verify could not run while the artifact should be present "
                f"({(res.stderr or '')[:120]}) — cannot prove the verify detects the "
                f"artifact (non-vacancy unverified)")
        if res.returncode != 0:
            raise RuntimeError(
                f"cleanup_verify did NOT detect the planted artifact (rc={res.returncode}) "
                f"— VACANT verify: the pattern does not match the name the atomic creates, "
                f"or the atomic did not plant. A later 'clean' verdict would be meaningless. "
                f"Fix the verify to the real artifact name before continuing.")
        return True

    def _verify_clean(self, invocation: AttackInvocation) -> None:
        """Per-helper post-cleanup verification. ``invocation.cleanup_verify`` is an
        existence check (run on the target via invoke_cmd) whose exit code means:
          exit 0  -> artifact STILL PRESENT          -> hard failure
          exit >0 -> artifact ABSENT                 -> clean
          exit <0 -> the check itself could NOT run  -> hard failure (an un-runnable
                     verification is NOT evidence of a clean lab — fail loud).

        FAIL-CLOSED: an artifact-planting helper with NO cleanup_verify is refused —
        we never claim a clean lab on faith. (A non-planting helper needs none.)"""
        if invocation.plants_artifact and not invocation.cleanup_verify:
            raise RuntimeError(
                "artifact-planting helper has no cleanup_verify — refusing to claim a "
                "clean lab (not auditable without an independent cleanup check)")
        if not invocation.cleanup_verify:
            return
        res = self._invoke(invocation.cleanup_verify)
        if res.returncode == 0:
            raise RuntimeError("cleanup verification failed — artifact still present on target")
        if res.returncode < 0:
            raise RuntimeError(
                f"cleanup verification could not run ({res.stderr[:120]}) — "
                f"cannot confirm the lab is clean, treating as unclean")
