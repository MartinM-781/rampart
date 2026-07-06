"""Rule generation — write the missing detection, anchored on the client schema.

The rule body comes from a **real generation** (the LLM), never a canned
template. The only deterministic work here is *validation*: the generated rule
must be well-formed and its correlation field must exist in the client schema
(so the emitter can map canonical -> client field). If the generation is invalid
we raise ``RuleGenerationError`` — we do NOT substitute a hand-written rule and
we do NOT tune the threshold to guarantee the re-test passes (that would make
the "does the rule fire?" metric meaningless).
"""
from __future__ import annotations

from ..core.meta import MetaSource, Trace
from ..core.models import AttackType, GapDiagnosis, TTP
from ..grounding.schema import LogSchema
from ..llm.base import LlmProvider
from ..rules.ir import RuleIR


class RuleGenerationError(RuntimeError):
    pass


class RuleShapeError(RuleGenerationError):
    """The generation produced a MALFORMED/invalid rule — no recognized detection block,
    wrong shape, a field absent from the client schema, or a form error. This is a
    GENERATION-QUALITY failure: the LLM is non-deterministic, so a fresh (corrective)
    re-prompt may fix it -> RETRYABLE. It is deliberately distinct from a data-honesty
    refusal (no telemetry source / no groundable observed command / no observed burst),
    which raises plain RuleGenerationError and must NOT be retried — that outcome is
    determined by the observed data, not by the LLM's output, so retrying would waste
    calls and could only ever 'succeed' by abandoning the grounding invariant."""

    def __init__(self, problems: "list[str] | str") -> None:
        self.problems = problems if isinstance(problems, list) else [problems]
        super().__init__("; ".join(self.problems))


from ..rules.shapes import (shape_for, is_field_narrowed_logmatch, correlation_event_id,
                            correlation_field)
from ..rules.process_grounding import ground_pattern, matches as pg_matches


class RuleGenerator:
    def __init__(self, llm: LlmProvider, max_attempts: int = 3) -> None:
        self.llm = llm
        # Bounded retry on MALFORMED generation (RuleShapeError). LLM generation is
        # non-deterministic — an unlucky generation that omits the detection block is not
        # caught by the cache (in-memory per process) and fails the whole closure. Re-prompt
        # with the validation errors (corrective + cache-key-varying) up to N times before
        # failing closed. >=1; data-honesty refusals never retry (see RuleShapeError).
        self.max_attempts = max(1, int(max_attempts))

    def generate(self, ttp: TTP, gap: GapDiagnosis, schema: LogSchema,
                 observed_events: int, trace: Trace,
                 telemetry_source: "str | None" = None,
                 observed_commands: "list[str] | None" = None,
                 grounded_logmatch: "tuple | None" = None,
                 grounded_correlation_count: "int | None" = None) -> RuleIR:
        """Generate the missing rule, retrying a MALFORMED generation up to ``max_attempts``
        times with corrective feedback. A data-honesty refusal (plain RuleGenerationError that
        is not a RuleShapeError) propagates immediately — never retried."""
        prior_errors: list[str] = []
        for attempt in range(self.max_attempts):
            try:
                return self._generate_once(
                    ttp, gap, schema, observed_events, trace,
                    telemetry_source=telemetry_source, observed_commands=observed_commands,
                    grounded_logmatch=grounded_logmatch,
                    grounded_correlation_count=grounded_correlation_count,
                    attempt=attempt, prior_errors=prior_errors)
            except RuleShapeError as exc:
                prior_errors = exc.problems
                trace.record("rule_generate_retry", MetaSource.DETERMINISTIC,
                             attempt=attempt + 1, of=self.max_attempts, errors=exc.problems)
                if attempt + 1 >= self.max_attempts:
                    raise RuleShapeError(
                        [f"generation invalid after {self.max_attempts} attempts"] + exc.problems)
        raise RuleShapeError("generation did not produce a valid rule")  # unreachable

    def _generate_once(self, ttp: TTP, gap: GapDiagnosis, schema: LogSchema,
                       observed_events: int, trace: Trace,
                       telemetry_source: "str | None" = None,
                       observed_commands: "list[str] | None" = None,
                       grounded_logmatch: "tuple | None" = None,
                       grounded_correlation_count: "int | None" = None,
                       attempt: int = 0, prior_errors: "list[str] | None" = None) -> RuleIR:
        # Constrain the detection SHAPE by the technique (with a tactic-family
        # default) — CLAUDE.md: "contraindre par mapping + prompts stricts".
        # File-persistence (cron) -> file-integrity; account-creation -> log-match;
        # repeated-event techniques -> correlation. The LLM still writes the rule
        # content — the mapping only fixes the shape so it can't hallucinate one.
        tactic_default = "file_integrity" if ttp.attack_type is AttackType.PERSISTENCE else "correlation"
        mechanism = shape_for(ttp.technique_id, tactic_default)
        rule_fmt: dict = {
            "title": "short human-readable rule title",
            "technique_id": f"ATT&CK technique ID, here {ttp.technique_id}",
            "logsource": {"product": "linux", "service": schema.service},
            "level": "high",
            "description": "one-sentence description",
            "REQUIRED_mechanism": f"You MUST include a '{mechanism}' block (and only that one).",
        }
        if mechanism == "file_integrity":
            rule_fmt["file_integrity"] = {
                "path_contains": "stable substring of the changed file path the SIEM "
                                 "monitors, e.g. cron.d or authorized_keys",
                "events": ["modified", "added"],
            }
        elif mechanism == "log_match" and is_field_narrowed_logmatch(ttp.technique_id):
            # Windows field-narrowed log-match: the Event ID alone is too broad, so the
            # rule must key on the distinctive win.eventdata field(s) of the technique
            # (e.g. Kerberoasting = Event 4769 with RC4 encryption ticketEncryptionType
            # 0x17). The model supplies the Event ID + the distinguishing eventdata fields.
            rule_fmt["log_match"] = {
                "event_id": "the Windows Security Event ID that signals this technique "
                            "(e.g. 4769 for a Kerberos service ticket request)",
                "win_fields": {"FIELD_NAME": "the DISTINCTIVE win.eventdata field=value that "
                               "separates the attack from benign events of the same Event ID "
                               "(e.g. ticketEncryptionType = 0x17 for RC4 Kerberoasting). "
                               "Without it the rule is noise (every ticket request matches)."},
            }
        elif mechanism == "log_match":
            rule_fmt["log_match"] = {
                "program": "the program that logs the event, e.g. useradd",
                "match": "stable substring of the log message, e.g. 'new user'",
            }
        elif mechanism == "process_exec":
            rule_fmt["process_exec"] = {
                "command_contains": [
                    "EXACTLY ONE precise substring: the distinctive TOOL+flag this attack "
                    "uses (its IOC). For a base64-decode-piped-to-shell attack the answer "
                    "is exactly 'base64 -d'. FORBIDDEN (dropped as pure noise — they match "
                    "every command): any shell interpreter with ANY flag ('sh', 'bash', "
                    "'bash -i', 'sh -i', 'bash -c', '/bin/bash'), and shell metacharacters "
                    "(';', '|', '&', '&&', '$(', backtick). Give ONLY the specific "
                    "decode/download tool invocation — never a shell interpreter, never "
                    "interactive-shell flags, never generic shell syntax."],
            }
        else:
            rule_fmt["detection"] = {"selection": {"field_name": "value_or_pattern"},
                                     "condition": "selection"}
            rule_fmt["correlation"] = {
                "type": "event_count",
                "field": "MUST be one of: " + ", ".join(sorted(schema.field_map.keys())),
                "count": "N (threshold; use observed_events)",
                "timeframe_sec": 300,
            }
        # On a retry, feed the previous validation errors back so the model CORRECTS the
        # specific defect (and so the cache key differs — a stale hit would re-serve the same
        # bad generation). First attempt: no correction.
        prior_errors = prior_errors or []
        prompt = (f"Generate the missing {mechanism} detection rule for {ttp.technique_id} "
                  f"({ttp.name}).")
        if prior_errors:
            prompt += (f"\nYour previous attempt was REJECTED for: {'; '.join(prior_errors)}. "
                       f"Fix exactly these and include the required '{mechanism}' block.")
        gen = self.llm.generate(
            prompt=prompt,
            context={
                "intent": "generate_rule",
                "ttp": {"technique_id": ttp.technique_id, "name": ttp.name,
                        "tactic": ttp.attack_type.value},
                "required_mechanism": mechanism,
                "schema": {"product": schema.product, "service": schema.service,
                           "field_map": schema.field_map,
                           "available_fields": sorted(schema.available_fields),
                           "sample_log": schema.sample_log},
                "evidence": {"observed_events": observed_events, "gap_kind": gap.kind.value},
                "output_format": {"rule": rule_fmt},
                **({"retry_fix": prior_errors, "attempt": attempt} if prior_errors else {}),
            },
        )
        trace.record("generate_rule", MetaSource.CACHE if gen.cached else MetaSource.LLM,
                     provider=gen.provider)

        # Accept both {"rule": {...}} (mock format) and the rule object directly.
        # LLMs use various wrapping keys; try common names before falling back to the
        # whole response.
        for _key in ("rule", "detection_rule", "wazuh_rule", "siem_rule"):
            if isinstance(gen.structured.get(_key), dict):
                raw = gen.structured[_key]
                break
        else:
            raw = gen.structured  # whole response is the rule
        if not isinstance(raw, dict) or not raw:
            trace.record("rule_validate", MetaSource.FALLBACK, error="no rule object")
            raise RuleShapeError("generation did not return a rule object")  # retryable

        ir = RuleIR.from_dict(raw)
        from dataclasses import replace as _replace
        # OWN the human label deterministically (data-honesty): the rule <description> is
        # grounded on the TECHNIQUE, never the LLM's free-text title — which can copy a wrong
        # label from an unrelated rule (seen live 2026-06-14: a T1552.001 findstr rule titled
        # "Net.exe Domain User Enumeration"). Same split as grounding: the LLM refines
        # structure, RAMPART fixes the authoritative facts (id + name).
        ir = _replace(ir, title=f"RAMPART {ttp.technique_id}: {ttp.name}")
        # Each detection mechanism is exclusive — if the model emitted extra blocks
        # alongside the one we asked for, keep only the requested shape so emit and
        # validate take the right path (process_exec > log_match > file_integrity >
        # correlation).
        if ir.process_exec is not None:
            # HONEST ATTRIBUTION (fail-closed): RAMPART — never the LLM/default — fixes
            # telemetry_source to the source it actually determined/provisioned. If it
            # is unknown here, REFUSE: emitting a snoopy-format rule for an auditd host
            # (or claiming a source we never verified) is a silent false negative. The
            # LLM's telemetry_source / the "snoopy" default are NEVER trusted.
            if not telemetry_source:
                trace.record("rule_validate", MetaSource.FALLBACK,
                             error="process_exec without a RAMPART-determined telemetry_source")
                raise RuleGenerationError(
                    "process_exec rule requires a RAMPART-determined telemetry_source "
                    "(refusing to guess the data source / its log format)")
            # GROUNDING (finding 2026-06-09): the LLM keys on the technique's canonical
            # IOC, not the executed command -> the rule misses the real telemetry. So
            # RAMPART DERIVES the match from the OBSERVED command (deterministic), and the
            # LLM's command_contains is DISCARDED. The LLM only refined the structure
            # (title/description). Pick the first observed command that grounds to a
            # precise pattern (skips shell-mode lines like 'sh -c ...').
            # The OS-shaped salience is selected by the telemetry source RAMPART
            # determined (never the LLM): the Windows eventchannel implies Windows
            # command lines (net.exe / sub-command / `/switch`); snoopy/auditd imply Linux.
            platform = "windows" if telemetry_source == "windows_eventchannel" else "linux"
            grounded = grounded_cmd = None
            for cmd in (observed_commands or []):
                toks = ground_pattern(cmd, platform=platform)
                if toks:
                    grounded, grounded_cmd = toks, cmd
                    break
            if not grounded:
                trace.record("rule_validate", MetaSource.FALLBACK,
                             error="process_exec: no groundable observed command",
                             observed=[c[:80] for c in (observed_commands or [])])
                raise RuleGenerationError(
                    "process_exec: no OBSERVED command could be grounded to a precise "
                    "pattern (need a telemetry observation; the LLM IOC is not trusted)")
            # HARD INVARIANT (data-honesty class): the grounded pattern MUST provably match
            # the observed command, else no closure. True by construction; guards bugs.
            if not pg_matches(grounded, grounded_cmd, ci=(platform == "windows")):
                raise RuleGenerationError(
                    "process_exec grounding invariant violated: derived pattern does not "
                    "match the observed command")
            trace.record("rule_ground", MetaSource.DETERMINISTIC,
                         observed=grounded_cmd[:120], pattern=list(grounded))
            pe = _replace(ir.process_exec, command_contains=grounded, telemetry_source=telemetry_source)
            ir = _replace(ir, process_exec=pe, correlation=None, file_integrity=None, log_match=None)
        elif ir.log_match is not None:
            ir = _replace(ir, correlation=None, file_integrity=None)
            if is_field_narrowed_logmatch(ttp.technique_id):
                # GROUND on the observed event: RAMPART fixes the Event ID + narrowing
                # field VALUES to what it actually observed (the roastable SPN / no-preauth
                # account, real encryption type), DISCARDING the LLM's guessed values. No
                # grounded event -> refuse (no closed=True without a provable match), the
                # same data-honesty invariant as process_exec.
                if not grounded_logmatch:
                    trace.record("rule_validate", MetaSource.FALLBACK,
                                 error="field-narrowed log_match: no salient observed event to ground on")
                    raise RuleGenerationError(
                        "field-narrowed log_match: no OBSERVED event could be grounded "
                        "(need the real event; the LLM's field values are not trusted)")
                eid, win_fields = grounded_logmatch
                lm = _replace(ir.log_match, event_id=str(eid), win_fields=tuple(win_fields),
                              program="", match="")
                ir = _replace(ir, log_match=lm)
                trace.record("rule_ground", MetaSource.DETERMINISTIC,
                             event_id=str(eid), fields=[list(p) for p in win_fields])
        elif ir.file_integrity is not None and ir.correlation is not None:
            ir = _replace(ir, correlation=None)
        # Coerce common LLM field synonyms (including client field names) to canonical.
        if ir.correlation and ir.correlation.field not in schema.field_map:
            # Build reverse map: client_field -> canonical
            reverse = {v: k for k, v in schema.field_map.items()}
            synonyms = {
                "source_ip": "src_ip", "source_address": "src_ip", "src_addr": "src_ip",
                "ip": "src_ip", "remote_ip": "src_ip", "client_ip": "src_ip",
                "username": "user", "account": "user", "login": "user",
            }
            synonyms.update(reverse)
            mapped = synonyms.get(ir.correlation.field) or \
                synonyms.get(ir.correlation.field.lower().replace("-", "_"))
            if mapped and mapped in schema.field_map:
                from dataclasses import replace as _replace
                ir = _replace(ir, correlation=_replace(ir.correlation, field=mapped))
        # GROUND the correlation threshold on the OBSERVED burst (password spraying): RAMPART
        # fixes the frequency count to the observed breadth, DISCARDING the LLM's guess. No
        # real burst observed -> refuse (no closed=True without a provable burst) — the same
        # data-honesty invariant as process_exec / log-match grounding.
        if ir.correlation is not None and correlation_event_id(ttp.technique_id) is not None:
            if not grounded_correlation_count:
                trace.record("rule_validate", MetaSource.FALLBACK,
                             error="correlation: no salient burst observed to ground the threshold")
                raise RuleGenerationError(
                    "correlation: no OBSERVED burst could be grounded (need >= the minimum "
                    "distinct-account failures; the LLM threshold is not trusted)")
            from dataclasses import replace as _replace
            # RAMPART fixes BOTH the threshold (observed breadth) AND the field (the source —
            # spray is many accounts from ONE source, never the user). The LLM is not trusted
            # for either; it only refined the title/timeframe.
            cfield = correlation_field(ttp.technique_id)
            corr = _replace(ir.correlation, count=int(grounded_correlation_count))
            if cfield and cfield in schema.field_map:
                corr = _replace(corr, field=cfield)
            ir = _replace(ir, correlation=corr)
            trace.record("rule_ground", MetaSource.DETERMINISTIC,
                         correlation_count=int(grounded_correlation_count),
                         correlation_field=ir.correlation.field)
        problems = self._schema_problems(ir, schema)
        _, form_errors = ir.validate()
        problems += form_errors
        if problems:
            trace.record("rule_validate", MetaSource.FALLBACK, errors=problems)
            raise RuleShapeError(problems)  # malformed generation -> retryable with feedback

        emitted = ("process_exec" if ir.process_exec else
                   "log_match" if ir.log_match else
                   "file_integrity" if ir.file_integrity else "correlation")
        trace.record("rule_validate", MetaSource.DETERMINISTIC, ok=True,
                     mechanism=emitted,
                     field=ir.correlation.field if ir.correlation else None,
                     client_field=schema.client_field(ir.correlation.field) if ir.correlation else None)
        return ir

    # Interpreters, interpreter+flag, and bare shell metacharacters — any of these as a
    # match pattern makes a process_exec rule fire on essentially EVERY shell command
    # snoopy/auditd logs: "a shell ran" = unmanageable noise, the opposite of a precise
    # detection. (A real Mistral run produced exactly this soup; the narrow old guard
    # let it through — see live finding 2026-06-09.)
    _TOO_GENERIC = {
        "-c", "*", "",
        ";", "&", "|", "&&", "||", "`", "$(", "$()", "${", "|&", ">", ">>", "<", "&>",
    }
    # A process_exec rule must key on a SPECIFIC TOOL invocation (base64, curl, python,
    # /dev/tcp …) — never on a shell interpreter, whatever its flags. "bash -i" / "sh -i"
    # / "bash -c" / bare "bash" are shell-MODE activity (every interactive/script shell),
    # not a malicious IOC: far too many false positives at level 12. So any pattern whose
    # first token is a shell interpreter is dropped. (Martin's standing rule 2026-06-09:
    # specific patterns proven by their own atomic, never bare interactive-shell tokens.)
    _SHELL_BINS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "exec",
                   "/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/usr/bin/sh", "/usr/bin/bash"}

    @staticmethod
    def _too_generic(pattern: str) -> bool:
        """A pattern is noise (NOT a precise IOC) if it is a bare metacharacter, carries
        no real command token (<3 alphanumerics, e.g. ';' '$(' '`'), or is led by a shell
        interpreter (shell-mode activity, not a specific tool). A real IOC like 'base64 -d'
        / 'curl http' / 'python -c' survives."""
        p = pattern.strip().lower()
        if p in RuleGenerator._TOO_GENERIC:
            return True
        tokens = p.split()
        if tokens and tokens[0] in RuleGenerator._SHELL_BINS:
            return True
        return sum(ch.isalnum() for ch in p) < 3   # metacharacter soup, no real token

    @staticmethod
    def _schema_problems(ir: RuleIR, schema: LogSchema) -> list[str]:
        errs: list[str] = []
        if ir.process_exec is not None:
            # command_contains is now GROUNDED tokens (binary + >=1 distinctive arg),
            # derived from the observed command. Precision comes from the AND-combination
            # (binary .*? arg), so we do NOT apply per-token genericity here (a short
            # distinctive flag like '-d'/'-4000' is fine IN COMBINATION). Require the
            # binary + at least one distinctive arg, and the binary must not be a bare
            # shell interpreter (defence in depth; ground_pattern already enforces this).
            toks = [t.strip() for t in ir.process_exec.command_contains if t and t.strip()]
            if len(toks) < 2:
                errs.append("process_exec not grounded: needs binary + >=1 distinctive arg "
                            "(derived from the observed command)")
            elif toks[0].rsplit("/", 1)[-1] in RuleGenerator._SHELL_BINS:
                errs.append(f"process_exec binary is a shell interpreter {toks[0]!r} "
                            "(shell-mode noise, not a specific tool)")
            if not ir.technique_id:
                errs.append("missing technique_id")
            return errs
        if ir.log_match is not None:
            lm = ir.log_match
            if is_field_narrowed_logmatch(ir.technique_id) or lm.event_id:
                # Field-narrowed Windows log-match: require the Event ID AND >=1 distinctive
                # win.eventdata field. The Event ID alone is too broad (the log-match analog
                # of "a process ran"), so a precise rule MUST narrow on a field (RC4 0x17,
                # replication GUID, ...). Same precision contract as process_exec grounding.
                if not lm.event_id:
                    errs.append("field-narrowed log_match missing event_id (Windows Event ID)")
                if not lm.win_fields:
                    errs.append("field-narrowed log_match needs >=1 distinctive win.eventdata "
                                "field — the Event ID alone is too broad (noise)")
            elif not lm.match:
                # Native-chain / Linux log-match: needs a message substring (the signal).
                errs.append("log_match missing match (log message substring)")
            if not ir.technique_id:
                errs.append("missing technique_id")
            return errs
        if ir.file_integrity is not None:
            # FIM rule: no client correlation field needed; require a path marker.
            if not ir.file_integrity.path_contains:
                errs.append("file_integrity missing path_contains")
            if not ir.technique_id:
                errs.append("missing technique_id")
            return errs
        if ir.correlation is None:
            errs.append("missing correlation block")
        elif ir.correlation.field not in schema.field_map:
            errs.append(f"correlation field '{ir.correlation.field}' not in client schema")
        if not ir.technique_id:
            errs.append("missing technique_id")
        return errs
