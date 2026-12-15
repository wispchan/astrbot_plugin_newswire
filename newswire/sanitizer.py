"""Configurable prompt sensitive-word sanitization before LLM calls."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass

logger = logging.getLogger(__name__)

DEFAULT_SENSITIVE_WORD_REPLACEMENT = "[已脱敏]"

DEFAULT_SENSITIVE_WORD_RULES: tuple[str, ...] = (
    r"re:CVE-\d{4}-\d+ => [安全漏洞编号]",
    r"re:jailbreak(?:ing|ed|s)? => 越狱",
    r"re:jailbroken => 已越狱",
)


@dataclass(frozen=True, slots=True)
class SensitiveWordRule:
    """A compiled single replacement rule for sanitizing outgoing LLM prompts."""

    raw: str
    pattern: re.Pattern[str]
    replacement: str
    is_regex: bool = False


@dataclass(frozen=True, slots=True)
class SanitizeReport:
    """Summary of replacements performed on one prompt or prompt pair."""

    total_replacements: int = 0
    matched_rules: tuple[str, ...] = ()


def parse_sensitive_word_rule(entry: str) -> SensitiveWordRule | None:
    """Parse one rule string into a compiled SensitiveWordRule.

    Supported formats (all case-insensitive):
    - ``word => replacement``: literal substring replacement
    - ``word``: literal substring replacement using ``[已脱敏]``
    - ``re:<regex> => replacement`` (or ``regex:<regex> => replacement``): regex replacement
    - ``re:<regex>``: regex replacement using ``[已脱敏]``
    """
    raw = str(entry).strip()
    if not raw:
        return None

    if "=>" in raw:
        lhs_raw, rhs_raw = raw.split("=>", 1)
        lhs = lhs_raw.strip()
        replacement = rhs_raw.strip()
    else:
        lhs = raw
        replacement = DEFAULT_SENSITIVE_WORD_REPLACEMENT

    is_regex = False
    lhs_lower = lhs.lower()
    if lhs_lower.startswith("re:"):
        is_regex = True
        expr = lhs[3:].strip()
    elif lhs_lower.startswith("regex:"):
        is_regex = True
        expr = lhs[6:].strip()
    else:
        expr = lhs

    if not expr:
        return None

    if is_regex:
        try:
            pattern = re.compile(expr, re.IGNORECASE)
        except re.error as exc:
            logger.warning("[newswire] 忽略无效的敏感词正则规则 %r: %s", raw, exc)
            return None
    else:
        pattern = re.compile(re.escape(expr), re.IGNORECASE)

    return SensitiveWordRule(
        raw=raw,
        pattern=pattern,
        replacement=replacement,
        is_regex=is_regex,
    )


def compile_sensitive_word_rules(entries: Sequence[str]) -> tuple[SensitiveWordRule, ...]:
    """Compile a sequence of rule strings, skipping blank or invalid entries."""
    compiled: list[SensitiveWordRule] = []
    for entry in entries:
        rule = parse_sensitive_word_rule(entry)
        if rule is not None:
            compiled.append(rule)
    return tuple(compiled)


class PromptSanitizer:
    """Apply ordered sensitive-word replacement rules to outgoing LLM prompts."""

    def __init__(self, rules: Sequence[SensitiveWordRule] = ()) -> None:
        self._rules = tuple(rules)

    @classmethod
    def from_entries(cls, entries: Sequence[str]) -> PromptSanitizer:
        return cls(compile_sensitive_word_rules(entries))

    @property
    def rules(self) -> tuple[SensitiveWordRule, ...]:
        return self._rules

    @property
    def enabled(self) -> bool:
        return bool(self._rules)

    def sanitize_text(self, text: str) -> tuple[str, SanitizeReport]:
        """Sanitize a single text string and return ``(sanitized_text, report)``."""
        if not text or not self._rules:
            return text, SanitizeReport()

        current = text
        total = 0
        matched: list[str] = []
        for rule in self._rules:
            current, count = rule.pattern.subn(
                lambda _m, repl=rule.replacement: repl,
                current,
            )
            if count > 0:
                total += count
                matched.append(rule.raw)
        return current, SanitizeReport(total_replacements=total, matched_rules=tuple(matched))

    def sanitize_prompts(
        self,
        system_prompt: str,
        prompt: str,
    ) -> tuple[str, str, SanitizeReport]:
        """Sanitize a ``(system_prompt, prompt)`` pair and aggregate replacement stats."""
        if not self._rules:
            return system_prompt, prompt, SanitizeReport()

        clean_sys, sys_rep = self.sanitize_text(system_prompt)
        clean_prompt, prompt_rep = self.sanitize_text(prompt)
        merged_rules = list(sys_rep.matched_rules)
        for rule_raw in prompt_rep.matched_rules:
            if rule_raw not in merged_rules:
                merged_rules.append(rule_raw)
        return (
            clean_sys,
            clean_prompt,
            SanitizeReport(
                total_replacements=sys_rep.total_replacements + prompt_rep.total_replacements,
                matched_rules=tuple(merged_rules),
            ),
        )
