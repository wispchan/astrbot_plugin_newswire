"""Unit tests for prompt sensitive-word sanitization and config integration."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from newswire.config import NewswireConfig
from newswire.models import (
    BriefingDocument,
    BriefingSource,
    BriefItem,
    RawArticle,
)
from newswire.pipeline import NewswirePipeline
from newswire.sanitizer import (
    DEFAULT_SENSITIVE_WORD_REPLACEMENT,
    DEFAULT_SENSITIVE_WORD_RULES,
    PromptSanitizer,
    parse_sensitive_word_rule,
)
from newswire.storage import NewswireStorage


def test_default_rules_sanitize_cve_and_jailbreak_variants() -> None:
    sanitizer = PromptSanitizer.from_entries(DEFAULT_SENSITIVE_WORD_RULES)
    assert sanitizer.enabled

    sample = (
        "微软发布带外紧急补丁修复IIS零日漏洞CVE-2026-105519；"
        "另附 cve-2024-1234 详情。主机 Softmod/Jailbreak 与 jailbreaking、"
        "jailbreaks、jailbroken 均需脱敏，普通词 CVE 或 越狱 保持不变。"
    )
    cleaned, report = sanitizer.sanitize_text(sample)

    assert "CVE-2026-105519" not in cleaned
    assert "cve-2024-1234" not in cleaned
    assert "jailbreak" not in cleaned.lower()
    assert "jailbroken" not in cleaned.lower()
    assert "零日漏洞[安全漏洞编号]" in cleaned
    assert "另附 [安全漏洞编号] 详情" in cleaned
    assert "Softmod/越狱" in cleaned
    assert "越狱、越狱、已越狱" in cleaned
    assert "普通词 CVE 或 越狱 保持不变" in cleaned
    assert report.total_replacements == 6
    assert len(report.matched_rules) == 3


def test_rule_parsing_literal_regex_default_and_invalid(caplog: pytest.LogCaptureFixture) -> None:
    # Plain literal without => uses default replacement
    r1 = parse_sensitive_word_rule("SecretToken")
    assert r1 is not None and not r1.is_regex
    assert r1.replacement == DEFAULT_SENSITIVE_WORD_REPLACEMENT

    # Literal with regex metacharacters and backslash in replacement must not crash
    r2 = parse_sensitive_word_rule(r"C++ (Beta) => CPP")
    assert r2 is not None and not r2.is_regex
    s = PromptSanitizer([r1, r2])
    out, rep = s.sanitize_text("Use secrettoken and c++ (beta) now")
    assert out == r"Use [已脱敏] and CPP now"
    assert rep.total_replacements == 2

    # Explicit empty replacement removes match
    r3 = parse_sensitive_word_rule("remove_me =>")
    assert r3 is not None and r3.replacement == ""
    out3, _ = PromptSanitizer([r3]).sanitize_text("keep REMOVE_ME ok")
    assert out3 == "keep  ok"

    # regex: prefix works and invalid regex logs warning without raising
    r4 = parse_sensitive_word_rule(r"regex:zero[- ]day => 未知漏洞")
    assert r4 is not None and r4.is_regex
    out4, _ = PromptSanitizer([r4]).sanitize_text("A Zero-Day bug")
    assert out4 == "A 未知漏洞 bug"

    with caplog.at_level(logging.WARNING):
        bad = parse_sensitive_word_rule("re:[unclosed => x")
    assert bad is None
    assert "忽略无效的敏感词正则规则" in caplog.text


def test_config_defaults_override_and_schema_sync() -> None:
    schema = json.loads((ROOT_DIR / "_conf_schema.json").read_text(encoding="utf-8"))
    assert schema["prompt_sensitive_words"]["default"] == list(DEFAULT_SENSITIVE_WORD_RULES)

    # Legacy config missing the new key receives default rules
    cfg_default = NewswireConfig.from_mapping({"briefing_title": "测试专线"})
    assert cfg_default.prompt_sensitive_words == list(DEFAULT_SENSITIVE_WORD_RULES)
    assert cfg_default.build_prompt_sanitizer().enabled

    # Explicitly emptying the list disables sanitization
    cfg_disabled = NewswireConfig.from_mapping({"prompt_sensitive_words": []})
    assert cfg_disabled.prompt_sensitive_words == []
    assert not cfg_disabled.build_prompt_sanitizer().enabled

    # Custom list overrides defaults
    cfg_custom = NewswireConfig.from_mapping(
        {"prompt_sensitive_words": ["foo => bar", "baz"]}
    )
    out, rep = cfg_custom.build_prompt_sanitizer().sanitize_text("FOO and BAZ")
    assert out == "bar and [已脱敏]"
    assert rep.total_replacements == 2


ROOT_DIR = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_pipeline_sanitizes_pass_a_pass_b_history_and_preserves_urls(
    tmp_path: Path,
) -> None:
    storage = NewswireStorage(tmp_path / "newswire.db")
    await storage.initialize()
    pipeline = NewswirePipeline(storage)
    now_ts = 1_797_156_000

    try:
        # 1. Seed a prior 72h briefing containing a CVE identifier
        prior_doc = BriefingDocument(
            edition_date="2026-12-12",
            overview="昨日简报",
            headlines=[],
            briefs=[
                BriefItem(
                    cluster_id=1,
                    category="安全",
                    title="微软发布带外补丁修复IIS零日漏洞CVE-2026-105519",
                    summary="微软紧急修复 CVE-2026-105519 漏洞。",
                    sources=[BriefingSource(name="TechPowerUp", url="https://example.com/old")],
                )
            ],
        )
        await storage.save_briefing(
            edition_date="2026-12-12",
            created_ts=now_ts - 86400,
            status="ready",
            scanned_count=1,
            passed_count=1,
            document=prior_doc,
            briefed_article_ids=[],
        )

        # 2. Seed a new article containing both a CVE number and Jailbreak, plus a CVE in URL
        article_url = "https://www.techpowerup.com/news/cve-2026-142748-jailbreak-fix"
        await storage.upsert_articles(
            [
                (
                    RawArticle(
                        dedup_key="art-sec-1",
                        source_key="techpowerup",
                        canonical_url=article_url,
                        title="Critical CVE-2026-142748 and Console Jailbreak Patch Released",
                        summary_text="Emergency fix for CVE-2026-142748 and jailbroken devices.",
                        content_text=(
                            "Vendors patched CVE-2026-142748 after reports of jailbreak exploits."
                        ),
                        published_ts=now_ts - 3600,
                        fetched_ts=now_ts,
                    ),
                    "passed_rule",
                    None,
                )
            ]
        )

        captured_prompts: list[tuple[str | None, str, str]] = []

        class _CheckingLLM:
            async def generate(
                self,
                *,
                provider_id: str | None,
                system_prompt: str,
                prompt: str,
            ) -> str:
                captured_prompts.append((provider_id, system_prompt, prompt))
                # Simulate strict upstream gateway rejecting raw CVE-YYYY-NNNN or jailbreak
                combined = f"{system_prompt}\n{prompt}"
                assert "CVE-2026-" not in combined
                assert "jailbreak" not in combined.lower()
                assert "jailbroken" not in combined.lower()

                if provider_id == "triage-p":
                    return json.dumps(
                        {
                            "clusters": [
                                {
                                    "cluster_id": 1,
                                    "topic": "安全补丁发布",
                                    "category": "行业动态",
                                    "score": 9,
                                    "article_ids": [1],
                                    "reason": "高危安全更新",
                                }
                            ],
                            "dropped_article_ids": [],
                        },
                        ensure_ascii=False,
                    )
                if provider_id == "editor-p":
                    return json.dumps(
                        {
                            "edition_date": "2026-12-13",
                            "overview": "今日重点关注安全补丁动态。",
                            "headlines": [
                                {
                                    "cluster_id": 1,
                                    "category": "行业动态",
                                    "title": "厂商发布紧急安全补丁",
                                    "summary": "厂商针对近期安全漏洞与越狱风险推送紧急修复补丁。",
                                    "key_specs": ["安全补丁"],
                                }
                            ],
                            "briefs": [],
                        },
                        ensure_ascii=False,
                    )
                raise AssertionError(f"Unexpected provider {provider_id}")

        cfg = NewswireConfig.from_mapping(
            {
                "triage_provider_ids": ["triage-p"],
                "editor_provider_ids": ["editor-p"],
                "rss_sources": ["TechPowerUp|https://www.techpowerup.com/rss/news"],
            }
        )
        record, _, notice = await pipeline.build_briefing(
            cfg,
            _CheckingLLM(),
            force=True,
            poll_first=False,
            now_ts=now_ts,
        )
        assert notice is None
        assert record is not None
        assert len(captured_prompts) == 2
        # Both Pass A and Pass B prompts contain the sanitized replacements
        assert "[安全漏洞编号]" in captured_prompts[0][2]
        assert "越狱" in captured_prompts[0][2]
        assert "[安全漏洞编号]" in captured_prompts[1][2]
        assert "越狱" in captured_prompts[1][2]
        # Original canonical URL hydrated into briefing is completely untouched
        assert record.document.headlines[0].sources[0].url == article_url
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_pipeline_sanitizes_validation_retry_prompt(tmp_path: Path) -> None:
    storage = NewswireStorage(tmp_path / "newswire_retry.db")
    await storage.initialize()
    pipeline = NewswirePipeline(storage)
    now_ts = 1_797_156_000
    try:
        await storage.upsert_articles(
            [
                (
                    RawArticle(
                        dedup_key="art-retry-1",
                        source_key="techpowerup",
                        canonical_url="https://www.techpowerup.com/news/retry-test",
                        title="Normal GPU Release",
                        summary_text="Summary text",
                        content_text="Content text",
                        published_ts=now_ts - 3600,
                        fetched_ts=now_ts,
                    ),
                    "passed_rule",
                    None,
                )
            ]
        )

        attempts = 0
        retry_prompts: list[str] = []

        class _RetryLLM:
            async def generate(
                self,
                *,
                provider_id: str | None,
                system_prompt: str,
                prompt: str,
            ) -> str:
                nonlocal attempts
                attempts += 1
                retry_prompts.append(prompt)
                assert "CVE-2026-99999" not in prompt
                if provider_id == "triage-p":
                    if attempts == 1:
                        # Invalid JSON quoting a CVE inside validation error text
                        return '{"clusters": "CVE-2026-99999"}'
                    return json.dumps(
                        {
                            "clusters": [
                                {
                                    "cluster_id": 1,
                                    "topic": "GPU",
                                    "category": "GPU / 显卡",
                                    "score": 8,
                                    "article_ids": [1],
                                    "reason": "ok",
                                }
                            ],
                            "dropped_article_ids": [],
                        }
                    )
                return json.dumps(
                    {
                        "edition_date": "2026-12-13",
                        "overview": "ok",
                        "headlines": [
                            {
                                "cluster_id": 1,
                                "category": "GPU / 显卡",
                                "title": "新品发布",
                                "summary": "新品发布详情。",
                                "key_specs": ["GPU"],
                            }
                        ],
                        "briefs": [],
                    }
                )

        cfg = NewswireConfig.from_mapping(
            {
                "triage_provider_ids": ["triage-p"],
                "editor_provider_ids": ["editor-p"],
                "rss_sources": ["TechPowerUp|https://www.techpowerup.com/rss/news"],
            }
        )
        record, _, notice = await pipeline.build_briefing(
            cfg, _RetryLLM(), force=True, poll_first=False, now_ts=now_ts
        )
        assert notice is None
        assert record is not None
        assert len(retry_prompts) == 3
        assert "[安全漏洞编号]" in retry_prompts[1]
    finally:
        await storage.close()


def test_status_report_displays_sanitizer_state() -> None:
    from newswire.formatter import format_status_report

    enabled_text = format_status_report(
        NewswireConfig(),
        {},
        recent_counts=(0, 0, 0),
        latest_briefing=None,
        next_poll_dt=None,
        next_push_dt=None,
    )
    assert "敏感词脱敏：已启用（3 条规则）" in enabled_text

    disabled_text = format_status_report(
        NewswireConfig.from_mapping({"prompt_sensitive_words": []}),
        {},
        recent_counts=(0, 0, 0),
        latest_briefing=None,
        next_poll_dt=None,
        next_push_dt=None,
    )
    assert "敏感词脱敏：已关闭" in disabled_text
