"""
Two-layer crash deduplication extracted from Theori's CRS (roboduck).

Layer 1: Stack-hash dedup using sanitizer dedup_token_length output.
Layer 2: LLM-based semantic dedup using logprob classification.

Usage:
    from roboduck_dedup import StackHashDedup, LLMDedup, AnalyzedVuln

    # Layer 1: fast stack-hash bucketing
    stack_dedup = StackHashDedup()
    is_new = stack_dedup.add_crash(crash_bytes, dedup_token)

    # Layer 2: semantic dedup via LLM classifier
    llm_dedup = LLMDedup(model="gpt-4o-mini-2024-07-18")
    vuln = AnalyzedVuln(function="parse_header", file="parser.c",
                        description="heap overflow in header parsing",
                        conditions="input longer than 256 bytes")
    idx, confidence = await llm_dedup.dedupe(project_name, vuln, existing_vulns)
"""
from roboduck_dedup.stack_hash import StackHashDedup
from roboduck_dedup.llm_dedup import LLMDedup
from roboduck_dedup.types import AnalyzedVuln

__all__ = ["StackHashDedup", "LLMDedup", "AnalyzedVuln"]
