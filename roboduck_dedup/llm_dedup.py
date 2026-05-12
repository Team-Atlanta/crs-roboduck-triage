"""
Layer 2: LLM-based semantic crash deduplication.

Uses a single-token logprob classifier (via litellm) to determine whether
a newly triaged vulnerability matches an existing known vuln or is new.

Extracted from crs/agents/triage.py (DedupClassifier) and
crs/agents/classifier.py (Classifier).
"""
from __future__ import annotations

import logging
import math
from typing import Literal

from roboduck_dedup.types import AnalyzedVuln

log = logging.getLogger(__name__)

SYSTEM_PROMPT_TEMPLATE = """\
Seed: {seed}
<instructions>
After careful analysis, a fork of the software project {project_name} \
has been found to have some security vulnerabilities. Another vulnerability \
report has just come in. It is either a duplicate of one of the EXISTING vulnerabilities, \
or represents a NEW vulnerability. Note that a report that details the same \
vulnerability, but in more detail or precision is NOT a new vulnerability!

After carefully reading through the available vulnerabilities and the recent \
report, make your decision. If you believe this is a new vulnerability that \
is not covered by the existing reports, immediately output only the string \
NEW.

If instead you believe this report is covered under another report, immediately \
output the ID of the other report.
</instructions>
<options>
{options_xml}
</options>
<important>
You must respond ONLY with one of the following options (with no other output before or after):
{option_keys}
</important>"""

USER_PROMPT_TEMPLATE = "Recent report:\n{vuln_report}"


def _build_options_xml(candidates: list[AnalyzedVuln]) -> tuple[str, str, list[str]]:
    """Build the XML options block and key list for the classifier prompt."""
    parts = []
    keys = []
    for i, vuln in enumerate(candidates):
        parts.append(
            f"<option>\n<id>{i}</id>\n<details>\n{vuln.format()}\n</details>\n</option>"
        )
        keys.append(str(i))
    parts.append(
        '<option>\n<id>NEW</id>\n<details>\nnew vulnerability, different from any others in this list\n</details>\n</option>'
    )
    keys.append("NEW")
    return "\n".join(parts), ", ".join(keys), keys


class LLMDedup:
    """
    Semantic vulnerability deduplicator using LLM logprob classification.

    Given a new AnalyzedVuln and a list of existing vulns, asks the LLM
    to pick the best match (or "NEW") using a single output token with
    logprobs, then normalizes probabilities across all options.
    """

    def __init__(self, model: str = "gpt-4o-mini-2024-07-18"):
        self.model = model

    async def dedupe(
        self,
        project_name: str,
        vuln: AnalyzedVuln,
        candidates: list[AnalyzedVuln],
    ) -> tuple[int, float]:
        """
        Classify whether vuln matches an existing candidate or is new.

        Returns:
            (index, confidence) where index is the candidate index or -1 for NEW.
        """
        if not candidates:
            return (-1, 1.0)

        assert len(candidates) <= 1000, (
            "Classifier limited to <1000 candidates (single-token constraint)"
        )

        options_xml, option_keys_str, all_keys = _build_options_xml(candidates)

        import random
        import litellm
        seed = random.randbytes(10).hex()

        system_msg = SYSTEM_PROMPT_TEMPLATE.format(
            seed=seed,
            project_name=project_name,
            options_xml=options_xml,
            option_keys=option_keys_str,
        )
        user_msg = USER_PROMPT_TEMPLATE.format(vuln_report=vuln.format())

        response = await litellm.acompletion(
            model=self.model,
            messages=[
                {"role": "system", "content": system_msg},
                {"role": "user", "content": user_msg},
            ],
            temperature=0,
            max_tokens=1,
            logprobs=True,
            top_logprobs=min(20, 2 * len(all_keys)),
        )

        choice = response.choices[0]
        logprobs = choice.logprobs
        if logprobs is None or not logprobs.content:
            # Fallback: parse the text response
            text = choice.message.content.strip()
            if text == "NEW":
                return (-1, 0.5)
            try:
                return (int(text), 0.5)
            except ValueError:
                log.warning("LLM returned unparseable response: %r, treating as NEW", text)
                return (-1, 0.5)

        # Map token strings to our typed keys
        key_set = set(all_keys)
        token_probs: dict[str, float] = {}
        for tp in logprobs.content[0].top_logprobs:
            if tp.token in key_set:
                token_probs[tp.token] = math.exp(tp.logprob)

        # Build probability dict for all options, default 0
        prob_dict: dict[str, float] = {k: token_probs.get(k, 0.0) for k in all_keys}

        # Normalize
        total = sum(prob_dict.values())
        if total > 0:
            prob_dict = {k: v / total for k, v in prob_dict.items()}

        # Find best
        best_key = max(prob_dict, key=lambda k: prob_dict[k])
        confidence = prob_dict[best_key]

        log.info("LLM dedup result: best=%s confidence=%.3f probs=%s", best_key, confidence, prob_dict)

        if best_key == "NEW":
            return (-1, confidence)
        else:
            return (int(best_key), confidence)
