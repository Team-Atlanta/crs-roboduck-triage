#!/usr/bin/env python3
"""Roboduck triage runner: two-layer POV deduplication for oss-crs ensemble.

Layer 1: Stack-hash dedup via sanitizer DEDUP_TOKEN output (fast, exact).
Layer 2: LLM semantic dedup via logprob classifier (slower, catches
         different-stack-same-root-cause duplicates).
"""

import asyncio
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# roboduck_dedup is copied to /opt in the Docker image
sys.path.insert(0, '/opt')
from roboduck_dedup import StackHashDedup, LLMDedup, AnalyzedVuln
from roboduck_dedup.stack_hash import extract_dedup_token

logging.basicConfig(
    level=logging.INFO,
    format='[triage] %(asctime)s %(levelname)s %(message)s',
    stream=sys.stderr,
)
log = logging.getLogger(__name__)

HARNESS_NAME = os.environ['OSS_CRS_TARGET_HARNESS']
REPLAY_TIMEOUT = 30
POLL_INTERVAL = 2

# LLM config: prefer framework-provided env vars, fall back to direct ones
LITELLM_URL = os.environ.get('OSS_CRS_LLM_API_URL', os.environ.get('LITELLM_URL', ''))
LITELLM_KEY = os.environ.get('OSS_CRS_LLM_API_KEY', os.environ.get('LITELLM_KEY', ''))
LLM_MODEL = os.environ.get('LLM_MODEL', 'gpt-4o-mini-2024-07-18')
LLM_ENABLED = bool(LITELLM_URL)

FETCHED_POV_DIR = Path('/fetched_povs')
BUILD_DIR = Path('/out')

# Sanitizer env vars for replay, enabling dedup tokens (address sanitizer only)
DEDUPE_FRAMES = 5
SANITIZER_REPLAY_ENV = {
    'ASAN_OPTIONS': f'dedup_token_length={DEDUPE_FRAMES}:print_stacktrace=1',
}


def setup_libcrs():
    """Download build output from the ensemble."""
    subprocess.run(
        ['libCRS', 'download-build-output', 'build', str(BUILD_DIR)],
        check=True,
    )


def setup_llm():
    """Configure litellm if LLM endpoint is available."""
    if not LLM_ENABLED:
        log.info('LLM dedup disabled (LITELLM_URL not set)')
        return
    os.environ.setdefault('OPENAI_API_BASE', LITELLM_URL)
    if LITELLM_KEY:
        os.environ.setdefault('OPENAI_API_KEY', LITELLM_KEY)
    log.info('LLM dedup enabled: model=%s endpoint=%s', LLM_MODEL, LITELLM_URL)


def fetch_new_povs() -> list[str]:
    """One-shot fetch of new POVs, returns list of new filenames."""
    result = subprocess.run(
        ['libCRS', 'fetch', 'pov', str(FETCHED_POV_DIR)],
        check=True,
        capture_output=True,
        text=True,
    )
    return [f for f in result.stdout.strip().splitlines() if f]


def replay_pov(harness_path: Path, pov_path: Path) -> str | None:
    """Replay a POV against the harness. Returns stderr on crash, None otherwise."""
    env = {**os.environ, **SANITIZER_REPLAY_ENV}
    try:
        result = subprocess.run(
            [str(harness_path), str(pov_path)],
            timeout=REPLAY_TIMEOUT,
            capture_output=True,
            env=env,
        )
        if result.returncode == 0:
            return None
        return result.stderr.decode('utf-8', errors='replace')
    except subprocess.TimeoutExpired:
        return None
    except Exception as e:
        log.warning('Failed to replay %s: %s', pov_path, e)
        return None


def parse_crash_summary(stderr: str) -> AnalyzedVuln | None:
    """
    Extract a basic vulnerability summary from sanitizer output.

    This provides the structured description that the LLM dedup classifier
    uses to compare against known vulns. For a production system this would
    be the output of a full triage agent; here we extract what we can from
    the sanitizer output directly.
    """
    # Try to find crash type
    crash_type = "unknown"
    for pattern, label in [
        (r'ERROR: AddressSanitizer: (\S+)', None),
        (r'ERROR: MemorySanitizer: (\S+)', None),
        (r'runtime error: (.+)', None),
    ]:
        m = re.search(pattern, stderr)
        if m:
            crash_type = label or m.group(1)
            break

    # Try to extract the crashing function from the first stack frame
    function = "unknown"
    file_path = "unknown"
    frame_match = re.search(
        r'#0 0x[0-9a-f]+ in (\S+)\s+(\S+:\d+)', stderr
    )
    if frame_match:
        function = frame_match.group(1)
        file_path = frame_match.group(2)

    # Extract the first few meaningful stack frames as description
    frames = re.findall(r'(#\d+ 0x[0-9a-f]+ in .+)', stderr)
    description = f"{crash_type} crash"
    if frames:
        description = f"{crash_type}: " + " -> ".join(
            re.sub(r'#\d+ 0x[0-9a-f]+ in ', '', f).strip()
            for f in frames[:3]
        )

    # Conditions: just note the crash type for now
    conditions = f"Input triggers {crash_type} in {function}"

    return AnalyzedVuln(
        function=function,
        file=file_path,
        description=description,
        conditions=conditions,
    )


async def triage_loop():
    """Main loop: fetch POVs, two-layer dedup, submit unique ones."""
    harness_path = BUILD_DIR / HARNESS_NAME
    if not harness_path.exists():
        log.error('Harness not found: %s', harness_path)
        sys.exit(1)

    # Layer 1: stack-hash dedup (always active)
    stack_dedup = StackHashDedup()

    # Layer 2: LLM semantic dedup (if configured)
    llm_dedup = LLMDedup(model=LLM_MODEL) if LLM_ENABLED else None
    known_vulns: list[AnalyzedVuln] = []

    log.info('Starting triage loop for harness: %s (LLM=%s)', HARNESS_NAME, LLM_ENABLED)

    while True:
        new_files = fetch_new_povs()

        for filename in new_files:
            pov_file = FETCHED_POV_DIR / filename
            if not pov_file.is_file():
                continue

            log.info('Processing POV: %s', filename)

            stderr = replay_pov(harness_path, pov_file)
            if stderr is None:
                log.info('  No crash for %s, skipping', filename)
                continue

            # Read crash input
            crash_data = pov_file.read_bytes()

            # --- Layer 1: Stack-hash dedup ---
            dedup_token = extract_dedup_token(stderr)
            if not stack_dedup.add_crash(crash_data, dedup_token):
                log.info('  DUPLICATE (stack-hash), skipping %s', filename)
                continue

            # --- Layer 2: LLM semantic dedup (if enabled) ---
            if llm_dedup and known_vulns:
                vuln = parse_crash_summary(stderr)
                if vuln:
                    try:
                        idx, confidence = await llm_dedup.dedupe(
                            HARNESS_NAME, vuln, known_vulns
                        )
                        if idx >= 0:
                            log.info(
                                '  DUPLICATE (LLM, matched vuln #%d, conf=%.3f), skipping %s',
                                idx, confidence, filename,
                            )
                            continue
                        log.info('  LLM says NEW (conf=%.3f)', confidence)
                    except Exception:
                        log.exception('  LLM dedup failed, falling through to submit')

            # Track for future LLM dedup
            vuln_summary = parse_crash_summary(stderr)
            if vuln_summary:
                known_vulns.append(vuln_summary)

            # Submit unique crash
            subprocess.run(
                ['libCRS', 'submit', 'pov', str(pov_file)],
                check=True,
            )
            log.info(
                '  UNIQUE crash #%d, submitted %s',
                len(known_vulns), filename,
            )

        time.sleep(POLL_INTERVAL)


def main():
    FETCHED_POV_DIR.mkdir(parents=True, exist_ok=True)
    setup_libcrs()
    setup_llm()
    asyncio.run(triage_loop())


if __name__ == '__main__':
    main()
