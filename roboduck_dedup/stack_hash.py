"""
Layer 1: Stack-hash based crash deduplication.

Sanitizers are configured with dedup_token_length=N, causing them to emit
DEDUP_TOKEN lines. Crashes with the same token hash are bucketed together.
This prevents the same stack-equivalent crash from flooding the system.

Extracted from crs/modules/fuzzing.py (CorpusManager.add_crash).
"""
from __future__ import annotations

import hashlib
import logging
import re

log = logging.getLogger(__name__)

DEDUPE_FRAMES_C = 5
DEDUPE_FRAMES_JAVA = 14
MAX_CRASHES_PER_BUCKET = 5

# Matches sanitizer DEDUP_TOKEN lines in stderr
PAT_DEDUP_TOKEN = re.compile(r"DEDUP_TOKEN: (.*)")


def extract_dedup_token(stderr: str) -> str:
    """Extract and hash all DEDUP_TOKEN lines from sanitizer output."""
    tokens = PAT_DEDUP_TOKEN.findall(stderr)
    if not tokens:
        return ""
    return hashlib.sha1("".join(tokens).encode()).hexdigest()


def sanitize_token(token: str) -> str:
    """Make a dedup token path-safe; hash if it contains unusual chars."""
    if not token:
        return "UNKNOWN"
    if len(token) > 64 or re.search(r"[^a-zA-Z0-9_|+:~<>.,-=]", token):
        return hashlib.sha1(token.encode()).hexdigest()
    return token


class StackHashDedup:
    """
    In-memory stack-hash deduplicator.

    Maintains a dict of dedup_token -> list[crash_sha1].
    Returns True from add_crash() if the crash is new to this bucket
    (or the bucket hasn't hit MAX_CRASHES_PER_BUCKET).
    """
    def __init__(self, max_per_bucket: int = MAX_CRASHES_PER_BUCKET):
        self.max_per_bucket = max_per_bucket
        self.buckets: dict[str, list[str]] = {}
        self.seen_hashes: set[str] = set()

    def add_crash(self, crash_data: bytes, dedup_token: str) -> bool:
        """
        Register a crash. Returns True if this crash should be processed
        further (new or bucket not full), False if it should be skipped.
        """
        token = sanitize_token(dedup_token)
        sha1 = hashlib.sha1(crash_data).hexdigest()

        if sha1 in self.seen_hashes:
            return False

        bucket = self.buckets.get(token, [])
        if len(bucket) >= self.max_per_bucket:
            log.debug("Bucket %s full (%d), skipping crash %s", token, len(bucket), sha1)
            return False

        bucket.append(sha1)
        self.buckets[token] = bucket
        self.seen_hashes.add(sha1)
        log.info("New crash in bucket %s: %s (%d in bucket)", token, sha1, len(bucket))
        return True
