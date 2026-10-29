"""
ⒸAngelaMos | 2025
duplicate_detector.py

Lightweight fuzzy duplicate detection for vulnerability reports.

Uses a multi-signal scoring approach without external ML dependencies:
  - Jaccard similarity on title token sets (fast, language-agnostic)
  - Trigram character overlap on description text (catches paraphrasing)
  - CWE ID exact match bonus (strong structural signal)
  - Severity match bonus (same class of issue = higher suspicion)
  - Combined weighted score compared against a configurable threshold

DuplicateCandidate wraps a matched Report with its similarity score
and human-readable explanation. find_duplicates queries existing reports
for the same program and ranks them by similarity, returning only
candidates above the threshold.

Connects to:
  report/Report              - queried for candidate pool
  report/service             - called from submit_report
  report/schemas             - DuplicateCandidateResponse for API output
  report/routes              - exposed via POST /reports/{id}/check-duplicates
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import ReportStatus
from .Report import Report


# ---------------------------------------------------------------------------
# Tuneable weights & thresholds
# ---------------------------------------------------------------------------

#: Minimum combined score to surface a candidate (0.0 – 1.0)
SIMILARITY_THRESHOLD: float = 0.45

#: Individual signal weights (must sum to 1.0)
_W_TITLE: float = 0.40
_W_DESC: float = 0.35
_W_CWE: float = 0.15
_W_SEVERITY: float = 0.10

#: Reports with these terminal statuses are skipped from the candidate pool.
_SKIP_STATUSES: frozenset[ReportStatus] = frozenset(
    {ReportStatus.NOT_APPLICABLE, ReportStatus.INFORMATIVE}
)


# ---------------------------------------------------------------------------
# Domain type
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class DuplicateCandidate:
    """
    A report that may be a duplicate of an incoming submission.
    """

    report_id: UUID
    title: str
    status: ReportStatus
    similarity_score: float
    signals: dict[str, float]


# ---------------------------------------------------------------------------
# Text normalisation helpers
# ---------------------------------------------------------------------------


def _normalise(text: str) -> str:
    """
    Lower-case, strip accents, collapse whitespace, remove punctuation.
    Produces a clean token-ready string.
    """
    # Unicode normalisation → decompose accented chars
    text = unicodedata.normalize("NFD", text)
    text = text.encode("ascii", "ignore").decode()
    text = text.lower()
    # Remove anything that's not alphanumeric or space
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _token_set(text: str) -> set[str]:
    """
    Split normalised text into a set of tokens (removes stop-words < 3 chars).
    """
    return {w for w in _normalise(text).split() if len(w) >= 3}


def _trigrams(text: str) -> set[str]:
    """
    Build a character-level trigram set from normalised text.
    Trigrams are overlap-resilient against minor rewording.
    """
    t = _normalise(text)
    if len(t) < 3:
        return set()
    return {t[i : i + 3] for i in range(len(t) - 2)}


# ---------------------------------------------------------------------------
# Similarity signals
# ---------------------------------------------------------------------------


def _jaccard(a: set, b: set) -> float:
    """
    Jaccard similarity: |intersection| / |union|.
    Returns 0.0 when both sets are empty.
    """
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _title_similarity(incoming: str, existing: str) -> float:
    """
    Jaccard similarity over title token sets.
    """
    return _jaccard(_token_set(incoming), _token_set(existing))


def _description_similarity(incoming: str, existing: str) -> float:
    """
    Trigram overlap between the first 1 000 characters of each description.
    Truncation keeps performance predictable on long write-ups.
    """
    return _jaccard(
        _trigrams(incoming[:1000]),
        _trigrams(existing[:1000]),
    )


def _cwe_bonus(incoming: str | None, existing: str | None) -> float:
    """
    Returns 1.0 when both reports share the same non-null CWE identifier,
    0.0 otherwise.
    """
    if incoming and existing and incoming.strip() == existing.strip():
        return 1.0
    return 0.0


def _severity_bonus(incoming: str, existing: str) -> float:
    """
    Returns 1.0 when severity classes match exactly, 0.0 otherwise.
    """
    return 1.0 if incoming == existing else 0.0


# ---------------------------------------------------------------------------
# Combined scorer
# ---------------------------------------------------------------------------


def _score(
    incoming_title: str,
    incoming_desc: str,
    incoming_cwe: str | None,
    incoming_severity: str,
    candidate: Report,
) -> tuple[float, dict[str, float]]:
    """
    Compute a weighted similarity score between an incoming report and a
    database candidate.

    Returns (combined_score, signal_breakdown).
    """
    title_sim = _title_similarity(incoming_title, candidate.title)
    desc_sim = _description_similarity(incoming_desc, candidate.description)
    cwe_sim = _cwe_bonus(incoming_cwe, candidate.cwe_id)
    sev_sim = _severity_bonus(
        incoming_severity,
        candidate.severity_submitted.value,
    )

    combined = (
        _W_TITLE * title_sim
        + _W_DESC * desc_sim
        + _W_CWE * cwe_sim
        + _W_SEVERITY * sev_sim
    )

    signals = {
        "title": round(title_sim, 4),
        "description": round(desc_sim, 4),
        "cwe": round(cwe_sim, 4),
        "severity": round(sev_sim, 4),
    }
    return round(combined, 4), signals


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def find_duplicates(
    session: AsyncSession,
    program_id: UUID,
    title: str,
    description: str,
    cwe_id: str | None = None,
    severity: str = "MEDIUM",
    limit: int = 5,
    threshold: float = SIMILARITY_THRESHOLD,
    exclude_report_id: UUID | None = None,
) -> list[DuplicateCandidate]:
    """
    Query existing reports for *program_id* and return the top candidates
    that exceed *threshold* similarity, ordered by score descending.

    Parameters
    ----------
    session:
        Active async SQLAlchemy session.
    program_id:
        Restrict the candidate pool to this program's reports.
    title:
        Title of the incoming report.
    description:
        Description text of the incoming report.
    cwe_id:
        Optional CWE identifier (e.g. ``"CWE-79"``).
    severity:
        Severity string (``"LOW"``, ``"MEDIUM"``, ``"HIGH"``, ``"CRITICAL"``).
    limit:
        Maximum number of candidates to return.
    threshold:
        Minimum score for a candidate to be included.
    exclude_report_id:
        Skip this report ID from the pool (used when re-checking an existing
        report against its peers).
    """
    query = select(Report).where(Report.program_id == program_id)

    if exclude_report_id is not None:
        query = query.where(Report.id != exclude_report_id)

    result = await session.execute(query)
    pool: list[Report] = list(result.scalars().all())

    candidates: list[DuplicateCandidate] = []

    for report in pool:
        # Skip terminal non-actionable statuses
        if report.status in _SKIP_STATUSES:
            continue

        combined, signals = _score(
            title, description, cwe_id, severity, report
        )

        if combined >= threshold:
            candidates.append(
                DuplicateCandidate(
                    report_id=report.id,
                    title=report.title,
                    status=report.status,
                    similarity_score=combined,
                    signals=signals,
                )
            )

    # Sort descending by combined score, return top-N
    candidates.sort(key=lambda c: c.similarity_score, reverse=True)
    return candidates[:limit]
