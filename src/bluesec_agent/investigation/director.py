"""Question-driven investigation support for small SOC language models.

The director never assigns a verdict and does not memorize incident examples. It
organizes *observed graph evidence* into causal questions, tracks coverage and
ranks future observations by expected information gain. The model still makes
hypotheses, chooses an actual tool, and writes the final incident assessment.
"""

from bluesec_agent.investigation.case_file import CaseFileWriter
from bluesec_agent.investigation.frontier import FrontierRanking, RankedCandidate
from bluesec_agent.investigation.review_prompts import ReviewPrompts

__all__ = ["InvestigationDirector", "RankedCandidate"]


class InvestigationDirector(FrontierRanking, CaseFileWriter, ReviewPrompts):
    """Extract evidence coverage and next questions from a live graph.

    There are two competing hypotheses throughout the investigation. Neither is
    accepted just because an executable is signed or an account is privileged.
    Missing graph coverage is not negative evidence.
    """

    def __init__(self, *, frontier_limit: int = 11, per_owner_limit: int = 7) -> None:
        self.frontier_limit = frontier_limit
        self.per_owner_limit = per_owner_limit
