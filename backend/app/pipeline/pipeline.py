"""Pipeline runner executing ordered stages over ScanContext."""

from collections.abc import Awaitable, Callable

from app.pipeline.context import ScanContext
from app.pipeline.stages import (
    DetectStage,
    ExplainStage,
    ParseStage,
    RemediateStage,
    Stage,
    ValidateStage,
)


class Pipeline:
    """Sequential pipeline executing Stage instances."""

    def __init__(self, stages: list[Stage]) -> None:
        self.stages = stages

    async def run(
        self,
        ctx: ScanContext,
        on_stage: Callable[[str], Awaitable[None]] | None = None,
    ) -> ScanContext:
        """Execute all stages in order, optionally reporting stage transitions."""
        for stage in self.stages:
            if on_stage is not None:
                await on_stage(stage.name)
            ctx = await stage.run(ctx)
        return ctx


def build_detection_pipeline() -> Pipeline:
    """Return detection-only pipeline (Validate -> Parse -> Detect)."""
    return Pipeline([ValidateStage(), ParseStage(), DetectStage()])


def build_full_pipeline() -> Pipeline:
    """Return full scan pipeline (Validate -> Parse -> Detect -> Explain -> Remediate)."""
    return Pipeline(
        [
            ValidateStage(),
            ParseStage(),
            DetectStage(),
            ExplainStage(),
            RemediateStage(),
        ]
    )
