"""Black-box System-Under-Test (SUT) protocol and offline/live-LLM guards.

Strict decoupling guarantee: adapters communicate with any SUT (such as ``evidence-layer``,
a ``no_agent`` baseline, or an opt-in ``single_llm`` baseline) exclusively via subprocess
execution, filesystem artifacts, or HTTP JSON-RPC. Zero Python imports from any SUT.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

from evidence_benchmarks.decimal_stats import PredictedVerdict, to_decimal


class OfflineNetworkPolicyError(RuntimeError):
    """Raised when a live-LLM adapter attempts network calls in offline CI mode."""


class SealedHoldoutViolationError(RuntimeError):
    """Raised when an adversarial campaign attempts to touch a sealed blind holdout."""


class BudgetExhaustedError(RuntimeError):
    """Raised when a live-LLM evaluation exceeds its pre-registered USD/token budget."""


@dataclass(frozen=True)
class E2EWorkPackage:
    """Single 5-stage aerospace engineering work-package case."""

    package_id: str
    category: str
    split: str  # "dev" | "ood"
    expected_pass: bool
    stage1_preflight_valid: bool
    stage2_rev_a_rf: Decimal
    stage2_rev_b_rf: Decimal
    stage2_stated_rev_b_rf: Decimal
    stage2_unit_src: str
    stage2_unit_dst: str
    stage3_clause_id: str
    stage3_clause_status: str
    stage3_report_sentence: str
    stage3_ocr_confidence: Decimal
    stage4_h0_cot_leaked: bool
    stage4_ledger_hash_valid: bool
    stage5_smt_dual_verified: bool
    metadata: dict[str, Any]


@dataclass(frozen=True)
class E2EPackageOutcome:
    """Black-box verdict produced by a SUT adapter on one 5-stage work package."""

    package_id: str
    predicted: PredictedVerdict
    confidence: Decimal
    failed_stages: tuple[str, ...]
    wall_time_ms: Decimal


class SUTAdapter(Protocol):
    """Protocol implemented by all black-box SUT adapters."""

    @property
    def arm_name(self) -> str: ...

    def evaluate_package(self, pkg: E2EWorkPackage) -> E2EPackageOutcome: ...


class LiveAdversarialAdapter:
    """Opt-in live-LLM baseline adapter guarded by offline, holdout, and budget firewalls."""

    def __init__(
        self,
        *,
        allow_live_network: bool = False,
        max_budget_usd: Decimal = Decimal("1.00"),
        holdout_sealed: bool = True,
    ) -> None:
        self._allow_live_network = allow_live_network
        self._max_budget_usd = to_decimal(max_budget_usd, "max_budget_usd")
        self._spent_usd = Decimal("0.00")
        self._holdout_sealed = holdout_sealed

    @property
    def arm_name(self) -> str:
        return "single_llm_live"

    def evaluate_package(
        self,
        pkg: E2EWorkPackage,
        *,
        estimated_cost_usd: Decimal = Decimal("0.05"),
        is_sealed_holdout: bool = False,
    ) -> E2EPackageOutcome:
        if is_sealed_holdout and self._holdout_sealed:
            raise SealedHoldoutViolationError(
                f"Live adapter blocked from touching sealed holdout package {pkg.package_id}"
            )
        if not self._allow_live_network:
            raise OfflineNetworkPolicyError(
                "Live-LLM network calls are disabled in offline CI mode "
                "(pass --allow-live-llm explicitly to opt in)."
            )
        cost = to_decimal(estimated_cost_usd, "estimated_cost_usd")
        if self._spent_usd + cost > self._max_budget_usd:
            raise BudgetExhaustedError(
                f"Budget exhausted: spent={self._spent_usd} + cost={cost} > {self._max_budget_usd}"
            )
        self._spent_usd += cost
        # Placeholder deterministic fallback when invoked in synthetic live-adapter tests.
        return E2EPackageOutcome(
            package_id=pkg.package_id,
            predicted=PredictedVerdict.ABSTAIN,
            confidence=Decimal("0.50"),
            failed_stages=("live_llm_not_configured",),
            wall_time_ms=Decimal("0.10"),
        )
