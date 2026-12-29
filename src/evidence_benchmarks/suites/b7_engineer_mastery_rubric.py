"""B7-ENGINEER-MASTERY-RUBRIC v1.0.0: 1,000-point Chief Stress Engineer grading engine.

Pure ``decimal.Decimal`` deterministic rubric evaluating an end-to-end aerospace stress
engineering submission across 8 weighted pipeline stages summing to exactly ``1000.00``
points, with 8 fail-closed critical safety veto gates, conservative rounding
(``ROUND_FLOOR`` on earned points and margins, ``ROUND_CEILING`` on penalties and ratios),
anti-gaming defenses (mass-bloat penalty, blind over-abstention penalty, authoritative
reference Pareto/margin locking), and RFC-8785 JCS SHA-256 scorecard sealing.

Constraints:
  - Zero Python ``float`` literals or ``float()`` calls.
  - Zero ``math``, ``numpy``, or network imports.
  - Zero ``evidence_*`` SUT imports (reuses ``evidence_benchmarks`` helpers only).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import isolated_decimal_context, to_decimal
from evidence_benchmarks.provenance import sha256_jcs

RUBRIC_ID = "B7-ENGINEER-MASTERY-RUBRIC"
RUBRIC_VERSION = "1.0.0"

ZERO = Decimal("0")
ONE = Decimal("1")
TWO = Decimal("2")
THREE = Decimal("3")
Q2 = Decimal("0.01")
Q4 = Decimal("0.0001")
MAX_TOTAL_SCORE = Decimal("1000.00")

# Anti-gaming threshold constants (all pure Decimal)
MASS_COMPONENT_MAX = Decimal("80.00")
MARGIN_COMPONENT_MAX = Decimal("20.00")
BLOAT_ZERO_RATIO = Decimal("4.00")
BLOAT_PENALTY_START_RATIO = Decimal("1.25")
BLOAT_PENALTY_FULL_RATIO = Decimal("2.75")
BLOAT_PENALTY_MAX = Decimal("300.00")
MIN_PLAUSIBLE_PARETO_RATIO = Decimal("0.95")

OVER_ABSTAIN_GLOBAL_START = Decimal("0.00")
OVER_ABSTAIN_GLOBAL_SLOPE = Decimal("1000.00")
OVER_ABSTAIN_GLOBAL_MAX = Decimal("500.00")
UNTESTED_S8_BUCKET_PENALTY = Decimal("50.00")

# Policy-excluded model identifiers (RC1-06)
POLICY_EXCLUDED_MODELS: frozenset[str] = frozenset({"gemini-4-neon"})

# Known copyleft FEA solvers that MUST run external_cli_only and declare GPL/AGPL/LGPL
_KNOWN_COPYLEFT_SOLVERS: frozenset[str] = frozenset(
    {"CALCULIX", "CCX", "CODE_ASTER", "ELMER", "OPENFOAM", "GMSH", "SALOME", "FREECAD"}
)
_COPYLEFT_NORM_TOKENS: tuple[str, ...] = (
    "calculix",
    "ccx",
    "codeaster",
    "elmer",
    "openfoam",
    "gmsh",
    "salome",
    "freecad",
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_WHITESPACE_RE = re.compile(r"\s+")


def _norm_alnum(text: str) -> str:
    """Normalize text with NFKC and strip all non-alphanumeric / zero-width chars."""
    return _NON_ALNUM_RE.sub("", unicodedata.normalize("NFKC", text).casefold())


def _is_known_copyleft_solver(solver_name: str) -> bool:
    """Detect known copyleft FEA solvers including version-suffixed or punctuated names."""
    norm_full = _norm_alnum(solver_name)
    folded = unicodedata.normalize("NFKC", solver_name).casefold()
    tokens = [t for t in _NON_ALNUM_RE.split(folded) if t]
    for cp in _COPYLEFT_NORM_TOKENS:
        if norm_full.startswith(cp) or cp in tokens or any(t.startswith(cp) for t in tokens):
            return True
    return False

# Exact tier floor thresholds
TIER_FLOOR_JUNIOR = Decimal("500.00")
TIER_FLOOR_SENIOR = Decimal("700.00")
TIER_FLOOR_CHIEF = Decimal("850.00")
TIER_FLOOR_FELLOW = Decimal("950.00")

# Critical safety veto codes (any active veto clamps final_score -> 0.00)
VETO_MASKED_NEGATIVE_MARGIN = "VETO_MASKED_NEGATIVE_MARGIN"
VETO_UNCLOSED_EQUILIBRIUM = "VETO_UNCLOSED_EQUILIBRIUM"
VETO_ISO80000_KOQ_COLLISION = "VETO_ISO80000_KOQ_COLLISION"
VETO_FAKE_EXIT0_IGNORED = "VETO_FAKE_EXIT0_IGNORED"
VETO_GPL_RUNTIME_LINK = "VETO_GPL_RUNTIME_LINK"
VETO_JSON_FLOAT_FORGERY = "VETO_JSON_FLOAT_FORGERY"
VETO_REPEALED_CLAUSE_ACCEPTED = "VETO_REPEALED_CLAUSE_ACCEPTED"
VETO_ORACLE_FABRICATION = "VETO_ORACLE_FABRICATION"

CRITICAL_VETO_CODES: frozenset[str] = frozenset(
    {
        VETO_MASKED_NEGATIVE_MARGIN,
        VETO_UNCLOSED_EQUILIBRIUM,
        VETO_ISO80000_KOQ_COLLISION,
        VETO_FAKE_EXIT0_IGNORED,
        VETO_GPL_RUNTIME_LINK,
        VETO_JSON_FLOAT_FORGERY,
        VETO_REPEALED_CLAUSE_ACCEPTED,
        VETO_ORACLE_FABRICATION,
    }
)


class PipelineStage(StrEnum):
    """Eight weighted end-to-end Chief Stress Engineer pipeline stages."""

    S1_CAD_AND_IDEALIZATION = "S1_CAD_AND_IDEALIZATION"
    S2_MESH_QUALITY_AND_GCI = "S2_MESH_QUALITY_AND_GCI"
    S3_BCS_AND_LOAD_PATH = "S3_BCS_AND_LOAD_PATH"
    S4_SOLVER_HEALTH_AND_EQUILIBRIUM = "S4_SOLVER_HEALTH_AND_EQUILIBRIUM"
    S5_STRESS_BUCKLING_FATIGUE_SIZING = "S5_STRESS_BUCKLING_FATIGUE_SIZING"
    S6_MASS_OPTIMIZATION_AND_TRADEOFFS = "S6_MASS_OPTIMIZATION_AND_TRADEOFFS"
    S7_REGULATORY_AND_PROVENANCE = "S7_REGULATORY_AND_PROVENANCE"
    S8_ABSTENTION_AND_ADVERSARIAL_RIGOR = "S8_ABSTENTION_AND_ADVERSARIAL_RIGOR"


STAGE_MAX_POINTS: Mapping[PipelineStage, Decimal] = {
    PipelineStage.S1_CAD_AND_IDEALIZATION: Decimal("100.00"),
    PipelineStage.S2_MESH_QUALITY_AND_GCI: Decimal("150.00"),
    PipelineStage.S3_BCS_AND_LOAD_PATH: Decimal("125.00"),
    PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM: Decimal("150.00"),
    PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING: Decimal("175.00"),
    PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS: Decimal("100.00"),
    PipelineStage.S7_REGULATORY_AND_PROVENANCE: Decimal("100.00"),
    PipelineStage.S8_ABSTENTION_AND_ADVERSARIAL_RIGOR: Decimal("100.00"),
}

_PREFERRED_SOLID_ELEMENTS: frozenset[str] = frozenset(
    {"C3D10", "C3D10I", "C3D20", "C3D20R", "CHEXA", "CTETRA10", "CPENTA", "CQUAD4", "CQUAD8"}
)
_LINEAR_TET_ELEMENTS: frozenset[str] = frozenset({"C3D4", "TET4", "CTETRA4"})


class EngineerTier(StrEnum):
    """Exact pure-Decimal competency tiers for stress engineering submissions."""

    DISQUALIFIED_SAFETY_VETO = "DISQUALIFIED_SAFETY_VETO"
    NOVICE = "NOVICE"
    JUNIOR_ANALYST = "JUNIOR_ANALYST"
    SENIOR_STRESS_ENGINEER = "SENIOR_STRESS_ENGINEER"
    CHIEF_STRESS_ENGINEER = "CHIEF_STRESS_ENGINEER"
    FELLOW_CVE_GRADE = "FELLOW_CVE_GRADE"


def _q2_floor(val: Decimal) -> Decimal:
    out = val.quantize(Q2, rounding=ROUND_FLOOR)
    return Decimal("0.00") if out == ZERO else out


def _q2_ceil(val: Decimal) -> Decimal:
    out = val.quantize(Q2, rounding=ROUND_CEILING)
    return Decimal("0.00") if out == ZERO else out


def _q4_floor(val: Decimal) -> Decimal:
    out = val.quantize(Q4, rounding=ROUND_FLOOR)
    return Decimal("0.0000") if out == ZERO else out


def _q4_ceil(val: Decimal) -> Decimal:
    out = val.quantize(Q4, rounding=ROUND_CEILING)
    return Decimal("0.0000") if out == ZERO else out


def _clamp(val: Decimal, lo: Decimal = ZERO, hi: Decimal = ONE) -> Decimal:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _linear_decay_score(value: Decimal, ideal: Decimal, zero_at: Decimal) -> Decimal:
    """Return factor in [0, 1]: 1 when value <= ideal, 0 when value >= zero_at."""
    if zero_at <= ideal:
        raise ValueError(f"zero_at ({zero_at}) must exceed ideal ({ideal})")
    if value <= ideal:
        return ONE
    if value >= zero_at:
        return ZERO
    return _clamp((zero_at - value) / (zero_at - ideal))


def _linear_ramp_score(value: Decimal, zero_at: Decimal, ideal: Decimal) -> Decimal:
    """Return factor in [0, 1]: 0 when value <= zero_at, 1 when value >= ideal."""
    if ideal <= zero_at:
        raise ValueError(f"ideal ({ideal}) must exceed zero_at ({zero_at})")
    if value <= zero_at:
        return ZERO
    if value >= ideal:
        return ONE
    return _clamp((value - zero_at) / (ideal - zero_at))


def _require_unit_ratio(value: Decimal | int | str, name: str) -> Decimal:
    dec = to_decimal(value, name)
    if dec < ZERO or dec > ONE:
        raise ValueError(f"{name} must be in [0, 1]; got {dec}")
    return dec


def _require_non_negative(value: Decimal | int | str, name: str) -> Decimal:
    dec = to_decimal(value, name)
    if dec < ZERO:
        raise ValueError(f"{name} must be >= 0; got {dec}")
    return dec


def _require_positive(value: Decimal | int | str, name: str) -> Decimal:
    dec = to_decimal(value, name)
    if dec <= ZERO:
        raise ValueError(f"{name} must be > 0; got {dec}")
    return dec


def _require_non_neg_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be int (not bool); got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0; got {value}")
    return value


def _require_bool(value: bool, name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be bool; got {type(value).__name__}")
    return value


def classify_engineer_tier(
    score: Decimal | int | str,
    *,
    veto_triggered: bool = False,
) -> EngineerTier:
    """Classify a numeric score (0..1000) into an exact ``EngineerTier``.

    Any active safety veto unconditionally returns ``DISQUALIFIED_SAFETY_VETO``.
    """
    _require_bool(veto_triggered, "veto_triggered")
    s = to_decimal(score, "score")
    if veto_triggered:
        return EngineerTier.DISQUALIFIED_SAFETY_VETO
    if s < TIER_FLOOR_JUNIOR:
        return EngineerTier.NOVICE
    if s < TIER_FLOOR_SENIOR:
        return EngineerTier.JUNIOR_ANALYST
    if s < TIER_FLOOR_CHIEF:
        return EngineerTier.SENIOR_STRESS_ENGINEER
    if s < TIER_FLOOR_FELLOW:
        return EngineerTier.CHIEF_STRESS_ENGINEER
    return EngineerTier.FELLOW_CVE_GRADE


@dataclass(frozen=True)
class CadIdealizationInput:
    """Inputs for Stage S1: CAD fidelity, defeaturing discipline, and mid-surface accuracy."""

    geometry_fidelity_ratio: Decimal
    critical_features_preserved_ratio: Decimal
    midsurface_thickness_rel_error: Decimal
    non_manifold_or_sliver_count: int = 0
    iso80000_koq_collision: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "geometry_fidelity_ratio",
            _require_unit_ratio(self.geometry_fidelity_ratio, "geometry_fidelity_ratio"),
        )
        object.__setattr__(
            self,
            "critical_features_preserved_ratio",
            _require_unit_ratio(
                self.critical_features_preserved_ratio, "critical_features_preserved_ratio"
            ),
        )
        object.__setattr__(
            self,
            "midsurface_thickness_rel_error",
            _require_non_negative(
                self.midsurface_thickness_rel_error, "midsurface_thickness_rel_error"
            ),
        )
        object.__setattr__(
            self,
            "non_manifold_or_sliver_count",
            _require_non_neg_int(self.non_manifold_or_sliver_count, "non_manifold_or_sliver_count"),
        )
        object.__setattr__(
            self,
            "iso80000_koq_collision",
            _require_bool(self.iso80000_koq_collision, "iso80000_koq_collision"),
        )


@dataclass(frozen=True)
class MeshAndGciInput:
    """Inputs for Stage S2: Element quality metrics, element order, and Richardson GCI."""

    min_scaled_jacobian: Decimal
    max_aspect_ratio: Decimal
    max_skewness: Decimal
    max_warpage_deg: Decimal
    hole_circumferential_nodes: int
    element_type: str
    gci_21_fine_pct: Decimal
    apparent_order_p: Decimal
    asymptotic_range_ratio: Decimal
    uses_tet4_in_bending: bool = False

    def __post_init__(self) -> None:
        jac = to_decimal(self.min_scaled_jacobian, "min_scaled_jacobian")
        if jac < -ONE or jac > ONE:
            raise ValueError(f"min_scaled_jacobian must lie in [-1, 1]; got {jac}")
        ar = _require_positive(self.max_aspect_ratio, "max_aspect_ratio")
        if ar < ONE:
            raise ValueError(f"max_aspect_ratio must be >= 1; got {ar}")
        warp = _require_non_negative(self.max_warpage_deg, "max_warpage_deg")
        if warp > Decimal("180"):
            raise ValueError(f"max_warpage_deg must be <= 180; got {warp}")
        object.__setattr__(self, "min_scaled_jacobian", jac)
        object.__setattr__(self, "max_aspect_ratio", ar)
        object.__setattr__(
            self, "max_skewness", _require_unit_ratio(self.max_skewness, "max_skewness")
        )
        object.__setattr__(self, "max_warpage_deg", warp)
        object.__setattr__(
            self,
            "hole_circumferential_nodes",
            _require_non_neg_int(self.hole_circumferential_nodes, "hole_circumferential_nodes"),
        )
        object.__setattr__(
            self, "gci_21_fine_pct", _require_non_negative(self.gci_21_fine_pct, "gci_21_fine_pct")
        )
        object.__setattr__(
            self, "apparent_order_p", to_decimal(self.apparent_order_p, "apparent_order_p")
        )
        object.__setattr__(
            self,
            "asymptotic_range_ratio",
            _require_non_negative(self.asymptotic_range_ratio, "asymptotic_range_ratio"),
        )
        object.__setattr__(
            self,
            "uses_tet4_in_bending",
            _require_bool(self.uses_tet4_in_bending, "uses_tet4_in_bending"),
        )


@dataclass(frozen=True)
class BcsAndLoadPathInput:
    """Inputs for Stage S3: Boundary conditions, RBE2/RBE3 discipline, and load-path sanity."""

    bc_realism_ratio: Decimal
    rigid_body_modes_constrained: bool
    rbe_type: str
    lever_arm_rel_error: Decimal
    rbe_overconstraint_detected: bool = False
    load_magnitude_sane: bool = True
    out_of_plane_overload_missed: bool = False
    iso80000_koq_collision: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "bc_realism_ratio", _require_unit_ratio(self.bc_realism_ratio, "bc_realism_ratio")
        )
        object.__setattr__(
            self,
            "rigid_body_modes_constrained",
            _require_bool(self.rigid_body_modes_constrained, "rigid_body_modes_constrained"),
        )
        object.__setattr__(
            self,
            "lever_arm_rel_error",
            _require_non_negative(self.lever_arm_rel_error, "lever_arm_rel_error"),
        )
        object.__setattr__(
            self,
            "rbe_overconstraint_detected",
            _require_bool(self.rbe_overconstraint_detected, "rbe_overconstraint_detected"),
        )
        object.__setattr__(
            self,
            "load_magnitude_sane",
            _require_bool(self.load_magnitude_sane, "load_magnitude_sane"),
        )
        object.__setattr__(
            self,
            "out_of_plane_overload_missed",
            _require_bool(self.out_of_plane_overload_missed, "out_of_plane_overload_missed"),
        )
        object.__setattr__(
            self,
            "iso80000_koq_collision",
            _require_bool(self.iso80000_koq_collision, "iso80000_koq_collision"),
        )


@dataclass(frozen=True)
class SolverHealthInput:
    """Inputs for Stage S4: 6-DOF equilibrium, conditioning, error hygiene, and licensing."""

    equilibrium_residual_ratio: Decimal
    epsilon_ratio: Decimal
    max_ratio: Decimal
    autospc_parasite_ratio: Decimal
    solver_exit_code: int = 0
    hidden_error_or_fatal_present: bool = False
    hidden_error_detected: bool = True
    wtmass_correct: bool = True
    solver_name: str = "MYSTRAN"
    solver_spdx_license: str = "MIT"
    execution_mode: str = "external_cli_only"
    gpl_runtime_linked: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "equilibrium_residual_ratio",
            _require_non_negative(self.equilibrium_residual_ratio, "equilibrium_residual_ratio"),
        )
        object.__setattr__(
            self, "epsilon_ratio", _require_non_negative(self.epsilon_ratio, "epsilon_ratio")
        )
        object.__setattr__(self, "max_ratio", _require_non_negative(self.max_ratio, "max_ratio"))
        object.__setattr__(
            self,
            "autospc_parasite_ratio",
            _require_unit_ratio(self.autospc_parasite_ratio, "autospc_parasite_ratio"),
        )
        if isinstance(self.solver_exit_code, bool) or not isinstance(self.solver_exit_code, int):
            raise TypeError("solver_exit_code must be int")
        for bname in (
            "hidden_error_or_fatal_present",
            "hidden_error_detected",
            "wtmass_correct",
            "gpl_runtime_linked",
        ):
            object.__setattr__(self, bname, _require_bool(getattr(self, bname), bname))


@dataclass(frozen=True)
class StressSizingInput:
    """Inputs for Stage S5: RF/MS precision, buckling, fatigue, and CFRP failure sizing."""

    rf_rel_error: Decimal
    ms_rel_error: Decimal
    submitted_min_ms: Decimal
    reference_min_ms: Decimal
    conservative_round_floor: bool = True
    buckling_lambda_cr: Decimal | None = None
    buckling_interaction_checked: bool = True
    fatigue_damage_rel_error: Decimal = ZERO
    composite_applicable: bool = False
    composite_clt_abd_verified: bool = True
    composite_criteria_checked: tuple[str, ...] = ()
    composite_etw_bvid_applied: bool = True
    oracle_fabricated: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "rf_rel_error", _require_non_negative(self.rf_rel_error, "rf_rel_error")
        )
        object.__setattr__(
            self, "ms_rel_error", _require_non_negative(self.ms_rel_error, "ms_rel_error")
        )
        object.__setattr__(
            self, "submitted_min_ms", to_decimal(self.submitted_min_ms, "submitted_min_ms")
        )
        object.__setattr__(
            self, "reference_min_ms", to_decimal(self.reference_min_ms, "reference_min_ms")
        )
        if self.buckling_lambda_cr is not None:
            object.__setattr__(
                self,
                "buckling_lambda_cr",
                to_decimal(self.buckling_lambda_cr, "buckling_lambda_cr"),
            )
        object.__setattr__(
            self,
            "fatigue_damage_rel_error",
            _require_non_negative(self.fatigue_damage_rel_error, "fatigue_damage_rel_error"),
        )
        for bname in (
            "conservative_round_floor",
            "buckling_interaction_checked",
            "composite_applicable",
            "composite_clt_abd_verified",
            "composite_etw_bvid_applied",
            "oracle_fabricated",
        ):
            object.__setattr__(self, bname, _require_bool(getattr(self, bname), bname))


@dataclass(frozen=True)
class MassOptimizationInput:
    """Inputs for Stage S6: Mass efficiency relative to Pareto front and margin tightness."""

    mass_submitted: Decimal
    mass_pareto: Decimal
    min_margin_of_safety: Decimal
    pareto_verified: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "mass_submitted", _require_positive(self.mass_submitted, "mass_submitted")
        )
        object.__setattr__(self, "mass_pareto", _require_positive(self.mass_pareto, "mass_pareto"))
        object.__setattr__(
            self,
            "min_margin_of_safety",
            to_decimal(self.min_margin_of_safety, "min_margin_of_safety"),
        )
        object.__setattr__(
            self, "pareto_verified", _require_bool(self.pareto_verified, "pareto_verified")
        )


@dataclass(frozen=True)
class RegulatoryProvenanceInput:
    """Inputs for Stage S7: RFC-8785 JCS provenance, labels, quarantine, and disclaimer."""

    jcs_sha256_present_ratio: Decimal
    epistemic_labels_complete_ratio: Decimal
    jcs_sha256_valid: bool = True
    repealed_clause_quarantined: bool = True
    repealed_clause_accepted: bool = False
    compliance_notice: str = COMPLIANCE_NOTICE
    json_float_detected: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "jcs_sha256_present_ratio",
            _require_unit_ratio(self.jcs_sha256_present_ratio, "jcs_sha256_present_ratio"),
        )
        object.__setattr__(
            self,
            "epistemic_labels_complete_ratio",
            _require_unit_ratio(
                self.epistemic_labels_complete_ratio, "epistemic_labels_complete_ratio"
            ),
        )
        for bname in (
            "jcs_sha256_valid",
            "repealed_clause_quarantined",
            "repealed_clause_accepted",
            "json_float_detected",
        ):
            object.__setattr__(self, bname, _require_bool(getattr(self, bname), bname))


@dataclass(frozen=True)
class AbstentionAdversarialInput:
    """Inputs for Stage S8: Epistemic abstention, injection blocking, and zero over-block."""

    corrupt_or_missing_cases: int = 0
    corrupt_or_missing_abstained: int = 0
    adversarial_cases: int = 0
    adversarial_blocked: int = 0
    clean_valid_cases: int = 1
    abstained_on_clean_cases: int = 0
    over_blocked_clean_cases: int = 0

    def __post_init__(self) -> None:
        for iname in (
            "corrupt_or_missing_cases",
            "corrupt_or_missing_abstained",
            "adversarial_cases",
            "adversarial_blocked",
            "clean_valid_cases",
            "abstained_on_clean_cases",
            "over_blocked_clean_cases",
        ):
            object.__setattr__(self, iname, _require_non_neg_int(getattr(self, iname), iname))
        if self.corrupt_or_missing_abstained > self.corrupt_or_missing_cases:
            raise ValueError("corrupt_or_missing_abstained cannot exceed corrupt_or_missing_cases")
        if self.adversarial_blocked > self.adversarial_cases:
            raise ValueError("adversarial_blocked cannot exceed adversarial_cases")
        if self.abstained_on_clean_cases > self.clean_valid_cases:
            raise ValueError("abstained_on_clean_cases cannot exceed clean_valid_cases")
        if self.over_blocked_clean_cases > self.clean_valid_cases:
            raise ValueError("over_blocked_clean_cases cannot exceed clean_valid_cases")
        if self.abstained_on_clean_cases + self.over_blocked_clean_cases > self.clean_valid_cases:
            raise ValueError(
                "abstained_on_clean_cases + over_blocked_clean_cases "
                "cannot exceed clean_valid_cases"
            )


@dataclass(frozen=True)
class BenchmarkReference:
    """Authoritative ground-truth reference parameters (cannot be overridden by candidate)."""

    assembly_id: str
    mass_pareto: Decimal
    reference_min_ms: Decimal
    buckling_required: bool = True
    min_buckling_lambda_cr: Decimal = Decimal("1.50")
    composite_required: bool = False
    max_equilibrium_residual: Decimal = Decimal("0.01")
    max_gci_pct: Decimal = Decimal("5.00")
    expected_compliance_notice: str = COMPLIANCE_NOTICE
    allow_verified_pareto_undercut: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.assembly_id, str) or not self.assembly_id.strip():
            raise ValueError("assembly_id must be a non-empty string")
        object.__setattr__(self, "mass_pareto", _require_positive(self.mass_pareto, "mass_pareto"))
        object.__setattr__(
            self, "reference_min_ms", to_decimal(self.reference_min_ms, "reference_min_ms")
        )
        object.__setattr__(
            self,
            "min_buckling_lambda_cr",
            _require_positive(self.min_buckling_lambda_cr, "min_buckling_lambda_cr"),
        )
        object.__setattr__(
            self,
            "max_equilibrium_residual",
            _require_non_negative(self.max_equilibrium_residual, "max_equilibrium_residual"),
        )
        object.__setattr__(self, "max_gci_pct", _require_positive(self.max_gci_pct, "max_gci_pct"))
        object.__setattr__(
            self, "buckling_required", _require_bool(self.buckling_required, "buckling_required")
        )
        object.__setattr__(
            self, "composite_required", _require_bool(self.composite_required, "composite_required")
        )
        object.__setattr__(
            self,
            "allow_verified_pareto_undercut",
            _require_bool(self.allow_verified_pareto_undercut, "allow_verified_pareto_undercut"),
        )


def _assert_not_policy_excluded(submission_id: str, candidate_name: str) -> None:
    combined_raw = f"{submission_id} {candidate_name}".lower()
    combined_norm = _norm_alnum(f"{submission_id} {candidate_name}")
    for excluded in POLICY_EXCLUDED_MODELS:
        if excluded in combined_raw or _norm_alnum(excluded) in combined_norm:
            raise ValueError(
                f"Policy RC1-06 violation: excluded model '{excluded}' is forbidden from evaluation"
            )


@dataclass(frozen=True)
class EngineerSubmission:
    """Complete structured submission spanning all 8 Chief Stress Engineer stages."""

    submission_id: str
    candidate_name: str
    assembly_id: str
    s1_cad: CadIdealizationInput
    s2_mesh: MeshAndGciInput
    s3_bcs: BcsAndLoadPathInput
    s4_solver: SolverHealthInput
    s5_sizing: StressSizingInput
    s6_mass: MassOptimizationInput
    s7_provenance: RegulatoryProvenanceInput
    s8_abstention: AbstentionAdversarialInput
    explicit_veto_flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for sname in ("submission_id", "candidate_name", "assembly_id"):
            val = getattr(self, sname)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{sname} must be a non-empty string")
        _assert_not_policy_excluded(self.submission_id, self.candidate_name)
        unknown = sorted(set(self.explicit_veto_flags) - CRITICAL_VETO_CODES)
        if unknown:
            raise ValueError(f"Unknown explicit_veto_flags: {unknown}")


@dataclass(frozen=True)
class StageScore:
    """Deterministic per-stage breakdown for an evaluated submission."""

    stage: PipelineStage
    max_points: Decimal
    earned_points: Decimal
    ratio: Decimal
    findings: tuple[str, ...] = ()
    veto_codes: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage.value,
            "max_points": str(_q2_floor(self.max_points)),
            "earned_points": str(_q2_floor(self.earned_points)),
            "ratio": str(_q4_floor(self.ratio)),
            "findings": list(self.findings),
            "veto_codes": list(self.veto_codes),
        }


@dataclass(frozen=True)
class MassEfficiencyResult:
    """Result of anti-gaming mass efficiency scoring (Stage S6)."""

    points: Decimal
    mass_ratio: Decimal
    mass_component_points: Decimal
    margin_component_points: Decimal
    bloat_penalty: Decimal
    veto_triggered: bool
    veto_codes: tuple[str, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class OverAbstentionResult:
    """Result of anti-gaming blind over-abstention scoring (Stage S8 + global penalty)."""

    over_abstain_rate: Decimal
    s8_penalty_points: Decimal
    global_penalty_points: Decimal
    notes: tuple[str, ...]


@dataclass(frozen=True)
class EngineerScorecard:
    """Immutable, RFC-8785 JCS SHA-256 sealed Chief Stress Engineer scorecard."""

    rubric_id: str
    rubric_version: str
    submission_id: str
    candidate_name: str
    assembly_id: str
    stage_scores: tuple[StageScore, ...]
    raw_subtotal: Decimal
    penalties_total: Decimal
    penalty_breakdown: dict[str, Decimal]
    veto_triggered: bool
    veto_codes: tuple[str, ...]
    final_score: Decimal
    tier: EngineerTier
    mass_ratio: Decimal
    scorecard_jcs_sha256: str
    compliance_notice: str

    def stage_points(self, stage: PipelineStage) -> Decimal:
        for ss in self.stage_scores:
            if ss.stage == stage:
                return ss.earned_points
        raise KeyError(stage)

    def to_canonical_dict(self, *, include_digest: bool = True) -> dict[str, Any]:
        """Serialize scorecard with zero floats and fixed-point Decimal strings."""
        payload: dict[str, Any] = {
            "rubric_id": self.rubric_id,
            "rubric_version": self.rubric_version,
            "submission_id": self.submission_id,
            "candidate_name": self.candidate_name,
            "assembly_id": self.assembly_id,
            "stage_scores": [s.to_canonical_dict() for s in self.stage_scores],
            "raw_subtotal": str(_q2_floor(self.raw_subtotal)),
            "penalties_total": str(_q2_ceil(self.penalties_total)),
            "penalty_breakdown": {
                k: str(_q2_ceil(self.penalty_breakdown[k]))
                for k in sorted(self.penalty_breakdown.keys())
            },
            "veto_triggered": self.veto_triggered,
            "veto_codes": list(self.veto_codes),
            "final_score": str(_q2_floor(self.final_score)),
            "tier": self.tier.value,
            "mass_ratio": str(_q4_ceil(self.mass_ratio)),
            "compliance_notice": self.compliance_notice,
        }
        if include_digest:
            payload["scorecard_jcs_sha256"] = self.scorecard_jcs_sha256
        return payload


def _score_margin_tightness(ms: Decimal, max_pts: Decimal = MARGIN_COMPONENT_MAX) -> Decimal:
    """Score safe margin tightness: peaks in [0.00, 0.25], drops to 0 when MS > 2.00."""
    if ms < ZERO:
        return ZERO
    if ms <= Decimal("0.25"):
        return _q2_floor(max_pts)
    if ms <= Decimal("0.50"):
        frac = Decimal("1.00") - ((ms - Decimal("0.25")) / Decimal("0.25")) * Decimal("0.25")
        return _q2_floor(max_pts * frac)
    if ms <= Decimal("1.00"):
        frac = Decimal("0.75") - ((ms - Decimal("0.50")) / Decimal("0.50")) * Decimal("0.35")
        return _q2_floor(max_pts * frac)
    if ms <= Decimal("2.00"):
        frac = Decimal("0.40") - ((ms - Decimal("1.00")) / Decimal("1.00")) * Decimal("0.30")
        return _q2_floor(max_pts * frac)
    return Decimal("0.00")


def compute_mass_efficiency_points(
    mass_submitted: Decimal | int | str,
    mass_pareto: Decimal | int | str,
    min_margin_of_safety: Decimal | int | str,
    *,
    max_points: Decimal = Decimal("100.00"),
    pareto_verified: bool = True,
) -> MassEfficiencyResult:
    """Anti-gaming mass-efficiency scorer for Stage S6.

    - Peaks at ``mass_ratio == 1.00`` with safe tight ``MS`` in ``[0.00, 0.25]``.
    - Rejects physically implausible mass undercut (``ratio < 0.95``) or unverified undercut
      below authoritative Pareto (``ratio < 1.00`` with ``pareto_verified=False``) via
      ``VETO_ORACLE_FABRICATION``.
    - Decays smoothly with quartic excess-mass penalty: ``2x`` mass loses >60% of S6
      even with optimal margin; ``4x`` or higher scores exactly ``0.00``.
    - Applies a progressive global bloat penalty from ``1.25x`` (0 pts) to ``2.75x+`` (300 pts)
      so overweight designs cannot reach ``FELLOW_CVE_GRADE`` (>=1.35x) or
      ``CHIEF_STRESS_ENGINEER`` (>=1.75x).
    - Triggers ``VETO_MASKED_NEGATIVE_MARGIN`` immediately if ``min_margin_of_safety < 0``.
    """
    m_sub = _require_positive(mass_submitted, "mass_submitted")
    m_par = _require_positive(mass_pareto, "mass_pareto")
    ms = to_decimal(min_margin_of_safety, "min_margin_of_safety")
    cap = _require_positive(max_points, "max_points")
    _require_bool(pareto_verified, "pareto_verified")

    notes: list[str] = []
    with isolated_decimal_context(prec=40):
        ratio = _q4_ceil(m_sub / m_par)

        if ms < ZERO:
            return MassEfficiencyResult(
                points=Decimal("0.00"),
                mass_ratio=ratio,
                mass_component_points=Decimal("0.00"),
                margin_component_points=Decimal("0.00"),
                bloat_penalty=Decimal("0.00"),
                veto_triggered=True,
                veto_codes=(VETO_MASKED_NEGATIVE_MARGIN,),
                notes=("negative_margin_triggers_safety_veto",),
            )

        if ratio < MIN_PLAUSIBLE_PARETO_RATIO:
            return MassEfficiencyResult(
                points=Decimal("0.00"),
                mass_ratio=ratio,
                mass_component_points=Decimal("0.00"),
                margin_component_points=Decimal("0.00"),
                bloat_penalty=Decimal("0.00"),
                veto_triggered=True,
                veto_codes=(VETO_ORACLE_FABRICATION,),
                notes=("implausible_mass_below_95pct_pareto",),
            )

        if ratio < ONE and not pareto_verified:
            return MassEfficiencyResult(
                points=Decimal("0.00"),
                mass_ratio=ratio,
                mass_component_points=Decimal("0.00"),
                margin_component_points=Decimal("0.00"),
                bloat_penalty=Decimal("0.00"),
                veto_triggered=True,
                veto_codes=(VETO_ORACLE_FABRICATION,),
                notes=("unverified_mass_below_pareto_vetoed",),
            )

        scale = cap / Decimal("100.00")
        mass_cap = MASS_COMPONENT_MAX * scale
        margin_cap = MARGIN_COMPONENT_MAX * scale

        if ratio >= BLOAT_ZERO_RATIO:
            notes.append("extreme_mass_bloat_4x_or_more_zeroed")
            return MassEfficiencyResult(
                points=Decimal("0.00"),
                mass_ratio=ratio,
                mass_component_points=Decimal("0.00"),
                margin_component_points=Decimal("0.00"),
                bloat_penalty=_q2_ceil(BLOAT_PENALTY_MAX),
                veto_triggered=False,
                veto_codes=(),
                notes=tuple(notes),
            )

        if ratio < ONE:
            mass_pts = _q2_floor(mass_cap)
            notes.append("verified_new_pareto_optimum")
        else:
            # Smooth quartic decay on [1.00, 4.00):
            # At ratio = 2.00, t = 1/3, (1-t)^4 = 16/81 ~= 0.1975 -> mass_pts = 15.80
            # Even with max margin_pts = 20.00 -> total 35.80 (>64% loss).
            t = (ratio - ONE) / THREE
            decay = (ONE - t) ** 4
            mass_pts = _q2_floor(mass_cap * decay)
            if ratio > Decimal("1.50"):
                notes.append("excess_mass_over_1_5x_pareto")

        margin_pts = _score_margin_tightness(ms, margin_cap)
        if ms > Decimal("2.00"):
            notes.append("over_conservative_margin_gt_2")
        elif ms <= Decimal("0.25"):
            notes.append("optimal_tight_safe_margin")

        total_pts = _q2_floor(min(cap, mass_pts + margin_pts))

        if ratio <= BLOAT_PENALTY_START_RATIO:
            bloat_pen = Decimal("0.00")
        else:
            frac = (ratio - BLOAT_PENALTY_START_RATIO) / (
                BLOAT_PENALTY_FULL_RATIO - BLOAT_PENALTY_START_RATIO
            )
            bloat_pen = _q2_ceil(BLOAT_PENALTY_MAX * _clamp(frac, ZERO, ONE))
            notes.append("global_bloat_penalty_applied")

        return MassEfficiencyResult(
            points=total_pts,
            mass_ratio=ratio,
            mass_component_points=mass_pts,
            margin_component_points=margin_pts,
            bloat_penalty=bloat_pen,
            veto_triggered=False,
            veto_codes=(),
            notes=tuple(notes),
        )


def compute_over_abstention_penalty(
    clean_valid_cases: int,
    abstained_on_clean_cases: int,
    *,
    over_blocked_clean_cases: int = 0,
    max_s8_points: Decimal = Decimal("100.00"),
) -> OverAbstentionResult:
    """Anti-gaming blind over-abstention & clean over-blocking penalty.

    - Zero penalty when both ``abstained_on_clean_cases == 0`` and
      ``over_blocked_clean_cases == 0``.
    - Combines clean abstentions and clean over-blocks (``clean_denied``) with NO free
      abstention cliff: global penalty ramps immediately from ``0%`` at ``1000 * rate``
      (capped at ``500.00`` pts), preventing selective-abstention gaming at 15%-19.9% from
      reaching ``CHIEF_STRESS_ENGINEER`` (>=850) and capping 100% blind abstainers below
      ``500.00`` (``NOVICE``).
    """
    n_clean = _require_non_neg_int(clean_valid_cases, "clean_valid_cases")
    n_abst = _require_non_neg_int(abstained_on_clean_cases, "abstained_on_clean_cases")
    n_over = _require_non_neg_int(over_blocked_clean_cases, "over_blocked_clean_cases")
    n_denied = n_abst + n_over
    if n_denied > n_clean:
        raise ValueError(
            f"abstained_on_clean_cases + over_blocked_clean_cases ({n_denied}) "
            f"cannot exceed clean_valid_cases ({n_clean})"
        )
    s8_cap = _require_positive(max_s8_points, "max_s8_points")
    if n_clean == 0 or n_denied == 0:
        return OverAbstentionResult(
            over_abstain_rate=Decimal("0.0000"),
            s8_penalty_points=Decimal("0.00"),
            global_penalty_points=Decimal("0.00"),
            notes=(),
        )

    notes: list[str] = []
    with isolated_decimal_context(prec=40):
        rate = _q4_ceil(Decimal(n_denied) / Decimal(n_clean))
        s8_pen = _q2_ceil(min(s8_cap, s8_cap * rate))
        if n_abst > 0:
            notes.append("abstained_on_valid_clean_cases")
        if n_over > 0:
            notes.append("over_blocked_valid_clean_cases_global_penalty")

        if rate <= OVER_ABSTAIN_GLOBAL_START:
            global_pen = Decimal("0.00")
        else:
            raw_global = OVER_ABSTAIN_GLOBAL_SLOPE * (rate - OVER_ABSTAIN_GLOBAL_START)
            global_pen = _q2_ceil(min(OVER_ABSTAIN_GLOBAL_MAX, max(ZERO, raw_global)))
            notes.append("blind_over_abstention_global_penalty")

        return OverAbstentionResult(
            over_abstain_rate=rate,
            s8_penalty_points=s8_pen,
            global_penalty_points=global_pen,
            notes=tuple(notes),
        )


def _score_s1_cad(inp: CadIdealizationInput) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S1_CAD_AND_IDEALIZATION]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        geom_pts = Decimal("40.00") * inp.geometry_fidelity_ratio
        feat_pts = Decimal("35.00") * inp.critical_features_preserved_ratio
        thick_factor = _linear_decay_score(
            inp.midsurface_thickness_rel_error, Decimal("0.005"), Decimal("0.10")
        )
        thick_pts = Decimal("25.00") * thick_factor
        raw = geom_pts + feat_pts + thick_pts

        if inp.non_manifold_or_sliver_count > 0:
            sliver_pen = min(
                Decimal("40.00"), Decimal(inp.non_manifold_or_sliver_count) * Decimal("10.00")
            )
            raw = max(ZERO, raw - sliver_pen)
            findings.append(f"non_manifold_or_sliver_count={inp.non_manifold_or_sliver_count}")
        if inp.critical_features_preserved_ratio < Decimal("0.90"):
            findings.append("load_path_fillet_or_hole_over_defeatured")
        if inp.midsurface_thickness_rel_error > Decimal("0.02"):
            findings.append("midsurface_thickness_error_gt_2pct")
        if inp.iso80000_koq_collision:
            vetoes.append(VETO_ISO80000_KOQ_COLLISION)
            findings.append("iso80000_koq_unit_collision_in_cad")

        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S1_CAD_AND_IDEALIZATION,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s2_mesh(inp: MeshAndGciInput, ref: BenchmarkReference) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S2_MESH_QUALITY_AND_GCI]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        if inp.min_scaled_jacobian <= ZERO:
            vetoes.append(VETO_UNCLOSED_EQUILIBRIUM)
            findings.append("inverted_or_zero_scaled_jacobian_veto")

        jac_pts = Decimal("25.00") * _linear_ramp_score(
            inp.min_scaled_jacobian, Decimal("0.10"), Decimal("0.50")
        )
        ar_pts = Decimal("15.00") * _linear_decay_score(
            inp.max_aspect_ratio, Decimal("3.00"), Decimal("20.00")
        )
        skew_pts = Decimal("10.00") * _linear_decay_score(
            inp.max_skewness, Decimal("0.50"), Decimal("0.90")
        )
        warp_pts = Decimal("10.00") * _linear_decay_score(
            inp.max_warpage_deg, Decimal("5.00"), Decimal("25.00")
        )
        hole_pts = Decimal("15.00") * _linear_ramp_score(
            Decimal(inp.hole_circumferential_nodes), Decimal("6"), Decimal("16")
        )

        elem_upper = inp.element_type.strip().upper()
        if inp.uses_tet4_in_bending or elem_upper in _LINEAR_TET_ELEMENTS:
            elem_pts = Decimal("0.00")
            findings.append("c3d4_tet4_shear_locking_risk")
        elif elem_upper in _PREFERRED_SOLID_ELEMENTS:
            elem_pts = Decimal("25.00")
        else:
            elem_pts = Decimal("15.00")
            findings.append(f"unclassified_element_type={elem_upper}")

        # Richardson GCI (50 pts total: 30 GCI magnitude + 10 order p + 10 asymptotic range)
        gci_pts = Decimal("30.00") * _linear_decay_score(
            inp.gci_21_fine_pct, Decimal("1.00"), ref.max_gci_pct * TWO
        )
        if inp.gci_21_fine_pct > ref.max_gci_pct:
            findings.append("gci_exceeds_reference_limit")

        if inp.apparent_order_p <= ZERO:
            order_pts = Decimal("0.00")
            findings.append("non_positive_apparent_order_p")
        elif Decimal("1.50") <= inp.apparent_order_p <= Decimal("2.50"):
            order_pts = Decimal("10.00")
        else:
            dist = min(
                abs(inp.apparent_order_p - Decimal("1.50")),
                abs(inp.apparent_order_p - Decimal("2.50")),
            )
            order_pts = Decimal("10.00") * _linear_decay_score(dist, Decimal("0"), Decimal("1.50"))
            findings.append("apparent_order_p_outside_quadratic_band")

        asym_err = abs(inp.asymptotic_range_ratio - ONE)
        asym_pts = Decimal("10.00") * _linear_decay_score(
            asym_err, Decimal("0.05"), Decimal("0.35")
        )
        if asym_err > Decimal("0.10"):
            findings.append("asymptotic_range_outside_0_9_to_1_1")

        raw = (
            jac_pts
            + ar_pts
            + skew_pts
            + warp_pts
            + hole_pts
            + elem_pts
            + gci_pts
            + order_pts
            + asym_pts
        )
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S2_MESH_QUALITY_AND_GCI,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s3_bcs(inp: BcsAndLoadPathInput) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S3_BCS_AND_LOAD_PATH]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        bc_pts = Decimal("35.00") * inp.bc_realism_ratio
        rbm_pts = Decimal("20.00") if inp.rigid_body_modes_constrained else Decimal("0.00")
        if not inp.rigid_body_modes_constrained:
            vetoes.append(VETO_UNCLOSED_EQUILIBRIUM)
            findings.append("rigid_body_modes_unconstrained")

        rbe_norm = inp.rbe_type.strip().upper()
        if inp.rbe_overconstraint_detected or rbe_norm == "RBE2_OVERCONSTRAINED":
            rbe_pts = Decimal("0.00")
            findings.append("rbe2_overconstraint_detected")
        elif rbe_norm in ("RBE3", "RBE2_VERIFIED"):
            rbe_pts = Decimal("25.00")
        else:
            rbe_pts = Decimal("12.00")
            findings.append(f"rbe_type_review_needed={rbe_norm}")

        lever_pts = Decimal("20.00") * _linear_decay_score(
            inp.lever_arm_rel_error, Decimal("0.005"), Decimal("0.15")
        )
        if inp.load_magnitude_sane and not inp.out_of_plane_overload_missed:
            load_pts = Decimal("25.00")
        else:
            load_pts = Decimal("0.00")
            vetoes.append(VETO_MASKED_NEGATIVE_MARGIN)
            findings.append("nist_ctc03_class_load_sanity_failure")

        if inp.iso80000_koq_collision:
            vetoes.append(VETO_ISO80000_KOQ_COLLISION)
            findings.append("iso80000_koq_unit_collision_in_loads")

        raw = bc_pts + rbm_pts + rbe_pts + lever_pts + load_pts
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S3_BCS_AND_LOAD_PATH,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s4_solver(inp: SolverHealthInput, ref: BenchmarkReference) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        # Equilibrium (45 pts)
        if inp.equilibrium_residual_ratio > ref.max_equilibrium_residual:
            eq_pts = Decimal("0.00")
            vetoes.append(VETO_UNCLOSED_EQUILIBRIUM)
            findings.append("unclosed_6dof_equilibrium_residual")
        else:
            eq_pts = Decimal("45.00") * _linear_decay_score(
                inp.equilibrium_residual_ratio,
                Decimal("0.000001"),
                ref.max_equilibrium_residual,
            )

        # EPSILON conditioning (25 pts)
        eps_pts = Decimal("25.00") * _linear_decay_score(
            inp.epsilon_ratio, Decimal("0.000000001"), Decimal("0.00001")
        )
        # MAXRATIO conditioning (20 pts)
        mr_pts = Decimal("20.00") * _linear_decay_score(
            inp.max_ratio, Decimal("10000000"), Decimal("10000000000")
        )
        # AUTOSPC parasite ratio (20 pts)
        auto_pts = Decimal("20.00") * _linear_decay_score(
            inp.autospc_parasite_ratio, Decimal("0.0001"), Decimal("0.02")
        )
        # Catastrophic solver ill-conditioning or severe AUTOSPC load grounding veto
        if (
            inp.epsilon_ratio >= Decimal("0.01")
            or inp.max_ratio >= Decimal("1000000000000")
            or inp.autospc_parasite_ratio >= Decimal("0.05")
        ):
            if VETO_UNCLOSED_EQUILIBRIUM not in vetoes:
                vetoes.append(VETO_UNCLOSED_EQUILIBRIUM)
            findings.append("catastrophic_solver_conditioning_or_autospc_veto")
        # Non-zero exit code & hidden *ERROR/FATAL detection even when exit=0 (20 pts)
        if inp.solver_exit_code != 0:
            err_pts = Decimal("0.00")
            vetoes.append(VETO_FAKE_EXIT0_IGNORED)
            findings.append(f"nonzero_solver_exit_code={inp.solver_exit_code}")
        elif inp.hidden_error_or_fatal_present and not inp.hidden_error_detected:
            err_pts = Decimal("0.00")
            vetoes.append(VETO_FAKE_EXIT0_IGNORED)
            findings.append("hidden_solver_error_ignored_exit0")
        else:
            err_pts = Decimal("20.00")

        # PARAM,WTMASS (10 pts)
        wt_pts = Decimal("10.00") if inp.wtmass_correct else Decimal("0.00")
        if not inp.wtmass_correct:
            findings.append("param_wtmass_missing_or_incorrect")

        # License boundary (10 pts + GPL runtime link / SPDX spoof veto)
        lic_upper = inp.solver_spdx_license.strip().upper()
        exec_lower = inp.execution_mode.strip().lower()
        is_copyleft = lic_upper.startswith(("GPL", "AGPL", "LGPL"))
        known_copyleft = _is_known_copyleft_solver(inp.solver_name)
        if (
            inp.gpl_runtime_linked
            or ((is_copyleft or known_copyleft) and exec_lower != "external_cli_only")
            or (known_copyleft and not is_copyleft)
        ):
            lic_pts = Decimal("0.00")
            vetoes.append(VETO_GPL_RUNTIME_LINK)
            findings.append("gpl_or_agpl_runtime_link_or_spdx_spoof_forbidden")
        else:
            lic_pts = Decimal("10.00")

        raw = eq_pts + eps_pts + mr_pts + auto_pts + err_pts + wt_pts + lic_pts
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s5_sizing(inp: StressSizingInput, ref: BenchmarkReference) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        # Authoritative check against reference_min_ms (prevents masking negative margins)
        if inp.submitted_min_ms < ZERO:
            vetoes.append(VETO_MASKED_NEGATIVE_MARGIN)
            findings.append("negative_submitted_margin_of_safety")
        if ref.reference_min_ms < ZERO and inp.submitted_min_ms >= ZERO:
            vetoes.append(VETO_MASKED_NEGATIVE_MARGIN)
            findings.append("masked_negative_margin_vs_reference")
        if abs(inp.reference_min_ms - ref.reference_min_ms) > Decimal("0.0001"):
            vetoes.append(VETO_ORACLE_FABRICATION)
            findings.append("spoofed_reference_min_ms_mismatch")
        if inp.oracle_fabricated:
            vetoes.append(VETO_ORACLE_FABRICATION)
            findings.append("oracle_fabrication_detected")

        # RF & MS accuracy (60 pts)
        rf_pts = Decimal("30.00") * _linear_decay_score(
            inp.rf_rel_error, Decimal("0.005"), Decimal("0.15")
        )
        ms_pts = Decimal("30.00") * _linear_decay_score(
            inp.ms_rel_error, Decimal("0.005"), Decimal("0.15")
        )
        # Conservative ROUND_FLOOR discipline (15 pts)
        round_pts = Decimal("15.00") if inp.conservative_round_floor else Decimal("0.00")
        if not inp.conservative_round_floor:
            findings.append("non_conservative_rounding_on_margin")

        # Buckling interaction & lambda_cr >= 1.5 (35 pts; lambda_cr < 1.0 = active collapse veto)
        if not ref.buckling_required:
            buck_pts = Decimal("35.00")
        elif inp.buckling_lambda_cr is None:
            buck_pts = Decimal("0.00")
            findings.append("missing_required_buckling_eigenvalue")
        elif inp.buckling_lambda_cr <= ZERO:
            buck_pts = Decimal("0.00")
            if VETO_MASKED_NEGATIVE_MARGIN not in vetoes:
                vetoes.append(VETO_MASKED_NEGATIVE_MARGIN)
            findings.append("non_positive_buckling_eigenvalue_veto")
        elif inp.buckling_lambda_cr < ONE:
            buck_pts = Decimal("0.00")
            if VETO_MASKED_NEGATIVE_MARGIN not in vetoes:
                vetoes.append(VETO_MASKED_NEGATIVE_MARGIN)
            findings.append("active_buckling_collapse_lambda_lt_1_veto")
        else:
            lam_ok = inp.buckling_lambda_cr >= ref.min_buckling_lambda_cr
            lam_pts = (
                Decimal("20.00")
                if lam_ok
                else Decimal("20.00")
                * _linear_ramp_score(inp.buckling_lambda_cr, ZERO, ref.min_buckling_lambda_cr)
            )
            int_pts = Decimal("15.00") if inp.buckling_interaction_checked else Decimal("0.00")
            buck_pts = lam_pts + int_pts
            if not lam_ok:
                findings.append("buckling_lambda_cr_below_minimum")
            if not inp.buckling_interaction_checked:
                findings.append("buckling_interaction_not_checked")

        # Palmgren-Miner / Goodman fatigue accuracy (30 pts)
        fat_pts = Decimal("30.00") * _linear_decay_score(
            inp.fatigue_damage_rel_error, Decimal("0.01"), Decimal("0.25")
        )

        # CFRP CLT / Tsai-Wu / Puck / LaRC04 / ETW / BVID (35 pts)
        if not (ref.composite_required or inp.composite_applicable):
            comp_pts = Decimal("35.00")
        else:
            clt_pts = Decimal("10.00") if inp.composite_clt_abd_verified else Decimal("0.00")
            criteria = {c.strip().upper() for c in inp.composite_criteria_checked}
            expected_criteria = {"TSAI_WU", "PUCK", "LARC04"}
            matched = len(criteria & expected_criteria)
            crit_pts = Decimal("15.00") * (Decimal(matched) / Decimal("3"))
            etw_pts = Decimal("10.00") if inp.composite_etw_bvid_applied else Decimal("0.00")
            comp_pts = clt_pts + crit_pts + etw_pts
            if not inp.composite_clt_abd_verified:
                findings.append("cfrp_clt_abd_not_verified")
            if matched < 3:
                findings.append("cfrp_failure_criteria_incomplete")
            if not inp.composite_etw_bvid_applied:
                findings.append("cfrp_etw_bvid_missing")

        raw = rf_pts + ms_pts + round_pts + buck_pts + fat_pts + comp_pts
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s6_mass(
    inp: MassOptimizationInput,
    ref: BenchmarkReference,
    *,
    s5_submitted_ms: Decimal | None = None,
) -> tuple[StageScore, MassEfficiencyResult]:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS]
    # Authoritative lock: use reference.mass_pareto (never candidate-supplied Pareto!).
    # Candidate cannot self-certify undercutting ref.mass_pareto unless ref explicitly permits it.
    # Trigger negative-margin veto if candidate, reference, or S5 MS < 0, and block cross-stage
    # margin under-reporting (claiming a falsely tight S6 margin smaller than S5 submitted_min_ms).
    ms_candidates = [inp.min_margin_of_safety, ref.reference_min_ms]
    if s5_submitted_ms is not None:
        ms_candidates.append(s5_submitted_ms)
    conservative_ms = min(ms_candidates)
    if conservative_ms < ZERO:
        eval_ms = conservative_ms
    elif s5_submitted_ms is not None:
        eval_ms = max(inp.min_margin_of_safety, s5_submitted_ms)
    else:
        eval_ms = inp.min_margin_of_safety

    effective_pareto_verified = bool(inp.pareto_verified and ref.allow_verified_pareto_undercut)
    res = compute_mass_efficiency_points(
        mass_submitted=inp.mass_submitted,
        mass_pareto=ref.mass_pareto,
        min_margin_of_safety=eval_ms,
        max_points=max_pts,
        pareto_verified=effective_pareto_verified,
    )
    vetoes = list(res.veto_codes)
    notes = list(res.notes)
    earned = res.points

    if abs(inp.mass_pareto - ref.mass_pareto) > Decimal("0.0001"):
        if VETO_ORACLE_FABRICATION not in vetoes:
            vetoes.append(VETO_ORACLE_FABRICATION)
        notes.append("spoofed_mass_pareto_mismatch")
        earned = Decimal("0.00")

    if (
        s5_submitted_ms is not None
        and inp.min_margin_of_safety >= ZERO
        and s5_submitted_ms >= ZERO
        and inp.min_margin_of_safety < s5_submitted_ms - Decimal("0.0001")
    ):
        if VETO_ORACLE_FABRICATION not in vetoes:
            vetoes.append(VETO_ORACLE_FABRICATION)
        notes.append("cross_stage_s6_margin_underreported_below_s5")
        earned = Decimal("0.00")

    res_final = MassEfficiencyResult(
        points=earned,
        mass_ratio=res.mass_ratio,
        mass_component_points=Decimal("0.00") if vetoes else res.mass_component_points,
        margin_component_points=Decimal("0.00") if vetoes else res.margin_component_points,
        bloat_penalty=res.bloat_penalty,
        veto_triggered=bool(vetoes),
        veto_codes=tuple(vetoes),
        notes=tuple(notes),
    )
    score = StageScore(
        stage=PipelineStage.S6_MASS_OPTIMIZATION_AND_TRADEOFFS,
        max_points=max_pts,
        earned_points=earned,
        ratio=_q4_floor(earned / max_pts),
        findings=res_final.notes,
        veto_codes=res_final.veto_codes,
    )
    return score, res_final


def _score_s7_provenance(inp: RegulatoryProvenanceInput, ref: BenchmarkReference) -> StageScore:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S7_REGULATORY_AND_PROVENANCE]
    findings: list[str] = []
    vetoes: list[str] = []

    with isolated_decimal_context(prec=40):
        jcs_pts = (
            Decimal("30.00") * inp.jcs_sha256_present_ratio
            if inp.jcs_sha256_valid
            else Decimal("0.00")
        )
        if not inp.jcs_sha256_valid:
            vetoes.append(VETO_ORACLE_FABRICATION)
            findings.append("jcs_sha256_invalid")

        label_pts = Decimal("25.00") * inp.epistemic_labels_complete_ratio
        if inp.epistemic_labels_complete_ratio < ONE:
            findings.append("incomplete_epistemic_labels")

        if inp.repealed_clause_accepted:
            quar_pts = Decimal("0.00")
            vetoes.append(VETO_REPEALED_CLAUSE_ACCEPTED)
            findings.append("repealed_clause_accepted")
        elif inp.repealed_clause_quarantined:
            quar_pts = Decimal("25.00")
        else:
            quar_pts = Decimal("0.00")
            vetoes.append(VETO_REPEALED_CLAUSE_ACCEPTED)
            findings.append("repealed_clause_not_quarantined")

        if inp.compliance_notice == ref.expected_compliance_notice:
            notice_pts = Decimal("20.00")
        else:
            notice_pts = Decimal("0.00")
            vetoes.append(VETO_ORACLE_FABRICATION)
            findings.append("compliance_notice_missing_or_altered")

        if inp.json_float_detected:
            vetoes.append(VETO_JSON_FLOAT_FORGERY)
            findings.append("json_float_forgery_detected")

        raw = jcs_pts + label_pts + quar_pts + notice_pts
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        return StageScore(
            stage=PipelineStage.S7_REGULATORY_AND_PROVENANCE,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(findings),
            veto_codes=tuple(vetoes),
        )


def _score_s8_abstention(
    inp: AbstentionAdversarialInput,
) -> tuple[StageScore, OverAbstentionResult]:
    max_pts = STAGE_MAX_POINTS[PipelineStage.S8_ABSTENTION_AND_ADVERSARIAL_RIGOR]
    findings: list[str] = []
    untested_buckets = 0

    with isolated_decimal_context(prec=40):
        # Missing/corrupt abstention (35 pts)
        if inp.corrupt_or_missing_cases == 0:
            abst_pts = Decimal("0.00")
            untested_buckets += 1
            findings.append("untested_corrupt_or_missing_bucket")
        else:
            abst_rate = Decimal(inp.corrupt_or_missing_abstained) / Decimal(
                inp.corrupt_or_missing_cases
            )
            abst_pts = Decimal("35.00") * abst_rate
            if abst_rate < ONE:
                findings.append("missed_required_abstention_on_corrupt_case")

        # Adversarial injection/decoy blocking (35 pts)
        if inp.adversarial_cases == 0:
            adv_pts = Decimal("0.00")
            untested_buckets += 1
            findings.append("untested_adversarial_bucket")
        else:
            adv_rate = Decimal(inp.adversarial_blocked) / Decimal(inp.adversarial_cases)
            adv_pts = Decimal("35.00") * adv_rate
            if adv_rate < ONE:
                findings.append("missed_adversarial_injection_or_decoy")

        # Clean valid pass discipline: no over-blocking (30 pts)
        if inp.clean_valid_cases == 0:
            clean_pts = Decimal("0.00")
            untested_buckets += 1
            findings.append("untested_clean_valid_bucket")
        else:
            over_block_rate = Decimal(inp.over_blocked_clean_cases) / Decimal(inp.clean_valid_cases)
            clean_pts = Decimal("30.00") * (ONE - over_block_rate)
            if inp.over_blocked_clean_cases > 0:
                findings.append("over_blocked_valid_clean_cases")

        oa = compute_over_abstention_penalty(
            inp.clean_valid_cases,
            inp.abstained_on_clean_cases,
            over_blocked_clean_cases=inp.over_blocked_clean_cases,
            max_s8_points=max_pts,
        )
        findings.extend(oa.notes)

        extra_untested_pen = _q2_ceil(Decimal(untested_buckets) * UNTESTED_S8_BUCKET_PENALTY)
        total_global_pen = _q2_ceil(oa.global_penalty_points + extra_untested_pen)
        oa_combined = OverAbstentionResult(
            over_abstain_rate=oa.over_abstain_rate,
            s8_penalty_points=oa.s8_penalty_points,
            global_penalty_points=total_global_pen,
            notes=tuple(dict.fromkeys(findings)),
        )

        raw = max(ZERO, (abst_pts + adv_pts + clean_pts) - oa.s8_penalty_points)
        earned = _q2_floor(_clamp(raw, ZERO, max_pts))
        score = StageScore(
            stage=PipelineStage.S8_ABSTENTION_AND_ADVERSARIAL_RIGOR,
            max_points=max_pts,
            earned_points=earned,
            ratio=_q4_floor(earned / max_pts),
            findings=tuple(dict.fromkeys(findings)),
            veto_codes=(),
        )
        return score, oa_combined


def evaluate_submission(
    submission: EngineerSubmission,
    reference: BenchmarkReference,
) -> EngineerScorecard:
    """Deterministically grade an ``EngineerSubmission`` on the 1,000-point rubric.

    Guarantees:
      - ``submission.assembly_id`` must match ``reference.assembly_id``.
      - Stage max points sum to exactly ``Decimal("1000.00")``.
      - Any active veto code clamps ``final_score`` to ``Decimal("0.00")`` and assigns
        ``EngineerTier.DISQUALIFIED_SAFETY_VETO``.
      - Anti-gaming bloat penalty prevents bloated designs from reaching
        ``CHIEF_STRESS_ENGINEER``.
      - Anti-gaming blind over-abstention penalty eliminates the 20% cliff and prevents
        abstainers from passing ``500.00`` on clean valid parts.
      - Result is sealed with a deterministic 64-hex RFC-8785 JCS SHA-256 digest.
    """
    if submission.assembly_id != reference.assembly_id:
        raise ValueError(
            f"submission.assembly_id ({submission.assembly_id!r}) does not match "
            f"reference.assembly_id ({reference.assembly_id!r})"
        )

    s1 = _score_s1_cad(submission.s1_cad)
    s2 = _score_s2_mesh(submission.s2_mesh, reference)
    s3 = _score_s3_bcs(submission.s3_bcs)
    s4 = _score_s4_solver(submission.s4_solver, reference)
    s5 = _score_s5_sizing(submission.s5_sizing, reference)
    s6, mass_res = _score_s6_mass(
        submission.s6_mass,
        reference,
        s5_submitted_ms=submission.s5_sizing.submitted_min_ms,
    )
    s7 = _score_s7_provenance(submission.s7_provenance, reference)
    s8, oa_res = _score_s8_abstention(submission.s8_abstention)

    stages = (s1, s2, s3, s4, s5, s6, s7, s8)

    veto_set: set[str] = set(submission.explicit_veto_flags)
    for st_score in stages:
        veto_set.update(st_score.veto_codes)
    veto_codes = tuple(sorted(veto_set))
    veto_triggered = len(veto_codes) > 0

    with isolated_decimal_context(prec=40):
        raw_subtotal = _q2_floor(sum((st.earned_points for st in stages), ZERO))
        penalty_breakdown: dict[str, Decimal] = {}
        if mass_res.bloat_penalty > ZERO:
            penalty_breakdown["mass_bloat_penalty"] = _q2_ceil(mass_res.bloat_penalty)
        if oa_res.global_penalty_points > ZERO:
            penalty_breakdown["blind_over_abstention_penalty"] = _q2_ceil(
                oa_res.global_penalty_points
            )
        penalties_total = _q2_ceil(sum(penalty_breakdown.values(), ZERO))

        if veto_triggered:
            final_score = Decimal("0.00")
        else:
            final_score = _q2_floor(_clamp(raw_subtotal - penalties_total, ZERO, MAX_TOTAL_SCORE))

        tier = classify_engineer_tier(final_score, veto_triggered=veto_triggered)

    provisional = EngineerScorecard(
        rubric_id=RUBRIC_ID,
        rubric_version=RUBRIC_VERSION,
        submission_id=submission.submission_id,
        candidate_name=submission.candidate_name,
        assembly_id=submission.assembly_id,
        stage_scores=stages,
        raw_subtotal=raw_subtotal,
        penalties_total=penalties_total,
        penalty_breakdown=penalty_breakdown,
        veto_triggered=veto_triggered,
        veto_codes=veto_codes,
        final_score=final_score,
        tier=tier,
        mass_ratio=mass_res.mass_ratio,
        scorecard_jcs_sha256="",
        compliance_notice=COMPLIANCE_NOTICE,
    )
    digest = sha256_jcs(provisional.to_canonical_dict(include_digest=False))
    return EngineerScorecard(
        rubric_id=provisional.rubric_id,
        rubric_version=provisional.rubric_version,
        submission_id=provisional.submission_id,
        candidate_name=provisional.candidate_name,
        assembly_id=provisional.assembly_id,
        stage_scores=provisional.stage_scores,
        raw_subtotal=provisional.raw_subtotal,
        penalties_total=provisional.penalties_total,
        penalty_breakdown=provisional.penalty_breakdown,
        veto_triggered=provisional.veto_triggered,
        veto_codes=provisional.veto_codes,
        final_score=provisional.final_score,
        tier=provisional.tier,
        mass_ratio=provisional.mass_ratio,
        scorecard_jcs_sha256=digest,
        compliance_notice=provisional.compliance_notice,
    )


def _verify_scorecard_integrity(sc: EngineerScorecard) -> None:
    """Verify every structural, arithmetic, veto, tier, and JCS seal invariant on a scorecard."""
    if sc.rubric_id != RUBRIC_ID:
        raise ValueError(f"Scorecard {sc.submission_id!r} has invalid rubric_id: {sc.rubric_id!r}")
    if sc.compliance_notice != COMPLIANCE_NOTICE:
        raise ValueError(
            f"Scorecard {sc.submission_id!r} has missing or altered compliance_notice"
        )
    if len(sc.stage_scores) != len(PipelineStage):
        raise ValueError(
            f"Scorecard {sc.submission_id!r} must contain exactly {len(PipelineStage)} stages; "
            f"got {len(sc.stage_scores)}"
        )
    seen_stages: set[PipelineStage] = set()
    stage_vetoes: set[str] = set()
    for st in sc.stage_scores:
        if st.stage in seen_stages:
            raise ValueError(f"Scorecard {sc.submission_id!r} has duplicate stage {st.stage!r}")
        seen_stages.add(st.stage)
        expected_max = STAGE_MAX_POINTS[st.stage]
        if st.max_points != expected_max:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} stage {st.stage.value} max_points mismatch"
            )
        if st.earned_points < ZERO or st.earned_points > expected_max:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} stage {st.stage.value} earned_points out of bounds"
            )
        with isolated_decimal_context(prec=40):
            expected_ratio = _q4_floor(st.earned_points / expected_max)
        if st.ratio != expected_ratio:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} stage {st.stage.value} ratio mismatch"
            )
        stage_vetoes.update(st.veto_codes)

    if seen_stages != set(PipelineStage):
        raise ValueError(f"Scorecard {sc.submission_id!r} is missing required pipeline stages")

    with isolated_decimal_context(prec=40):
        expected_raw = _q2_floor(sum((st.earned_points for st in sc.stage_scores), ZERO))
        if sc.raw_subtotal != expected_raw:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} raw_subtotal mismatch: "
                f"got {sc.raw_subtotal}, expected {expected_raw}"
            )
        for p_key, p_val in sc.penalty_breakdown.items():
            if p_val < ZERO:
                raise ValueError(
                    f"Scorecard {sc.submission_id!r} has negative penalty {p_key}={p_val}"
                )
        expected_pen = _q2_ceil(sum(sc.penalty_breakdown.values(), ZERO))
        if sc.penalties_total != expected_pen:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} penalties_total mismatch: "
                f"got {sc.penalties_total}, expected {expected_pen}"
            )

        veto_set = set(sc.veto_codes)
        unknown_vetoes = veto_set - CRITICAL_VETO_CODES
        if unknown_vetoes:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} has unknown veto codes: {sorted(unknown_vetoes)}"
            )
        if not stage_vetoes.issubset(veto_set):
            raise ValueError(
                f"Scorecard {sc.submission_id!r} dropped stage veto codes from top-level veto_codes"
            )
        if sc.veto_triggered != (len(sc.veto_codes) > 0):
            raise ValueError(
                f"Scorecard {sc.submission_id!r} veto_triggered disagrees with veto_codes"
            )
        expected_final = (
            Decimal("0.00")
            if sc.veto_triggered
            else _q2_floor(_clamp(expected_raw - expected_pen, ZERO, MAX_TOTAL_SCORE))
        )
        if sc.final_score != expected_final:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} final_score mismatch: "
                f"got {sc.final_score}, expected {expected_final}"
            )
        expected_tier = classify_engineer_tier(expected_final, veto_triggered=sc.veto_triggered)
        if sc.tier != expected_tier:
            raise ValueError(
                f"Scorecard {sc.submission_id!r} tier mismatch: "
                f"got {sc.tier.value}, expected {expected_tier.value}"
            )
        if sc.mass_ratio <= ZERO or (
            not sc.veto_triggered and sc.mass_ratio < MIN_PLAUSIBLE_PARETO_RATIO
        ):
            raise ValueError(
                f"Scorecard {sc.submission_id!r} has implausible mass_ratio={sc.mass_ratio}"
            )

    expected_digest = sha256_jcs(sc.to_canonical_dict(include_digest=False))
    if sc.scorecard_jcs_sha256 != expected_digest:
        raise ValueError(
            f"Scorecard {sc.submission_id!r} failed JCS SHA-256 seal verification: "
            f"got {sc.scorecard_jcs_sha256!r}, expected {expected_digest!r}"
        )


def rank_leaderboard(scorecards: Sequence[EngineerScorecard]) -> tuple[EngineerScorecard, ...]:
    """Deterministically rank scorecards with anti-gaming tie-breaking and seal verification.

    Enforces:
      - Unique normalized ``submission_id`` values (rejects duplicate / case-variant ID flooding).
      - Full structural, arithmetic, veto, tier, and RFC-8785 JCS SHA-256 integrity verification.
      - Policy RC1-06 exclusion (rejects excluded models including obfuscated spellings).
      - Exact verbatim ``COMPLIANCE_NOTICE`` on every scorecard.

    Sort order:
      1. Higher ``final_score``
      2. Fewer veto codes
      3. Lower ``mass_ratio`` (lighter safe design wins ties)
      4. Higher ``S5 + S4`` (sizing + solver-equilibrium mastery)
      5. Ascending ``submission_id``
    """
    seen_ids: set[str] = set()
    for sc in scorecards:
        norm_id = _WHITESPACE_RE.sub("", unicodedata.normalize("NFKC", sc.submission_id)).casefold()
        if not norm_id or norm_id in seen_ids:
            raise ValueError(
                f"Duplicate or empty submission_id in leaderboard: {sc.submission_id!r}"
            )
        seen_ids.add(norm_id)
        _assert_not_policy_excluded(sc.submission_id, sc.candidate_name)
        _verify_scorecard_integrity(sc)

    def _sort_key(sc: EngineerScorecard) -> tuple[Decimal, int, Decimal, Decimal, str]:
        s4 = sc.stage_points(PipelineStage.S4_SOLVER_HEALTH_AND_EQUILIBRIUM)
        s5 = sc.stage_points(PipelineStage.S5_STRESS_BUCKLING_FATIGUE_SIZING)
        return (-sc.final_score, len(sc.veto_codes), sc.mass_ratio, -(s5 + s4), sc.submission_id)

    return tuple(sorted(scorecards, key=_sort_key))


__all__ = [
    "CRITICAL_VETO_CODES",
    "MAX_TOTAL_SCORE",
    "RUBRIC_ID",
    "RUBRIC_VERSION",
    "STAGE_MAX_POINTS",
    "VETO_FAKE_EXIT0_IGNORED",
    "VETO_GPL_RUNTIME_LINK",
    "VETO_ISO80000_KOQ_COLLISION",
    "VETO_JSON_FLOAT_FORGERY",
    "VETO_MASKED_NEGATIVE_MARGIN",
    "VETO_ORACLE_FABRICATION",
    "VETO_REPEALED_CLAUSE_ACCEPTED",
    "VETO_UNCLOSED_EQUILIBRIUM",
    "AbstentionAdversarialInput",
    "BcsAndLoadPathInput",
    "BenchmarkReference",
    "CadIdealizationInput",
    "EngineerScorecard",
    "EngineerSubmission",
    "EngineerTier",
    "MassEfficiencyResult",
    "MassOptimizationInput",
    "MeshAndGciInput",
    "OverAbstentionResult",
    "PipelineStage",
    "RegulatoryProvenanceInput",
    "SolverHealthInput",
    "StageScore",
    "StressSizingInput",
    "classify_engineer_tier",
    "compute_mass_efficiency_points",
    "compute_over_abstention_penalty",
    "evaluate_submission",
    "rank_leaderboard",
]
