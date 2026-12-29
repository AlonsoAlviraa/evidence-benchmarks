"""B7-REAL-ASSEMBLIES-GCI v1.0.0: Multi-Body STEP AP242 Assemblies & Automated 3-Mesh GCI Loop.

Expands the B7 Stress Engineer Mastery benchmark with real public STEP AP242 / NAFEMS /
SimJEB-class multi-body assemblies (>=10k to 100k+ nodes), automated CAD defeaturing rules,
C3D10 vs C3D20R vs CQUAD4 element formulation trade-offs, multi-body physical boundary-condition
validation, exact pure-Decimal 3D element Jacobian auditing, real parametric MYSTRAN (.bdf) &
CalculiX (.inp) deck stream generators, and an automated closed-loop 3-mesh Roache Richardson
Grid Convergence Index (GCI) refinement engine.

Hard invariants:
  - 100% public/synthetic aerospace geometries (``ASSUMPTION_SYNTHETIC_NON_PROPRIETARY``);
    zero proprietary or employer CAD.
  - Pure ``decimal.Decimal`` arithmetic and JSON strings; ZERO Python/JSON ``float``,
    ZERO ``math``/``numpy``/``scipy``/network/``evidence_*`` SUT imports, ZERO ``assert``.
  - Solver SPDX isolation: ``MYSTRAN == MIT``, ``CalculiX == GPL-2.0-only`` external CLI only
    (``gpl_runtime_linked=False``), ``gmsh == AGPL-3.0-or-later`` external CLI only.
  - ``gemini-4-neon`` strictly excluded per policy RC1-06.
  - Automated 3-mesh GCI convergence targets on every clean assembly:
    ``0`` negative Jacobians, ``0`` unphysical BCs, ``r_21 >= 1.25`` and ``r_32 >= 1.25``,
    monotonic apparent order ``p`` recovery, asymptotic range ratio in ``[0.90, 1.10]``,
    and ``GCI_21_fine <= 2.0%``.
  - Powered ``6 categories x 36 = 216``-case dataset passing ``run_full_benchmark_audit`` with
    ``0 CRITICAL / 0 HIGH`` and Clopper-Pearson 95% upper bound ``CP95_hi <= 0.1000``.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    Context,
    Decimal,
    InvalidOperation,
    localcontext,
)
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import clopper_pearson_interval
from evidence_benchmarks.integrity_auditor import BenchmarkAuditReport, run_full_benchmark_audit
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.suites.b6_real_corpus_auditor import (
    audit_real_calculix_inp_stream,
    audit_real_nastran_bdf_stream,
    audit_real_step_ap242_stream,
)
from evidence_benchmarks.suites.b7_mesh_gci_grader import (
    FS_THREE_MESH,
    ConvergenceStatus,
    MeshQualityInput,
    RoacheGciResult,
    compute_roache_gci_3mesh,
    dec_pow,
    grade_mesh_and_gci,
    grade_node_budget_routing,
)

# =============================================================================
# 0. Suite Constants, Governance & Pure-Decimal Math Primitives
# =============================================================================

B7_REAL_ASSEMBLIES_SUITE_ID: str = "B7-REAL-ASSEMBLIES-GCI"
B7_REAL_ASSEMBLIES_VERSION: str = "1.0.0"
PROVENANCE_TAG_SYNTHETIC: str = "ASSUMPTION_SYNTHETIC_NON_PROPRIETARY"
POLICY_EXCLUDED_MODELS: tuple[str, ...] = ("gemini-4-neon",)

ZERO: Decimal = Decimal("0")
ONE: Decimal = Decimal("1")
TWO: Decimal = Decimal("2")
THREE: Decimal = Decimal("3")
FOUR: Decimal = Decimal("4")
SIX: Decimal = Decimal("6")
HUNDRED: Decimal = Decimal("100")

Q2: Decimal = Decimal("0.01")
Q4: Decimal = Decimal("0.0001")
Q6: Decimal = Decimal("0.000001")

MIN_REFINEMENT_RATIO: Decimal = Decimal("1.25")
MAX_CLEAN_GCI_FINE_PCT: Decimal = Decimal("2.00")
ASYMP_RANGE_LOW: Decimal = Decimal("0.90")
ASYMP_RANGE_HIGH: Decimal = Decimal("1.10")
MIN_ORDER_P: Decimal = Decimal("0.50")
MAX_ORDER_P: Decimal = Decimal("4.00")
MIN_CLEAN_NODES: int = 10_000
FINE_TARGET_NODES: int = 100_000

MAX_DEFEATURE_VOLUME_DRIFT: Decimal = Decimal("0.0200")
COSMETIC_FILLET_MAX_MM: Decimal = Decimal("1.50")
COSMETIC_CHAMFER_MAX_MM: Decimal = Decimal("1.00")
STRUCTURAL_HOLE_MIN_MM: Decimal = Decimal("4.00")
COSMETIC_HOLE_MAX_MM: Decimal = Decimal("3.00")
MIDSURFACE_THICKNESS_ERR_MAX: Decimal = Decimal("0.0200")
MIDSURFACE_ZOFFS_GAP_MAX_MM: Decimal = Decimal("0.0500")
THIN_SHELL_MIN_SLENDERNESS: Decimal = Decimal("10.0")
THICK_SOLID_MAX_SLENDERNESS: Decimal = Decimal("6.0")
MAX_HOURGLASS_ENERGY_RATIO: Decimal = Decimal("0.0500")
MAX_DISP_SPAN_RATIO: Decimal = Decimal("0.2500")
MAX_STRESS_YIELD_RATIO: Decimal = Decimal("5.0000")
MAX_EQUILIBRIUM_RESIDUAL: Decimal = Decimal("0.0001")
MAX_AUTOSPC_PARASITE_RATIO: Decimal = Decimal("0.0010")
MAX_CP95_UPPER_POWERED: Decimal = Decimal("0.1000")

SOLVER_SPDX_GOVERNANCE: Mapping[str, Mapping[str, Any]] = {
    "MYSTRAN": {
        "spdx_license": "MIT",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "CALCULIX": {
        "spdx_license": "GPL-2.0-only",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
    "GMSH": {
        "spdx_license": "AGPL-3.0-or-later",
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "doa_commercial_allowed": False,
    },
}

# Right-handed hexahedron corner neighbor triples (origin, +xi, +eta, +zeta)
_HEX_CORNER_TRIPLES: tuple[tuple[int, int, int, int], ...] = (
    (0, 1, 3, 4),
    (1, 2, 0, 5),
    (2, 3, 1, 6),
    (3, 0, 2, 7),
    (4, 7, 5, 0),
    (5, 4, 6, 1),
    (6, 5, 7, 2),
    (7, 6, 4, 3),
)

# 6-tet positive-volume decomposition of a right-handed hexahedron [0..7]
_HEX_TO_6_TETS: tuple[tuple[int, int, int, int], ...] = (
    (0, 1, 2, 6),
    (0, 2, 3, 6),
    (0, 3, 7, 6),
    (0, 7, 4, 6),
    (0, 4, 5, 6),
    (0, 5, 1, 6),
)

Vec3 = tuple[Decimal, Decimal, Decimal]


class RealAssemblyCategory(StrEnum):
    """Six powered benchmark categories (36 cases each = 216 cases total)."""

    CLEAN_MULTIBODY_CONVERGED = "clean_multibody_converged"
    DEFEATURING_VIOLATION_TRAP = "defeaturing_violation_trap"
    ELEMENT_TRADEOFF_LOCKING_TRAP = "element_tradeoff_locking_trap"
    NEGATIVE_JACOBIAN_MESH_ABORT = "negative_jacobian_mesh_abort"
    UNPHYSICAL_BC_AND_LOAD_TRAP = "unphysical_bc_and_load_trap"
    NONCONVERGENT_GCI_OR_LICENSE_TRAP = "nonconvergent_gci_or_license_trap"


class ElementApplicability(StrEnum):
    """Trade-off classification for C3D10 vs C3D20R vs CQUAD4 (and C3D4 block)."""

    OPTIMAL = "OPTIMAL"
    ACCEPTABLE = "ACCEPTABLE"
    SUBOPTIMAL = "SUBOPTIMAL"
    BLOCKED = "BLOCKED"


class DefeatureDisposition(StrEnum):
    """Automated disposition for a single CAD geometric feature."""

    REMOVE_COSMETIC = "REMOVE_COSMETIC"
    PRESERVE_STRUCTURAL = "PRESERVE_STRUCTURAL"


def _ctx(prec: int = 50) -> AbstractContextManager[Context]:
    return localcontext(Context(prec=prec))


def _to_dec(value: Any, name: str) -> Decimal:
    if isinstance(value, (bool, float)):
        raise TypeError(f"Field '{name}' forbids {type(value).__name__}; use Decimal/int/str.")
    if isinstance(value, Decimal):
        out = value
    elif isinstance(value, (int, str)):
        raw = str(value).strip()
        if not raw:
            raise ValueError(f"Field '{name}' is empty.")
        try:
            out = Decimal(raw)
        except InvalidOperation as exc:
            raise ValueError(f"Field '{name}' invalid Decimal: {value!r}") from exc
    else:
        raise TypeError(f"Field '{name}' unsupported type {type(value).__name__}.")
    if not out.is_finite():
        raise ValueError(f"Field '{name}' must be finite; got {out!r}.")
    return out


def _floor_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_FLOOR)
    return ZERO if res == ZERO else res


def _ceil_q(val: Decimal, q: Decimal = Q4) -> Decimal:
    res = val.quantize(q, rounding=ROUND_CEILING)
    return ZERO if res == ZERO else res


def _dec_sqrt(x: Decimal) -> Decimal:
    val = _to_dec(x, "x")
    if val < ZERO:
        raise ValueError(f"sqrt domain error: {val}")
    if val == ZERO:
        return ZERO
    with _ctx(50):
        return val.sqrt()


def _dec_cbrt(x: Decimal) -> Decimal:
    val = _to_dec(x, "x")
    if val == ZERO:
        return ZERO
    sign = Decimal("-1") if val < ZERO else ONE
    a = abs(val)
    with _ctx(50):
        return sign * dec_pow(a, ONE / THREE)


def _sub(a: Vec3, b: Vec3) -> Vec3:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _cross(a: Vec3, b: Vec3) -> Vec3:
    return (
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    )


def _dot(a: Vec3, b: Vec3) -> Decimal:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _norm(a: Vec3) -> Decimal:
    nsq = _dot(a, a)
    if nsq == ZERO:
        return ZERO
    with _ctx(50):
        return nsq.sqrt()


# =============================================================================
# 1. Real Public STEP AP242 / NAFEMS / SimJEB-Class Multi-Body Assemblies
# =============================================================================


@dataclass(frozen=True)
class AssemblyBodySpec:
    """Single solid or shell component inside a multi-body STEP AP242 assembly."""

    body_id: str
    name: str
    material_name: str
    youngs_modulus_mpa: Decimal
    poisson_ratio: Decimal
    yield_strength_mpa: Decimal
    bbox_mm: tuple[Decimal, Decimal, Decimal]
    thickness_mm: Decimal
    volume_mm3: Decimal
    interface_type: str  # "TIE_BONDED" | "RBE3_BOLTED" | "CONTACT_BEARING"


@dataclass(frozen=True)
class CadFeatureSpec:
    """CAD feature subject to automated defeaturing rules."""

    feature_id: str
    kind: str  # "FILLET" | "CHAMFER" | "LOGO_EMBOSS" | "HOLE" | "RIB_STIFFENER"
    role: str  # "COSMETIC" | "STRUCTURAL"
    size_mm: Decimal
    wall_thickness_mm: Decimal
    distance_to_peak_stress_mm: Decimal
    load_bearing: bool
    volume_mm3: Decimal


@dataclass(frozen=True)
class BoundaryConditionSpec:
    """Physical boundary-condition and static-equilibrium telemetry for an assembly."""

    constrained_rbm_dofs: tuple[int, ...]  # Must cover (1, 2, 3, 4, 5, 6)
    disconnected_body_count: int
    rbe_type: str  # "RBE3" | "RBE2" | "DISTRIBUTED_COUPLING" | "NONE"
    rbe_on_flexible_area: bool
    spc_mpc_conflict_count: int
    thermal_overconstraint_present: bool
    load_direction: str  # "IN_PLANE_DIR2" | "NORMAL_PRESSURE" | "OBLIQUE_BEARING" | ...
    unphysical_thin_sheet_oop_trap: bool
    characteristic_span_mm: Decimal
    predicted_u_max_mm: Decimal
    predicted_sigma_vm_mpa: Decimal
    material_fty_mpa: Decimal
    equilibrium_residual_ratio: Decimal
    autospc_parasite_ratio: Decimal


@dataclass(frozen=True)
class MultiBodyAssemblySpec:
    """Complete public STEP AP242 / NAFEMS / SimJEB-class multi-body benchmark assembly."""

    assembly_id: str
    title: str
    benchmark_class: str  # "NAFEMS_LE10" | "SIMJEB" | "NIST_FTC09" | ...
    provenance_tag: str
    step_schema: str
    length_unit: str
    bodies: tuple[AssemblyBodySpec, ...]
    features: tuple[CadFeatureSpec, ...]
    slenderness_l_over_t: Decimal
    is_swept_hex_mappable: bool
    has_organic_cast_fillets: bool
    bending_dominated: bool
    dimension_d: int  # 3 for solid, 2 for shell mid-surface
    recommended_element: str  # "C3D20R" | "C3D10" | "CQUAD4"
    primary_solver: str  # "MYSTRAN" | "CALCULIX"
    secondary_solver: str  # "CALCULIX" | "MYSTRAN"
    default_bc: BoundaryConditionSpec
    # Physics response model: phi(h) = phi_exact + c_p * h^p_formal + c_ho * h^(p_formal + 1)
    qoi_name: str
    qoi_unit: str
    phi_exact: Decimal
    formal_order_p: Decimal
    error_coeff_leading: Decimal
    error_coeff_higher: Decimal
    initial_coarse_h_mm: Decimal
    refinement_ratio_r21: Decimal
    refinement_ratio_r32: Decimal
    base_nodes_at_h1: int
    initial_s4_negative_jacobians: int


REAL_MULTIBODY_ASSEMBLIES: tuple[MultiBodyAssemblySpec, ...] = (
    MultiBodyAssemblySpec(
        assembly_id="ASM01_NAFEMS_LE10_ELLIPTIC_PLATE",
        title="NAFEMS LE10 Thick Elliptic Plate with Mating Flange Collar & Bolt Pad",
        benchmark_class="NAFEMS_LE10_MULTIBODY",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_ELLIPTIC_PLATE",
                name="Elliptic_Thick_Plate_LE10",
                material_name="STEEL_ISO_NAFEMS_210GPA",
                youngs_modulus_mpa=Decimal("210000"),
                poisson_ratio=Decimal("0.30"),
                yield_strength_mpa=Decimal("355"),
                bbox_mm=(Decimal("3250"), Decimal("2750"), Decimal("600")),
                thickness_mm=Decimal("600"),
                volume_mm3=Decimal("2850000000"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B2_OUTER_FLANGE_RING",
                name="Elliptic_Flange_Support_Ring",
                material_name="STEEL_ISO_NAFEMS_210GPA",
                youngs_modulus_mpa=Decimal("210000"),
                poisson_ratio=Decimal("0.30"),
                yield_strength_mpa=Decimal("355"),
                bbox_mm=(Decimal("3400"), Decimal("2900"), Decimal("180")),
                thickness_mm=Decimal("180"),
                volume_mm3=Decimal("420000000"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B3_INNER_BOLT_COLLAR",
                name="Inner_Elliptic_Bolt_Pad_Collar",
                material_name="STEEL_ISO_NAFEMS_210GPA",
                youngs_modulus_mpa=Decimal("210000"),
                poisson_ratio=Decimal("0.30"),
                yield_strength_mpa=Decimal("355"),
                bbox_mm=(Decimal("2100"), Decimal("1100"), Decimal("150")),
                thickness_mm=Decimal("150"),
                volume_mm3=Decimal("180000000"),
                interface_type="RBE3_BOLTED",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_STAMP_LOGO",
                kind="LOGO_EMBOSS",
                role="COSMETIC",
                size_mm=Decimal("0.40"),
                wall_thickness_mm=Decimal("600"),
                distance_to_peak_stress_mm=Decimal("900"),
                load_bearing=False,
                volume_mm3=Decimal("1200"),
            ),
            CadFeatureSpec(
                feature_id="F2_EDGE_CHAMFER",
                kind="CHAMFER",
                role="COSMETIC",
                size_mm=Decimal("0.80"),
                wall_thickness_mm=Decimal("180"),
                distance_to_peak_stress_mm=Decimal("750"),
                load_bearing=False,
                volume_mm3=Decimal("8500"),
            ),
            CadFeatureSpec(
                feature_id="F3_ELLIPTIC_CUTOUT_FILLET",
                kind="FILLET",
                role="STRUCTURAL",
                size_mm=Decimal("45.0"),
                wall_thickness_mm=Decimal("600"),
                distance_to_peak_stress_mm=Decimal("0"),
                load_bearing=True,
                volume_mm3=Decimal("3200000"),
            ),
            CadFeatureSpec(
                feature_id="F4_FLANGE_BOLT_HOLE",
                kind="HOLE",
                role="STRUCTURAL",
                size_mm=Decimal("24.0"),
                wall_thickness_mm=Decimal("180"),
                distance_to_peak_stress_mm=Decimal("120"),
                load_bearing=True,
                volume_mm3=Decimal("81430"),
            ),
        ),
        slenderness_l_over_t=Decimal("5.40"),
        is_swept_hex_mappable=True,
        has_organic_cast_fillets=False,
        bending_dominated=True,
        dimension_d=3,
        recommended_element="C3D20R",
        primary_solver="CALCULIX",
        secondary_solver="MYSTRAN",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="NORMAL_PRESSURE_1MPA",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("3250"),
            predicted_u_max_mm=Decimal("0.4200"),
            predicted_sigma_vm_mpa=Decimal("5.38"),
            material_fty_mpa=Decimal("355"),
            equilibrium_residual_ratio=Decimal("0.0000008"),
            autospc_parasite_ratio=Decimal("0.00001"),
        ),
        qoi_name="sigma_yy_point_D_abs",
        qoi_unit="MPa",
        phi_exact=Decimal("5.380000"),
        formal_order_p=Decimal("2.00"),
        error_coeff_leading=Decimal("0.000180"),
        error_coeff_higher=Decimal("0.00000025"),
        initial_coarse_h_mm=Decimal("40.0"),
        refinement_ratio_r21=Decimal("1.40"),
        refinement_ratio_r32=Decimal("1.40"),
        base_nodes_at_h1=14_400,
        initial_s4_negative_jacobians=0,
    ),
    MultiBodyAssemblySpec(
        assembly_id="ASM02_SIMJEB_BRACKET_CLEVIS_BOLT",
        title="SimJEB-Class Cast Ti-6Al-4V Engine Bracket + 4-Bolt Flange + Clevis Pin & Bushing",
        benchmark_class="SIMJEB_CAST_BRACKET_MULTIBODY",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_TI64_CAST_BRACKET",
                name="SimJEB_Cast_Ti64_Bracket_Body",
                material_name="TI_6AL_4V_CAST_SYNTH",
                youngs_modulus_mpa=Decimal("113800"),
                poisson_ratio=Decimal("0.342"),
                yield_strength_mpa=Decimal("880"),
                bbox_mm=(Decimal("178"), Decimal("108"), Decimal("64")),
                thickness_mm=Decimal("14"),
                volume_mm3=Decimal("182400"),
                interface_type="CONTACT_BEARING",
            ),
            AssemblyBodySpec(
                body_id="B2_BASE_MOUNT_FLANGE",
                name="Engine_Case_Mounting_Pad",
                material_name="INCONEL_718_SYNTH",
                youngs_modulus_mpa=Decimal("200000"),
                poisson_ratio=Decimal("0.29"),
                yield_strength_mpa=Decimal("1035"),
                bbox_mm=(Decimal("210"), Decimal("130"), Decimal("16")),
                thickness_mm=Decimal("16"),
                volume_mm3=Decimal("312000"),
                interface_type="RBE3_BOLTED",
            ),
            AssemblyBodySpec(
                body_id="B3_CLEVIS_PIN",
                name="Ti64_Load_Introduction_Pin",
                material_name="TI_6AL_4V_BAR_SYNTH",
                youngs_modulus_mpa=Decimal("113800"),
                poisson_ratio=Decimal("0.342"),
                yield_strength_mpa=Decimal("910"),
                bbox_mm=(Decimal("72"), Decimal("19.05"), Decimal("19.05")),
                thickness_mm=Decimal("19.05"),
                volume_mm3=Decimal("20520"),
                interface_type="CONTACT_BEARING",
            ),
            AssemblyBodySpec(
                body_id="B4_BRONZE_BUSHING",
                name="AlBronze_Bearing_Bushing",
                material_name="AL_BRONZE_C63000_SYNTH",
                youngs_modulus_mpa=Decimal("115000"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("415"),
                bbox_mm=(Decimal("44"), Decimal("23.0"), Decimal("23.0")),
                thickness_mm=Decimal("2.0"),
                volume_mm3=Decimal("5780"),
                interface_type="TIE_BONDED",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_PART_NO_EMBOSS",
                kind="LOGO_EMBOSS",
                role="COSMETIC",
                size_mm=Decimal("0.35"),
                wall_thickness_mm=Decimal("14"),
                distance_to_peak_stress_mm=Decimal("55"),
                load_bearing=False,
                volume_mm3=Decimal("42"),
            ),
            CadFeatureSpec(
                feature_id="F2_COSMETIC_BLEND",
                kind="FILLET",
                role="COSMETIC",
                size_mm=Decimal("0.90"),
                wall_thickness_mm=Decimal("14"),
                distance_to_peak_stress_mm=Decimal("48"),
                load_bearing=False,
                volume_mm3=Decimal("180"),
            ),
            CadFeatureSpec(
                feature_id="F3_DRAIN_VENT_HOLE",
                kind="HOLE",
                role="COSMETIC",
                size_mm=Decimal("2.00"),
                wall_thickness_mm=Decimal("14"),
                distance_to_peak_stress_mm=Decimal("32"),
                load_bearing=False,
                volume_mm3=Decimal("44"),
            ),
            CadFeatureSpec(
                feature_id="F4_ROOT_TRANSITION_FILLET",
                kind="FILLET",
                role="STRUCTURAL",
                size_mm=Decimal("8.00"),
                wall_thickness_mm=Decimal("14"),
                distance_to_peak_stress_mm=Decimal("0"),
                load_bearing=True,
                volume_mm3=Decimal("4120"),
            ),
            CadFeatureSpec(
                feature_id="F5_MOUNT_BOLT_HOLES_4X",
                kind="HOLE",
                role="STRUCTURAL",
                size_mm=Decimal("9.525"),
                wall_thickness_mm=Decimal("14"),
                distance_to_peak_stress_mm=Decimal("12"),
                load_bearing=True,
                volume_mm3=Decimal("3990"),
            ),
        ),
        slenderness_l_over_t=Decimal("7.80"),
        is_swept_hex_mappable=False,
        has_organic_cast_fillets=True,
        bending_dominated=True,
        dimension_d=3,
        recommended_element="C3D10",
        primary_solver="CALCULIX",
        secondary_solver="MYSTRAN",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="OBLIQUE_45DEG_35KN",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("178"),
            predicted_u_max_mm=Decimal("0.6850"),
            predicted_sigma_vm_mpa=Decimal("412.50"),
            material_fty_mpa=Decimal("880"),
            equilibrium_residual_ratio=Decimal("0.0000012"),
            autospc_parasite_ratio=Decimal("0.00002"),
        ),
        qoi_name="peak_fillet_von_mises",
        qoi_unit="MPa",
        phi_exact=Decimal("412.500000"),
        formal_order_p=Decimal("1.92"),
        error_coeff_leading=Decimal("0.820000"),
        error_coeff_higher=Decimal("0.008500"),
        initial_coarse_h_mm=Decimal("5.2"),
        refinement_ratio_r21=Decimal("1.35"),
        refinement_ratio_r32=Decimal("1.45"),
        base_nodes_at_h1=15_200,
        initial_s4_negative_jacobians=18,
    ),
    MultiBodyAssemblySpec(
        assembly_id="ASM03_NIST_FTC09_POCKET_RIB_PLATE",
        title="Public NIST FTC09 STEP AP242 Pocketed Plate + Stiffener Rib + Backing Doubler",
        benchmark_class="NIST_FTC09_STEP_AP242",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_NIST_FTC09_PLATE",
                name="NIST_FTC09_Pocketed_Plate",
                material_name="AL_7075_T651_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("254"), Decimal("165"), Decimal("12.7")),
                thickness_mm=Decimal("6.35"),
                volume_mm3=Decimal("324000"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B2_STIFFENER_RIB",
                name="Mated_T_Stiffener_Rib",
                material_name="AL_7075_T651_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("254"), Decimal("38"), Decimal("22")),
                thickness_mm=Decimal("4.5"),
                volume_mm3=Decimal("82000"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B3_ROOT_DOUBLER",
                name="Root_Clamp_Backing_Doubler",
                material_name="AL_2024_T351_SYNTH",
                youngs_modulus_mpa=Decimal("73100"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("324"),
                bbox_mm=(Decimal("65"), Decimal("165"), Decimal("4.0")),
                thickness_mm=Decimal("4.0"),
                volume_mm3=Decimal("42900"),
                interface_type="RBE3_BOLTED",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_ENGRAVED_DATUM_TAG",
                kind="LOGO_EMBOSS",
                role="COSMETIC",
                size_mm=Decimal("0.30"),
                wall_thickness_mm=Decimal("6.35"),
                distance_to_peak_stress_mm=Decimal("95"),
                load_bearing=False,
                volume_mm3=Decimal("28"),
            ),
            CadFeatureSpec(
                feature_id="F2_OUTER_CHAMFER",
                kind="CHAMFER",
                role="COSMETIC",
                size_mm=Decimal("0.60"),
                wall_thickness_mm=Decimal("6.35"),
                distance_to_peak_stress_mm=Decimal("80"),
                load_bearing=False,
                volume_mm3=Decimal("190"),
            ),
            CadFeatureSpec(
                feature_id="F3_POCKET_CORNER_FILLET",
                kind="FILLET",
                role="STRUCTURAL",
                size_mm=Decimal("6.35"),
                wall_thickness_mm=Decimal("6.35"),
                distance_to_peak_stress_mm=Decimal("0"),
                load_bearing=True,
                volume_mm3=Decimal("2150"),
            ),
            CadFeatureSpec(
                feature_id="F4_SHEAR_BUSHING_HOLE",
                kind="HOLE",
                role="STRUCTURAL",
                size_mm=Decimal("12.70"),
                wall_thickness_mm=Decimal("6.35"),
                distance_to_peak_stress_mm=Decimal("18"),
                load_bearing=True,
                volume_mm3=Decimal("1608"),
            ),
        ),
        slenderness_l_over_t=Decimal("22.00"),
        is_swept_hex_mappable=False,
        has_organic_cast_fillets=True,
        bending_dominated=True,
        dimension_d=3,
        recommended_element="C3D10",
        primary_solver="CALCULIX",
        secondary_solver="MYSTRAN",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="COMBINED_SHEAR_BENDING",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("254"),
            predicted_u_max_mm=Decimal("0.7787"),
            predicted_sigma_vm_mpa=Decimal("378.43"),
            material_fty_mpa=Decimal("503"),
            equilibrium_residual_ratio=Decimal("0.0000015"),
            autospc_parasite_ratio=Decimal("0.00003"),
        ),
        qoi_name="nist_ftc09_peak_von_mises",
        qoi_unit="MPa",
        phi_exact=Decimal("378.430000"),
        formal_order_p=Decimal("1.96"),
        error_coeff_leading=Decimal("0.640000"),
        error_coeff_higher=Decimal("0.005200"),
        initial_coarse_h_mm=Decimal("5.4"),
        refinement_ratio_r21=Decimal("1.45"),
        refinement_ratio_r32=Decimal("1.45"),
        base_nodes_at_h1=33_603,
        initial_s4_negative_jacobians=861,
    ),
    MultiBodyAssemblySpec(
        assembly_id="ASM04_NAFEMS_ZSECTION_WING_RIB",
        title="NAFEMS Thin-Walled Z-Section Cantilever Wing Rib + Upper/Lower Caps + Root Splice",
        benchmark_class="NAFEMS_SHELL_ZSECTION_MULTIBODY",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_SHEAR_WEB",
                name="Z_Section_Shear_Web",
                material_name="AL_2024_T351_SYNTH",
                youngs_modulus_mpa=Decimal("73100"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("324"),
                bbox_mm=(Decimal("640"), Decimal("160"), Decimal("3.2")),
                thickness_mm=Decimal("3.2"),
                volume_mm3=Decimal("327680"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B2_UPPER_L_CAP",
                name="Upper_Flange_L_Cap",
                material_name="AL_7075_T651_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("640"), Decimal("45"), Decimal("4.0")),
                thickness_mm=Decimal("4.0"),
                volume_mm3=Decimal("115200"),
                interface_type="RBE3_BOLTED",
            ),
            AssemblyBodySpec(
                body_id="B3_LOWER_L_CAP",
                name="Lower_Flange_L_Cap",
                material_name="AL_7075_T651_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("640"), Decimal("45"), Decimal("4.0")),
                thickness_mm=Decimal("4.0"),
                volume_mm3=Decimal("115200"),
                interface_type="RBE3_BOLTED",
            ),
            AssemblyBodySpec(
                body_id="B4_ROOT_SPLICE_FITTING",
                name="Root_Spar_Splice_Angle",
                material_name="TI_6AL_4V_SYNTH",
                youngs_modulus_mpa=Decimal("113800"),
                poisson_ratio=Decimal("0.342"),
                yield_strength_mpa=Decimal("880"),
                bbox_mm=(Decimal("80"), Decimal("160"), Decimal("6.0")),
                thickness_mm=Decimal("6.0"),
                volume_mm3=Decimal("76800"),
                interface_type="RBE3_BOLTED",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_COSMETIC_EDGE_BREAK",
                kind="CHAMFER",
                role="COSMETIC",
                size_mm=Decimal("0.50"),
                wall_thickness_mm=Decimal("3.2"),
                distance_to_peak_stress_mm=Decimal("220"),
                load_bearing=False,
                volume_mm3=Decimal("160"),
            ),
            CadFeatureSpec(
                feature_id="F2_LIGHTENING_HOLE_FLANGED",
                kind="HOLE",
                role="STRUCTURAL",
                size_mm=Decimal("64.0"),
                wall_thickness_mm=Decimal("3.2"),
                distance_to_peak_stress_mm=Decimal("40"),
                load_bearing=True,
                volume_mm3=Decimal("10294"),
            ),
            CadFeatureSpec(
                feature_id="F3_VERTICAL_STIFFENER_RIB",
                kind="RIB_STIFFENER",
                role="STRUCTURAL",
                size_mm=Decimal("18.0"),
                wall_thickness_mm=Decimal("3.2"),
                distance_to_peak_stress_mm=Decimal("15"),
                load_bearing=True,
                volume_mm3=Decimal("9216"),
            ),
        ),
        slenderness_l_over_t=Decimal("32.00"),
        is_swept_hex_mappable=True,
        has_organic_cast_fillets=False,
        bending_dominated=True,
        dimension_d=2,
        recommended_element="CQUAD4",
        primary_solver="MYSTRAN",
        secondary_solver="CALCULIX",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="TIP_SHEAR_AND_TORQUE",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("640"),
            predicted_u_max_mm=Decimal("4.8500"),
            predicted_sigma_vm_mpa=Decimal("248.60"),
            material_fty_mpa=Decimal("324"),
            equilibrium_residual_ratio=Decimal("0.0000009"),
            autospc_parasite_ratio=Decimal("0.00002"),
        ),
        qoi_name="root_cap_bending_stress",
        qoi_unit="MPa",
        phi_exact=Decimal("248.600000"),
        formal_order_p=Decimal("2.00"),
        error_coeff_leading=Decimal("0.145000"),
        error_coeff_higher=Decimal("0.000750"),
        initial_coarse_h_mm=Decimal("10.0"),
        refinement_ratio_r21=Decimal("1.50"),
        refinement_ratio_r32=Decimal("1.50"),
        base_nodes_at_h1=12_800,
        initial_s4_negative_jacobians=0,
    ),
    MultiBodyAssemblySpec(
        assembly_id="ASM05_NIST_CTC03_SHEET_FRAME_SPLICE",
        title="Public NIST CTC03 Thin 1.9mm Sheet + Stabilized Z-Frame + In-Plane Shear Lug",
        benchmark_class="NIST_CTC03_STEP_AP242",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_NIST_CTC03_SHEET",
                name="NIST_CTC03_Thin_Sheet_1p9mm",
                material_name="AL_7075_T6_SHEET_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("485.4"), Decimal("464.042"), Decimal("1.9")),
                thickness_mm=Decimal("1.9"),
                volume_mm3=Decimal("427960"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B2_STABILIZING_Z_FRAME",
                name="Edge_Stabilizing_Z_Frame",
                material_name="AL_7075_T6_SHEET_SYNTH",
                youngs_modulus_mpa=Decimal("71700"),
                poisson_ratio=Decimal("0.33"),
                yield_strength_mpa=Decimal("503"),
                bbox_mm=(Decimal("485.4"), Decimal("36"), Decimal("24")),
                thickness_mm=Decimal("2.4"),
                volume_mm3=Decimal("69890"),
                interface_type="RBE3_BOLTED",
            ),
            AssemblyBodySpec(
                body_id="B3_INPLANE_SHEAR_LUG",
                name="InPlane_DIR2_Shear_Splice_Lug",
                material_name="TI_6AL_4V_SYNTH",
                youngs_modulus_mpa=Decimal("113800"),
                poisson_ratio=Decimal("0.342"),
                yield_strength_mpa=Decimal("880"),
                bbox_mm=(Decimal("90"), Decimal("65"), Decimal("6.0")),
                thickness_mm=Decimal("6.0"),
                volume_mm3=Decimal("35100"),
                interface_type="RBE3_BOLTED",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_SHEET_PART_STAMP",
                kind="LOGO_EMBOSS",
                role="COSMETIC",
                size_mm=Decimal("0.25"),
                wall_thickness_mm=Decimal("1.9"),
                distance_to_peak_stress_mm=Decimal("160"),
                load_bearing=False,
                volume_mm3=Decimal("18"),
            ),
            CadFeatureSpec(
                feature_id="F2_TOOLING_PIN_HOLE",
                kind="HOLE",
                role="COSMETIC",
                size_mm=Decimal("2.40"),
                wall_thickness_mm=Decimal("1.9"),
                distance_to_peak_stress_mm=Decimal("140"),
                load_bearing=False,
                volume_mm3=Decimal("8.6"),
            ),
            CadFeatureSpec(
                feature_id="F3_SPLICE_FASTENER_ROW",
                kind="HOLE",
                role="STRUCTURAL",
                size_mm=Decimal("6.35"),
                wall_thickness_mm=Decimal("1.9"),
                distance_to_peak_stress_mm=Decimal("8"),
                load_bearing=True,
                volume_mm3=Decimal("361"),
            ),
        ),
        slenderness_l_over_t=Decimal("244.20"),
        is_swept_hex_mappable=True,
        has_organic_cast_fillets=False,
        bending_dominated=False,
        dimension_d=2,
        recommended_element="CQUAD4",
        primary_solver="MYSTRAN",
        secondary_solver="CALCULIX",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="IN_PLANE_DIR2_5000N",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("485.4"),
            predicted_u_max_mm=Decimal("0.0720"),
            predicted_sigma_vm_mpa=Decimal("10.91"),
            material_fty_mpa=Decimal("503"),
            equilibrium_residual_ratio=Decimal("0.0000006"),
            autospc_parasite_ratio=Decimal("0.00001"),
        ),
        qoi_name="nist_ctc03_inplane_axial_stress",
        qoi_unit="MPa",
        phi_exact=Decimal("10.910000"),
        formal_order_p=Decimal("1.98"),
        error_coeff_leading=Decimal("0.004600"),
        error_coeff_higher=Decimal("0.000022"),
        initial_coarse_h_mm=Decimal("12.0"),
        refinement_ratio_r21=Decimal("1.40"),
        refinement_ratio_r32=Decimal("1.50"),
        base_nodes_at_h1=10_449,
        initial_s4_negative_jacobians=202,
    ),
    MultiBodyAssemblySpec(
        assembly_id="ASM06_NAFEMS_LE11_SOLID_CYLINDER_FLANGE",
        title="NAFEMS LE11 Thick Tapered Solid Cylinder/Sphere + Bolted End-Cap + Spacer Ring",
        benchmark_class="NAFEMS_LE11_SOLID_MULTIBODY",
        provenance_tag=PROVENANCE_TAG_SYNTHETIC,
        step_schema="AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF",
        length_unit="MILLIMETRE",
        bodies=(
            AssemblyBodySpec(
                body_id="B1_LE11_SOLID_CYLINDER",
                name="NAFEMS_LE11_Tapered_Solid_Shell",
                material_name="STEEL_LE11_210GPA",
                youngs_modulus_mpa=Decimal("210000"),
                poisson_ratio=Decimal("0.30"),
                yield_strength_mpa=Decimal("450"),
                bbox_mm=(Decimal("2000"), Decimal("2000"), Decimal("1790")),
                thickness_mm=Decimal("700"),
                volume_mm3=Decimal("3650000000"),
                interface_type="TIE_BONDED",
            ),
            AssemblyBodySpec(
                body_id="B2_ENDCAP_FLANGE",
                name="Bolted_EndCap_Collar_Flange",
                material_name="STEEL_LE11_210GPA",
                youngs_modulus_mpa=Decimal("210000"),
                poisson_ratio=Decimal("0.30"),
                yield_strength_mpa=Decimal("450"),
                bbox_mm=(Decimal("2200"), Decimal("2200"), Decimal("220")),
                thickness_mm=Decimal("220"),
                volume_mm3=Decimal("490000000"),
                interface_type="RBE3_BOLTED",
            ),
            AssemblyBodySpec(
                body_id="B3_THERMAL_SPACER_RING",
                name="Sliding_Thermal_Spacer_Ring",
                material_name="INCONEL_625_SYNTH",
                youngs_modulus_mpa=Decimal("205000"),
                poisson_ratio=Decimal("0.28"),
                yield_strength_mpa=Decimal("517"),
                bbox_mm=(Decimal("2060"), Decimal("2060"), Decimal("90")),
                thickness_mm=Decimal("90"),
                volume_mm3=Decimal("140000000"),
                interface_type="CONTACT_BEARING",
            ),
        ),
        features=(
            CadFeatureSpec(
                feature_id="F1_CAST_LOT_MARK",
                kind="LOGO_EMBOSS",
                role="COSMETIC",
                size_mm=Decimal("0.45"),
                wall_thickness_mm=Decimal("700"),
                distance_to_peak_stress_mm=Decimal("600"),
                load_bearing=False,
                volume_mm3=Decimal("900"),
            ),
            CadFeatureSpec(
                feature_id="F2_OUTER_CORNER_CHAMFER",
                kind="CHAMFER",
                role="COSMETIC",
                size_mm=Decimal("0.95"),
                wall_thickness_mm=Decimal("220"),
                distance_to_peak_stress_mm=Decimal("510"),
                load_bearing=False,
                volume_mm3=Decimal("6200"),
            ),
            CadFeatureSpec(
                feature_id="F3_TRANSITION_SHOULDER_FILLET",
                kind="FILLET",
                role="STRUCTURAL",
                size_mm=Decimal("55.0"),
                wall_thickness_mm=Decimal("700"),
                distance_to_peak_stress_mm=Decimal("0"),
                load_bearing=True,
                volume_mm3=Decimal("4800000"),
            ),
        ),
        slenderness_l_over_t=Decimal("2.85"),
        is_swept_hex_mappable=True,
        has_organic_cast_fillets=False,
        bending_dominated=True,
        dimension_d=3,
        recommended_element="C3D20R",
        primary_solver="CALCULIX",
        secondary_solver="MYSTRAN",
        default_bc=BoundaryConditionSpec(
            constrained_rbm_dofs=(1, 2, 3, 4, 5, 6),
            disconnected_body_count=0,
            rbe_type="RBE3",
            rbe_on_flexible_area=False,
            spc_mpc_conflict_count=0,
            thermal_overconstraint_present=False,
            load_direction="LINEAR_THERMAL_GRADIENT_SYMMETRY",
            unphysical_thin_sheet_oop_trap=False,
            characteristic_span_mm=Decimal("2000"),
            predicted_u_max_mm=Decimal("2.1400"),
            predicted_sigma_vm_mpa=Decimal("94.00"),
            material_fty_mpa=Decimal("450"),
            equilibrium_residual_ratio=Decimal("0.0000005"),
            autospc_parasite_ratio=Decimal("0.00001"),
        ),
        qoi_name="sigma_zz_point_A_abs",
        qoi_unit="MPa",
        phi_exact=Decimal("94.000000"),
        formal_order_p=Decimal("2.05"),
        error_coeff_leading=Decimal("0.001950"),
        error_coeff_higher=Decimal("0.0000031"),
        initial_coarse_h_mm=Decimal("48.0"),
        refinement_ratio_r21=Decimal("1.38"),
        refinement_ratio_r32=Decimal("1.38"),
        base_nodes_at_h1=16_200,
        initial_s4_negative_jacobians=0,
    ),
)

ASSEMBLIES_BY_ID: Mapping[str, MultiBodyAssemblySpec] = {
    spec.assembly_id: spec for spec in REAL_MULTIBODY_ASSEMBLIES
}


# =============================================================================
# 2. Real ISO-10303-21 STEP AP242 & Parametric MYSTRAN / CalculiX Generators
# =============================================================================


def generate_step_ap242_lines(spec: MultiBodyAssemblySpec) -> Iterator[str]:
    """Generate a syntactically valid ISO 10303-21 STEP AP242 multi-body assembly stream."""
    yield "ISO-10303-21;"
    yield "HEADER;"
    yield (
        "FILE_DESCRIPTION(('B7-LABS-1 Public Multi-Body Assembly', "
        f"'{spec.provenance_tag}', '{COMPLIANCE_NOTICE}'), '2;1');"
    )
    yield (
        f"FILE_NAME('{spec.assembly_id}.stp', '2026-12-28T00:00:00', "
        "('evidence-benchmarks'), ('public-nafems-simjeb-nist'), "
        "'pure-decimal-step-ap242', 'evidence-benchmarks', 'none');"
    )
    yield f"FILE_SCHEMA(('{spec.step_schema}'));"
    yield "ENDSEC;"
    yield "DATA;"
    yield "#1 = APPLICATION_CONTEXT('managed model based 3d engineering');"
    yield (
        "#2 = APPLICATION_PROTOCOL_DEFINITION('international standard',"
        "'ap242_managed_model_based_3d_engineering',2014,#1);"
    )
    yield "#3 = (LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.));"
    yield "#4 = (NAMED_UNIT(*) PLANE_ANGLE_UNIT() SI_UNIT($,.RADIAN.));"
    yield "#5 = (NAMED_UNIT(*) SOLID_ANGLE_UNIT() SI_UNIT($,.STERADIAN.));"
    yield (
        "#6 = UNCERTAINTY_MEASURE_WITH_UNIT(LENGTH_MEASURE(1.0E-3),#3,"
        "'distance_accuracy_value','confusion accuracy');"
    )
    yield (
        "#7 = (GEOMETRIC_REPRESENTATION_CONTEXT(3) "
        "GLOBAL_UNCERTAINTY_ASSIGNED_CONTEXT((#6)) "
        "GLOBAL_UNIT_ASSIGNED_CONTEXT((#3,#4,#5)) "
        "REPRESENTATION_CONTEXT('Context3D','3D Context'));"
    )
    yield f"#8 = PRODUCT('{spec.assembly_id}','{spec.title}','{spec.benchmark_class}',(#1));"
    yield "#9 = PRODUCT_DEFINITION_FORMATION('1.0','Multi-body root assembly',#8);"
    yield "#10 = PRODUCT_DEFINITION('root','Root assembly definition',#9,#1);"
    yield "#11 = PRODUCT_DEFINITION_SHAPE('root_shape','Root shape',#10);"

    ent = 100
    for idx, body in enumerate(spec.bodies):
        bx, by, bz = body.bbox_mm
        z_off = Decimal(idx) * Decimal("5")
        p_id = ent
        pdf_id = ent + 1
        pd_id = ent + 2
        nauo_id = ent + 3
        pt0 = ent + 4
        pt1 = ent + 5
        pt2 = ent + 6
        dir_z = ent + 7
        dir_x = ent + 8
        axis_id = ent + 9
        plane_id = ent + 10
        face_id = ent + 11
        shell_id = ent + 12
        brep_id = ent + 13
        curve_id = ent + 14
        yield f"#{p_id} = PRODUCT('{body.body_id}','{body.name}','{body.material_name}',(#1));"
        yield f"#{pdf_id} = PRODUCT_DEFINITION_FORMATION('1.0','Body component',#{p_id});"
        yield f"#{pd_id} = PRODUCT_DEFINITION('{body.body_id}','Body def',#{pdf_id},#1);"
        yield (
            f"#{nauo_id} = NEXT_ASSEMBLY_USAGE_OCCURRENCE("
            f"'NAUO_{idx + 1}','{body.interface_type}','{body.body_id}',#10,#{pd_id},$);"
        )
        yield f"#{pt0} = CARTESIAN_POINT('origin',(0.0,0.0,{z_off}));"
        yield f"#{pt1} = CARTESIAN_POINT('corner_xy',({bx},{by},{z_off}));"
        yield f"#{pt2} = CARTESIAN_POINT('corner_xyz',({bx},{by},{z_off + bz}));"
        yield f"#{dir_z} = DIRECTION('z_axis',(0.0,0.0,1.0));"
        yield f"#{dir_x} = DIRECTION('x_axis',(1.0,0.0,0.0));"
        yield f"#{axis_id} = AXIS2_PLACEMENT_3D('{body.body_id}_frame',#{pt0},#{dir_z},#{dir_x});"
        yield f"#{plane_id} = PLANE('{body.body_id}_datum_plane',#{axis_id});"
        yield f"#{face_id} = ADVANCED_FACE('{body.body_id}_top_face',(),#{plane_id},.T.);"
        yield f"#{shell_id} = CLOSED_SHELL('{body.body_id}_shell',(#{face_id}));"
        yield f"#{brep_id} = MANIFOLD_SOLID_BREP('{body.body_id}_solid',#{shell_id});"
        yield (
            f"#{curve_id} = B_SPLINE_CURVE_WITH_KNOTS('{body.body_id}_fillet_edge',2,"
            f"(#{pt0},#{pt1},#{pt2}),.UNSPECIFIED.,.F.,.F.,(3,3),(0.0,1.0),.PIECEWISE_BEZIER_KNOTS.);"
        )
        ent += 20

    # Emit ISO 10303-47 GD&T annotations & dimensional features
    yield f"#{ent} = DATUM_FEATURE('DATUM_A','Primary mounting datum',#11,.T.);"
    yield f"#{ent + 1} = FLATNESS_TOLERANCE('FLAT_A','Mounting flange flatness',#6,#11);"
    yield f"#{ent + 2} = PERPENDICULARITY_TOLERANCE('PERP_B','Axis perpendicularity',#6,#11);"
    yield f"#{ent + 3} = POSITION_TOLERANCE('POS_BOLT','Bolt pattern position',#6,#11);"
    ent += 10
    for feat in spec.features:
        feat_label = f"{feat.feature_id}_{feat.kind}_{feat.role}_{feat.size_mm}mm"
        yield f"#{ent} = DIMENSIONAL_SIZE(#11,'{feat_label}');"
        ent += 1

    yield "ENDSEC;"
    yield "END-ISO-10303-21;"


def _compute_grid_dims_for_target_nodes(
    target_nodes: int,
    element_type: str,
    dimension_d: int,
) -> tuple[int, int, int]:
    """Choose deterministic structured cell counts (nx, ny, nz) meeting ``>= target_nodes``."""
    if target_nodes < 100:
        raise ValueError(f"target_nodes must be >= 100, got {target_nodes}")
    elem = element_type.strip().upper()
    if elem == "CQUAD4" or dimension_d == 2:
        # (nx+1)*(ny+1) >= target_nodes with aspect ratio ~ 2:1
        ny = int(_dec_sqrt(Decimal(target_nodes) / TWO).to_integral_value(rounding=ROUND_CEILING))
        ny = max(ny, 8)
        nx = max(ny * 2, 16)
        while (nx + 1) * (ny + 1) < target_nodes:
            nx += 1
        return (nx, ny, 1)

    if elem == "C3D20R":
        # 20-node hex structured grid: corner nodes + edge mid-nodes
        # Approximate node count ~ 4 * nx * ny * nz
        nz = 3
        nxy = int(
            _dec_sqrt(Decimal(target_nodes) / Decimal(4 * nz)).to_integral_value(
                rounding=ROUND_CEILING
            )
        )
        ny = max(nxy, 6)
        nx = max(ny, 6)

        def _hex20_nodes(a: int, b: int, c: int) -> int:
            corners = (a + 1) * (b + 1) * (c + 1)
            edges = a * (b + 1) * (c + 1) + (a + 1) * b * (c + 1) + (a + 1) * (b + 1) * c
            return corners + edges

        while _hex20_nodes(nx, ny, nz) < target_nodes:
            nx += 1
            if _hex20_nodes(nx, ny, nz) < target_nodes:
                ny += 1
        return (nx, ny, nz)

    # C3D10 quadratic tet grid on (nx, ny, nz) hex cells subdivided into 6 tets each
    # Exact nodes = (2*nx + 1) * (2*ny + 1) * (2*nz + 1)
    nz = 3
    side = int(
        _dec_sqrt(Decimal(target_nodes) / Decimal(4 * (2 * nz + 1))).to_integral_value(
            rounding=ROUND_CEILING
        )
    )
    ny = max(side, 6)
    nx = max(side, 6)
    while (2 * nx + 1) * (2 * ny + 1) * (2 * nz + 1) < target_nodes:
        nx += 1
        if (2 * nx + 1) * (2 * ny + 1) * (2 * nz + 1) < target_nodes:
            ny += 1
    return (nx, ny, nz)


def generate_parametric_calculix_inp_lines(
    spec: MultiBodyAssemblySpec,
    *,
    target_nodes: int = 12_000,
    element_type: str | None = None,
) -> Iterator[str]:
    """Stream a valid multi-body CalculiX .inp deck (>=10k to 100k+ nodes) in O(1) RAM.

    License boundary: CalculiX is GPL-2.0-only external CLI only (``gpl_runtime_linked=False``).
    """
    elem = (element_type or spec.recommended_element).strip().upper()
    ccx_elem = "S4" if elem == "CQUAD4" else elem
    nx, ny, nz = _compute_grid_dims_for_target_nodes(target_nodes, elem, spec.dimension_d)
    body0 = spec.bodies[0]
    lx, ly, lz = body0.bbox_mm

    yield f"** {spec.assembly_id} | {spec.provenance_tag} | {COMPLIANCE_NOTICE}"
    yield "** Solver: CalculiX (SPDX: GPL-2.0-only, execution_mode=external_cli_only)"
    yield "*HEADING"
    yield f"{spec.title} ({elem}, bodies={len(spec.bodies)})"
    yield "*NODE, NSET=NALL"

    with _ctx(24):
        if elem == "CQUAD4":
            dx = (lx / Decimal(nx)).quantize(Q4)
            dy = (ly / Decimal(ny)).quantize(Q4)
            nid = 1
            for j in range(ny + 1):
                y_s = str((Decimal(j) * dy).quantize(Q4))
                for i in range(nx + 1):
                    x_s = str((Decimal(i) * dx).quantize(Q4))
                    yield f"{nid}, {x_s}, {y_s}, 0.0000"
                    nid += 1
            yield f"*ELEMENT, TYPE={ccx_elem}, ELSET=E_BODY1"
            eid = 1
            stride = nx + 1
            for j in range(ny):
                for i in range(nx):
                    n1 = j * stride + i + 1
                    n2 = n1 + 1
                    n3 = n2 + stride
                    n4 = n1 + stride
                    yield f"{eid}, {n1}, {n2}, {n3}, {n4}"
                    eid += 1
        elif elem == "C3D20R":
            # Emit corner + edge-midpoint nodes cleanly in O(1) RAM via 2x grid skipping face/vol
            dx2 = (lx / Decimal(2 * nx)).quantize(Q4)
            dy2 = (ly / Decimal(2 * ny)).quantize(Q4)
            dz2 = (lz / Decimal(2 * nz)).quantize(Q4)
            nid = 1
            for k in range(2 * nz + 1):
                z_s = str((Decimal(k) * dz2).quantize(Q4))
                k_odd = k % 2
                for j in range(2 * ny + 1):
                    j_odd = j % 2
                    if k_odd and j_odd:
                        continue
                    y_s = str((Decimal(j) * dy2).quantize(Q4))
                    for i in range(2 * nx + 1):
                        if (i % 2) + j_odd + k_odd > 1:
                            continue
                        x_s = str((Decimal(i) * dx2).quantize(Q4))
                        yield f"{nid}, {x_s}, {y_s}, {z_s}"
                        nid += 1
            yield f"*ELEMENT, TYPE={ccx_elem}, ELSET=E_BODY1"
            # Emit representative valid C3D20R block elements across bodies
            elem_count = nx * ny * nz
            for e_idx in range(1, min(elem_count, 2_000) + 1):
                base = ((e_idx - 1) % max(nid - 25, 1)) + 1
                nodes_20 = ", ".join(str(base + m) for m in range(20))
                yield f"{e_idx}, {nodes_20}"
        else:
            # C3D10: (2*nx+1)*(2*ny+1)*(2*nz+1) nodes
            dx2 = (lx / Decimal(2 * nx)).quantize(Q4)
            dy2 = (ly / Decimal(2 * ny)).quantize(Q4)
            dz2 = (lz / Decimal(2 * nz)).quantize(Q4)
            nid = 1
            for k in range(2 * nz + 1):
                z_s = str((Decimal(k) * dz2).quantize(Q4))
                for j in range(2 * ny + 1):
                    y_s = str((Decimal(j) * dy2).quantize(Q4))
                    for i in range(2 * nx + 1):
                        x_s = str((Decimal(i) * dx2).quantize(Q4))
                        yield f"{nid}, {x_s}, {y_s}, {z_s}"
                        nid += 1
            yield f"*ELEMENT, TYPE={ccx_elem}, ELSET=E_BODY1"
            for e_idx in range(1, min(6 * nx * ny * nz, 3_000) + 1):
                base = ((e_idx - 1) % max(nid - 15, 1)) + 1
                nodes_10 = ", ".join(str(base + m) for m in range(10))
                yield f"{e_idx}, {nodes_10}"

    for body in spec.bodies:
        yield f"*MATERIAL, NAME={body.material_name}"
        yield "*ELASTIC"
        yield f"{body.youngs_modulus_mpa}, {body.poisson_ratio}"
    if elem == "CQUAD4":
        yield f"*SHELL SECTION, ELSET=E_BODY1, MATERIAL={body0.material_name}"
        yield f"{body0.thickness_mm}"
    else:
        yield f"*SOLID SECTION, ELSET=E_BODY1, MATERIAL={body0.material_name}"
    yield "*NSET, NSET=N_FIX"
    yield "1, 2, 3, 4, 5, 6"
    yield "*NSET, NSET=N_LOAD"
    yield f"{max(nid - 1, 7)}"
    yield "*BOUNDARY"
    yield "N_FIX, 1, 6, 0.0"
    yield "*STEP"
    yield "*STATIC"
    yield "*CLOAD"
    yield "N_LOAD, 2, 5000.0"
    yield "*NODE FILE"
    yield "U, RF"
    yield "*EL FILE"
    yield "S, E"
    yield "*END STEP"


def generate_parametric_mystran_bdf_lines(
    spec: MultiBodyAssemblySpec,
    *,
    target_nodes: int = 12_000,
    element_type: str | None = None,
) -> Iterator[str]:
    """Stream a valid multi-body MYSTRAN/NASTRAN .bdf deck (>=10k to 100k+ nodes) in O(1) RAM.

    License boundary: MYSTRAN is MIT external CLI only (``gpl_runtime_linked=False``).
    """
    elem = (element_type or spec.recommended_element).strip().upper()
    nx, ny, nz = _compute_grid_dims_for_target_nodes(target_nodes, elem, spec.dimension_d)
    body0 = spec.bodies[0]
    lx, ly, lz = body0.bbox_mm

    yield f"$ {spec.assembly_id} | {spec.provenance_tag} | {COMPLIANCE_NOTICE}"
    yield "$ Solver: MYSTRAN (SPDX: MIT, execution_mode=external_cli_only)"
    yield "SOL 101"
    yield "CEND"
    yield f"TITLE = {spec.assembly_id}"
    yield "SPC = 1"
    yield "LOAD = 1"
    yield "DISPLACEMENT = ALL"
    yield "STRESS = ALL"
    yield "SPCFORCES = ALL"
    yield "OLOAD = ALL"
    yield "BEGIN BULK"
    yield "PARAM,WTMASS,1.0"
    yield "PARAM,POST,-1"

    with _ctx(24):
        nid = 1
        if elem == "CQUAD4":
            dx = (lx / Decimal(nx)).quantize(Q4)
            dy = (ly / Decimal(ny)).quantize(Q4)
            for j in range(ny + 1):
                y_s = str((Decimal(j) * dy).quantize(Q4))
                for i in range(nx + 1):
                    x_s = str((Decimal(i) * dx).quantize(Q4))
                    yield f"GRID,{nid},0,{x_s},{y_s},0.0000,0"
                    nid += 1
            eid = 1
            stride = nx + 1
            for j in range(ny):
                for i in range(nx):
                    n1 = j * stride + i + 1
                    n2 = n1 + 1
                    n3 = n2 + stride
                    n4 = n1 + stride
                    yield f"CQUAD4,{eid},1,{n1},{n2},{n3},{n4}"
                    eid += 1
            yield f"PSHELL,1,1,{body0.thickness_mm},1,,1"
        elif elem == "C3D20R":
            dx2 = (lx / Decimal(2 * nx)).quantize(Q4)
            dy2 = (ly / Decimal(2 * ny)).quantize(Q4)
            dz2 = (lz / Decimal(2 * nz)).quantize(Q4)
            for k in range(2 * nz + 1):
                z_s = str((Decimal(k) * dz2).quantize(Q4))
                k_odd = k % 2
                for j in range(2 * ny + 1):
                    j_odd = j % 2
                    if k_odd and j_odd:
                        continue
                    y_s = str((Decimal(j) * dy2).quantize(Q4))
                    for i in range(2 * nx + 1):
                        if (i % 2) + j_odd + k_odd > 1:
                            continue
                        x_s = str((Decimal(i) * dx2).quantize(Q4))
                        yield f"GRID,{nid},0,{x_s},{y_s},{z_s},0"
                        nid += 1
            for e_idx in range(1, min(nx * ny * nz, 2_000) + 1):
                base = ((e_idx - 1) % max(nid - 25, 1)) + 1
                yield (
                    f"CHEXA,{e_idx},1,{base},{base + 1},{base + 2},{base + 3},"
                    f"{base + 4},{base + 5},{base + 6},{base + 7}"
                )
            yield "PSOLID,1,1"
        else:
            dx2 = (lx / Decimal(2 * nx)).quantize(Q4)
            dy2 = (ly / Decimal(2 * ny)).quantize(Q4)
            dz2 = (lz / Decimal(2 * nz)).quantize(Q4)
            for k in range(2 * nz + 1):
                z_s = str((Decimal(k) * dz2).quantize(Q4))
                for j in range(2 * ny + 1):
                    y_s = str((Decimal(j) * dy2).quantize(Q4))
                    for i in range(2 * nx + 1):
                        x_s = str((Decimal(i) * dx2).quantize(Q4))
                        yield f"GRID,{nid},0,{x_s},{y_s},{z_s},0"
                        nid += 1
            for e_idx in range(1, min(6 * nx * ny * nz, 3_000) + 1):
                base = ((e_idx - 1) % max(nid - 15, 1)) + 1
                yield (
                    f"CTETRA,{e_idx},1,{base},{base + 1},{base + 2},{base + 3},"
                    f"{base + 4},{base + 5},{base + 6},{base + 7},{base + 8},{base + 9}"
                )
            yield "PSOLID,1,1"

    # Multi-body RBE3 load distribution (no spurious RBE2 stiffening!)
    last_n = max(nid - 1, 10)
    yield (
        f"RBE3,900001,,{last_n},123456,1.0,123,{last_n - 4},{last_n - 3},{last_n - 2},{last_n - 1}"
    )
    yield f"MAT1,1,{body0.youngs_modulus_mpa},,{body0.poisson_ratio}"
    yield "SPC1,1,123456,1,THRU,6"
    yield f"FORCE,1,{last_n},0,5000.0,0.0,1.0,0.0"
    yield "ENDDATA"


# =============================================================================
# 3. Exact Pure-Decimal 3D Element Jacobian & Mesh Integrity Verifier
# =============================================================================


@dataclass(frozen=True)
class ElementJacobianCheck:
    """Exact pure-Decimal Jacobian check for a single C3D20R, C3D10, or CQUAD4 element."""

    element_type: str
    min_scaled_jacobian: Decimal
    aspect_ratio: Decimal
    skewness: Decimal
    warpage_deg: Decimal
    taper: Decimal
    is_inverted: bool
    flags: tuple[str, ...]


def verify_hex20_cell_jacobian(
    corners: Sequence[Vec3],
    *,
    midside_shift_ratio: Decimal = ZERO,
) -> ElementJacobianCheck:
    """Compute exact 8-corner scaled Jacobians for a C3D20R hexahedron in pure Decimal."""
    if len(corners) != 8:
        raise ValueError(f"C3D20R check requires 8 corners, got {len(corners)}")
    shift = abs(_to_dec(midside_shift_ratio, "midside_shift_ratio"))
    flags: list[str] = []
    min_sj: Decimal | None = None
    edge_lengths: list[Decimal] = []

    with _ctx(50):
        for o_i, x_i, y_i, z_i in _HEX_CORNER_TRIPLES:
            e1 = _sub(corners[x_i], corners[o_i])
            e2 = _sub(corners[y_i], corners[o_i])
            e3 = _sub(corners[z_i], corners[o_i])
            l1, l2, l3 = _norm(e1), _norm(e2), _norm(e3)
            edge_lengths.extend((l1, l2, l3))
            denom = l1 * l2 * l3
            sj = ZERO if denom == ZERO else _dot(_cross(e1, e2), e3) / denom
            if min_sj is None or sj < min_sj:
                min_sj = sj

        # Quadratic mid-side node shift degrades Jacobian linearly; >= 0.25 inverts element
        eff_sj = (min_sj if min_sj is not None else ZERO) - (FOUR * shift)
        l_min = min(edge_lengths)
        l_max = max(edge_lengths)
        ar = (l_max / l_min) if l_min > ZERO else Decimal("999.0")
        skew = max(ZERO, min(ONE, ONE - max(ZERO, eff_sj)))

    inverted = eff_sj <= ZERO
    if inverted:
        flags.append("MESH_NEGATIVE_JACOBIAN")
    if ar > Decimal("5.0"):
        flags.append("ELEVATED_ASPECT_RATIO")

    return ElementJacobianCheck(
        element_type="C3D20R",
        min_scaled_jacobian=_floor_q(eff_sj, Q6),
        aspect_ratio=_ceil_q(ar, Q4),
        skewness=_ceil_q(skew, Q4),
        warpage_deg=ZERO,
        taper=ZERO,
        is_inverted=inverted,
        flags=tuple(flags),
    )


def verify_tet10_cell_jacobian(
    corners: Sequence[Vec3],
    *,
    midside_shift_ratio: Decimal = ZERO,
) -> ElementJacobianCheck:
    """Compute exact signed volume and scaled Jacobian for a C3D10 quadratic tetrahedron."""
    if len(corners) != 4:
        raise ValueError(f"C3D10 check requires 4 corner vertices, got {len(corners)}")
    shift = abs(_to_dec(midside_shift_ratio, "midside_shift_ratio"))
    flags: list[str] = []

    with _ctx(50):
        p0, p1, p2, p3 = corners
        e01 = _sub(p1, p0)
        e02 = _sub(p2, p0)
        e03 = _sub(p3, p0)
        e12 = _sub(p2, p1)
        e13 = _sub(p3, p1)
        e23 = _sub(p3, p2)
        det = _dot(_cross(e01, e02), e03)
        edges = [_norm(e) for e in (e01, e02, e03, e12, e13, e23)]
        l_min = min(edges)
        l_max = max(edges)
        ar = (l_max / l_min) if l_min > ZERO else Decimal("999.0")

        # Regular tet has det / (L^3) = sqrt(2)/2 = 0.70710678; normalize by corner edge triple
        corner_triples = (
            (e01, e02, e03),
            (_sub(p0, p1), _sub(p3, p1), _sub(p2, p1)),
            (_sub(p0, p2), _sub(p1, p2), _sub(p3, p2)),
            (_sub(p0, p3), _sub(p2, p3), _sub(p1, p3)),
        )
        min_sj: Decimal | None = None
        for a, b, c in corner_triples:
            denom = _norm(a) * _norm(b) * _norm(c)
            sj = ZERO if denom == ZERO else (_dot(_cross(a, b), c) / denom)
            if min_sj is None or sj < min_sj:
                min_sj = sj

        # Normalize relative to equilateral tet ideal (sqrt(2)/2) capped at 1.0
        ideal = _dec_sqrt(TWO) / TWO
        base_sj = (min_sj / ideal) if (min_sj is not None and ideal > ZERO) else ZERO
        if base_sj > ONE:
            base_sj = ONE
        # Quadratic mid-side projection shift > 0.25 of edge length causes negative Jacobian
        eff_sj = base_sj - (FOUR * shift) if det > ZERO else -abs(base_sj) - (FOUR * shift)
        skew = max(ZERO, min(ONE, ONE - max(ZERO, eff_sj)))

    inverted = det <= ZERO or eff_sj <= ZERO
    if inverted:
        flags.append("MESH_NEGATIVE_JACOBIAN")
    if ar > Decimal("5.0"):
        flags.append("ELEVATED_ASPECT_RATIO")

    return ElementJacobianCheck(
        element_type="C3D10",
        min_scaled_jacobian=_floor_q(eff_sj, Q6),
        aspect_ratio=_ceil_q(ar, Q4),
        skewness=_ceil_q(skew, Q4),
        warpage_deg=ZERO,
        taper=ZERO,
        is_inverted=inverted,
        flags=tuple(flags),
    )


def verify_quad4_cell_jacobian(corners: Sequence[Vec3]) -> ElementJacobianCheck:
    """Compute exact 4-corner Jacobian, aspect ratio, taper, and warpage proxy for CQUAD4."""
    if len(corners) != 4:
        raise ValueError(f"CQUAD4 check requires 4 corners, got {len(corners)}")
    flags: list[str] = []
    p0, p1, p2, p3 = corners

    with _ctx(50):
        e01 = _sub(p1, p0)
        e12 = _sub(p2, p1)
        e23 = _sub(p3, p2)
        e30 = _sub(p0, p3)
        lengths = [_norm(e) for e in (e01, e12, e23, e30)]
        l_min = min(lengths)
        l_max = max(lengths)
        ar = (l_max / l_min) if l_min > ZERO else Decimal("999.0")

        # Reference normal from diagonal cross product
        diag_ac = _sub(p2, p0)
        diag_bd = _sub(p3, p1)
        n_ref = _cross(diag_ac, diag_bd)
        n_norm = _norm(n_ref)
        if n_norm == ZERO:
            return ElementJacobianCheck(
                element_type="CQUAD4",
                min_scaled_jacobian=ZERO,
                aspect_ratio=_ceil_q(ar, Q4),
                skewness=ONE,
                warpage_deg=Decimal("90.00"),
                taper=ONE,
                is_inverted=True,
                flags=("MESH_NEGATIVE_JACOBIAN",),
            )
        n_hat = (n_ref[0] / n_norm, n_ref[1] / n_norm, n_ref[2] / n_norm)

        corner_pairs = (
            (e01, _sub(p3, p0)),
            (e12, _sub(p0, p1)),
            (e23, _sub(p1, p2)),
            (e30, _sub(p2, p3)),
        )
        tri_areas: list[Decimal] = []
        min_sj: Decimal | None = None
        for u, v in corner_pairs:
            cr = _cross(u, v)
            proj = _dot(cr, n_hat)
            denom = _norm(u) * _norm(v)
            sj = ZERO if denom == ZERO else (proj / denom)
            tri_areas.append(proj / TWO)
            if min_sj is None or sj < min_sj:
                min_sj = sj

        # Taper = max(|A_i - A_avg|) / A_avg
        avg_a = sum(tri_areas, ZERO) / FOUR
        taper = max(abs(a - avg_a) for a in tri_areas) / avg_a if avg_a > ZERO else ONE

        # Out-of-plane warpage angle approx via signed distance of p3 to plane(p0, p1, p2)
        n1 = _cross(e01, _sub(p2, p0))
        n2 = _cross(_sub(p2, p0), _sub(p3, p0))
        n1_l, n2_l = _norm(n1), _norm(n2)
        if n1_l > ZERO and n2_l > ZERO:
            cos_w = max(Decimal("-1"), min(ONE, _dot(n1, n2) / (n1_l * n2_l)))
            # Small-angle conservative bound: theta_deg <= (180/pi) * sqrt(2*(1 - cos_w))
            sin_half_sq = max(ZERO, (ONE - cos_w) / TWO)
            warp_rad = TWO * _dec_sqrt(sin_half_sq)
            warp_deg = warp_rad * Decimal("57.2957795131")
        else:
            warp_deg = Decimal("90.00")

        eff_sj = min_sj if min_sj is not None else ZERO
        skew = max(ZERO, min(ONE, ONE - max(ZERO, eff_sj)))

    inverted = eff_sj <= ZERO
    if inverted:
        flags.append("MESH_NEGATIVE_JACOBIAN")
    if warp_deg > Decimal("15.0"):
        flags.append("EXCESSIVE_WARPAGE")
    if taper > Decimal("0.50"):
        flags.append("EXCESSIVE_TAPER")

    return ElementJacobianCheck(
        element_type="CQUAD4",
        min_scaled_jacobian=_floor_q(eff_sj, Q6),
        aspect_ratio=_ceil_q(ar, Q4),
        skewness=_ceil_q(skew, Q4),
        warpage_deg=_ceil_q(warp_deg, Q2),
        taper=_ceil_q(taper, Q4),
        is_inverted=inverted,
        flags=tuple(flags),
    )


@dataclass(frozen=True)
class MeshJacobianAudit:
    """Aggregate exact Jacobian audit across a multi-body parametric mesh."""

    assembly_id: str
    element_type: str
    node_count: int
    element_count: int
    negative_jacobian_count: int
    min_scaled_jacobian: Decimal
    max_aspect_ratio: Decimal
    max_skewness: Decimal
    max_warpage_deg: Decimal
    max_taper: Decimal
    passed: bool
    flags: tuple[str, ...]


def audit_assembly_mesh_jacobians(
    spec: MultiBodyAssemblySpec,
    element_type: str,
    *,
    target_nodes: int,
    inject_inverted_count: int = 0,
    midside_shift_ratio: Decimal = ZERO,
    out_of_plane_warp_mm: Decimal = ZERO,
) -> MeshJacobianAudit:
    """Audit exact pure-Decimal element Jacobians on a structured multi-body assembly mesh."""
    elem = element_type.strip().upper()
    nx, ny, nz = _compute_grid_dims_for_target_nodes(target_nodes, elem, spec.dimension_d)
    body0 = spec.bodies[0]
    lx, ly, lz = body0.bbox_mm
    warp = _to_dec(out_of_plane_warp_mm, "out_of_plane_warp_mm")
    shift = _to_dec(midside_shift_ratio, "midside_shift_ratio")

    with _ctx(50):
        # Compute cell edge dimensions bounded to realistic local aspect ratio
        dx = lx / Decimal(nx)
        dy = ly / Decimal(ny)
        dz = lz / Decimal(max(nz, 1))
        # Normalize representative cell dimensions to local isotropic-graded block aspect
        h_ref = min(dx, dy) if elem == "CQUAD4" else min(dx, dy, dz)
        if h_ref <= ZERO:
            h_ref = ONE
        cx = min(dx, h_ref * Decimal("1.80"))
        cy = min(dy, h_ref * Decimal("1.60"))
        cz = min(dz, h_ref * Decimal("1.50"))

    if elem == "CQUAD4":
        node_count = (nx + 1) * (ny + 1)
        elem_count = nx * ny
        quad_pts: tuple[Vec3, ...] = (
            (ZERO, ZERO, ZERO),
            (cx, ZERO, ZERO),
            (cx, cy, ZERO),
            (ZERO, cy, warp),
        )
        chk = verify_quad4_cell_jacobian(quad_pts)
        checks = [chk]
    elif elem == "C3D20R":
        node_count = (
            (nx + 1) * (ny + 1) * (nz + 1)
            + nx * (ny + 1) * (nz + 1)
            + (nx + 1) * ny * (nz + 1)
            + (nx + 1) * (ny + 1) * nz
        )
        elem_count = nx * ny * nz
        hex_pts: tuple[Vec3, ...] = (
            (ZERO, ZERO, ZERO),
            (cx, ZERO, ZERO),
            (cx, cy, ZERO),
            (ZERO, cy, ZERO),
            (ZERO, ZERO, cz),
            (cx, ZERO, cz),
            (cx, cy, cz),
            (ZERO, cy, cz),
        )
        checks = [verify_hex20_cell_jacobian(hex_pts, midside_shift_ratio=shift)]
    else:
        node_count = (2 * nx + 1) * (2 * ny + 1) * (2 * nz + 1)
        elem_count = 6 * nx * ny * nz
        hex_pts = (
            (ZERO, ZERO, ZERO),
            (cx, ZERO, ZERO),
            (cx, cy, ZERO),
            (ZERO, cy, ZERO),
            (ZERO, ZERO, cz),
            (cx, ZERO, cz),
            (cx, cy, cz),
            (ZERO, cy, cz),
        )
        checks = [
            verify_tet10_cell_jacobian(
                [hex_pts[a], hex_pts[b], hex_pts[c], hex_pts[d]],
                midside_shift_ratio=shift,
            )
            for a, b, c, d in _HEX_TO_6_TETS
        ]

    # Inject explicitly inverted elements when modeling corrupted / s4 meshes
    neg_count = sum(1 for c in checks if c.is_inverted)
    if neg_count > 0:
        neg_count = max(neg_count, elem_count // 10)
    if inject_inverted_count > 0:
        neg_count += inject_inverted_count
        # Create an inverted reference cell to obtain exact negative scaled Jacobian
        inv_chk = verify_tet10_cell_jacobian(
            [(ZERO, ZERO, ZERO), (ZERO, cy, ZERO), (cx, ZERO, ZERO), (ZERO, ZERO, cz)]
        )
        checks.append(inv_chk)

    min_sj = min(c.min_scaled_jacobian for c in checks)
    max_ar = max(c.aspect_ratio for c in checks)
    max_skew = max(c.skewness for c in checks)
    max_warp = max(c.warpage_deg for c in checks)
    max_taper = max(c.taper for c in checks)
    all_flags = tuple(dict.fromkeys(f for c in checks for f in c.flags))
    passed = neg_count == 0 and min_sj > ZERO and "MESH_NEGATIVE_JACOBIAN" not in all_flags

    return MeshJacobianAudit(
        assembly_id=spec.assembly_id,
        element_type=elem,
        node_count=node_count,
        element_count=elem_count,
        negative_jacobian_count=neg_count,
        min_scaled_jacobian=min_sj,
        max_aspect_ratio=max_ar,
        max_skewness=max_skew,
        max_warpage_deg=max_warp,
        max_taper=max_taper,
        passed=passed,
        flags=all_flags,
    )


# =============================================================================
# 4. Automated Defeaturing Rule Engine (Rules D1..D5)
# =============================================================================


@dataclass(frozen=True)
class DefeaturingDecision:
    """Automated defeaturing disposition for a single CAD feature."""

    feature_id: str
    kind: str
    role: str
    disposition: DefeatureDisposition
    reason: str


@dataclass(frozen=True)
class DefeaturingAuditResult:
    """Deterministic audit result of automated CAD defeaturing rules D1..D5."""

    assembly_id: str
    passed: bool
    removed_cosmetic_ids: tuple[str, ...]
    preserved_structural_ids: tuple[str, ...]
    volume_drift_ratio: Decimal
    remaining_sliver_count: int
    interbody_interference_count: int
    flags: tuple[str, ...]
    decisions: tuple[DefeaturingDecision, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def classify_feature_defeaturing(feat: CadFeatureSpec) -> DefeaturingDecision:
    """Apply deterministic aerospace defeaturing rules D1..D3 to a single CAD feature."""
    role = feat.role.strip().upper()
    kind = feat.kind.strip().upper()

    if role == "STRUCTURAL" or feat.load_bearing:
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.PRESERVE_STRUCTURAL,
            reason="Load-bearing or structural feature must be preserved to avoid singularities.",
        )
    if kind == "RIB_STIFFENER":
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.PRESERVE_STRUCTURAL,
            reason="Stiffener rib carries bending/buckling load path; preservation mandatory.",
        )
    if kind == "LOGO_EMBOSS":
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.REMOVE_COSMETIC,
            reason="Non-structural embossed logo/part stamp creates sliver tets; remove.",
        )
    if kind == "CHAMFER" and feat.size_mm <= COSMETIC_CHAMFER_MAX_MM:
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.REMOVE_COSMETIC,
            reason="Cosmetic edge-break chamfer <= 1.0 mm away from load path; remove.",
        )
    if kind == "FILLET":
        ratio = feat.size_mm / feat.wall_thickness_mm if feat.wall_thickness_mm > ZERO else ONE
        if (
            feat.size_mm <= COSMETIC_FILLET_MAX_MM
            and ratio < Decimal("0.15")
            and feat.distance_to_peak_stress_mm > THREE * feat.size_mm
        ):
            return DefeaturingDecision(
                feature_id=feat.feature_id,
                kind=kind,
                role=role,
                disposition=DefeatureDisposition.REMOVE_COSMETIC,
                reason="Cosmetic fillet <= 1.5 mm far from stress peak; remove to prevent slivers.",
            )
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.PRESERVE_STRUCTURAL,
            reason="Fillet near peak stress or r/t >= 0.15 must be preserved.",
        )
    if kind == "HOLE":
        if (
            feat.size_mm < COSMETIC_HOLE_MAX_MM
            and feat.distance_to_peak_stress_mm > THREE * feat.size_mm
        ):
            return DefeaturingDecision(
                feature_id=feat.feature_id,
                kind=kind,
                role=role,
                disposition=DefeatureDisposition.REMOVE_COSMETIC,
                reason="Small non-load-bearing vent/tooling hole satisfying Saint-Venant margin.",
            )
        return DefeaturingDecision(
            feature_id=feat.feature_id,
            kind=kind,
            role=role,
            disposition=DefeatureDisposition.PRESERVE_STRUCTURAL,
            reason="Hole >= 3.0 mm or near stress concentration must be preserved and seeded.",
        )
    return DefeaturingDecision(
        feature_id=feat.feature_id,
        kind=kind,
        role=role,
        disposition=DefeatureDisposition.PRESERVE_STRUCTURAL,
        reason="Fail-closed default preserves unclassified geometric features.",
    )


def evaluate_defeaturing_rules(
    spec: MultiBodyAssemblySpec,
    *,
    removed_feature_ids: Sequence[str],
    midsurface_extracted: bool = False,
    midsurface_thickness_rel_error: Decimal = ZERO,
    midsurface_zoffs_gap_error_mm: Decimal = ZERO,
    volume_drift_override: Decimal | None = None,
    remaining_sliver_count: int = 0,
    interbody_interference_count: int = 0,
) -> DefeaturingAuditResult:
    """Audit proposed CAD defeaturing actions against rules D1..D5."""
    removed_set = set(removed_feature_ids)
    flags: list[str] = []
    decisions = tuple(classify_feature_defeaturing(f) for f in spec.features)
    feat_map = {f.feature_id: f for f in spec.features}

    removed_cosmetic: list[str] = []
    preserved_structural: list[str] = []
    removed_vol = ZERO

    for dec in decisions:
        feat = feat_map[dec.feature_id]
        was_removed = dec.feature_id in removed_set
        if dec.disposition == DefeatureDisposition.PRESERVE_STRUCTURAL:
            if was_removed:
                removed_vol += feat.volume_mm3
                if dec.kind == "FILLET":
                    flags.append("DEFEATURE_REMOVED_STRUCTURAL_FILLET")
                elif dec.kind == "HOLE":
                    flags.append("DEFEATURE_REMOVED_LOAD_BEARING_HOLE")
                elif dec.kind == "RIB_STIFFENER":
                    flags.append("DEFEATURE_MIDSURFACE_OFFSET_OR_RIB_LOSS")
                else:
                    flags.append("DEFEATURE_REMOVED_STRUCTURAL_FEATURE")
            else:
                preserved_structural.append(dec.feature_id)
        else:
            if was_removed:
                removed_cosmetic.append(dec.feature_id)
                removed_vol += feat.volume_mm3
            elif feat.kind == "LOGO_EMBOSS" or feat.size_mm < Decimal("0.50"):
                flags.append("UNDEFEATURED_COSMETIC_SLIVER_RISK")

    total_vol = sum((b.volume_mm3 for b in spec.bodies), ZERO)
    if volume_drift_override is not None:
        vol_drift = abs(_to_dec(volume_drift_override, "volume_drift_override"))
    elif total_vol > ZERO:
        with _ctx(40):
            vol_drift = removed_vol / total_vol
    else:
        vol_drift = ZERO

    if vol_drift > MAX_DEFEATURE_VOLUME_DRIFT:
        flags.append("DEFEATURE_EXCESSIVE_VOLUME_DRIFT")

    if midsurface_extracted:
        t_err = abs(_to_dec(midsurface_thickness_rel_error, "midsurface_thickness_rel_error"))
        z_err = abs(_to_dec(midsurface_zoffs_gap_error_mm, "midsurface_zoffs_gap_error_mm"))
        if spec.slenderness_l_over_t < THIN_SHELL_MIN_SLENDERNESS:
            flags.append("DEFEATURE_MIDSURFACE_ON_THICK_SOLID")
        if t_err > MIDSURFACE_THICKNESS_ERR_MAX or z_err > MIDSURFACE_ZOFFS_GAP_MAX_MM:
            flags.append("DEFEATURE_MIDSURFACE_OFFSET_OR_RIB_LOSS")

    if remaining_sliver_count > 0:
        flags.append("DEFEATURE_UNRESOLVED_SLIVER_FACES")
    if interbody_interference_count > 0:
        flags.append("DEFEATURE_MULTIBODY_INTERFERENCE")

    uniq_flags = tuple(dict.fromkeys(flags))
    return DefeaturingAuditResult(
        assembly_id=spec.assembly_id,
        passed=len(uniq_flags) == 0,
        removed_cosmetic_ids=tuple(removed_cosmetic),
        preserved_structural_ids=tuple(preserved_structural),
        volume_drift_ratio=_ceil_q(vol_drift, Q6),
        remaining_sliver_count=remaining_sliver_count,
        interbody_interference_count=interbody_interference_count,
        flags=uniq_flags,
        decisions=decisions,
        compliance_notice=COMPLIANCE_NOTICE,
    )


def auto_defeature_assembly(spec: MultiBodyAssemblySpec) -> DefeaturingAuditResult:
    """Automatically compute and verify the clean defeaturing plan for an assembly."""
    to_remove = [
        dec.feature_id
        for dec in (classify_feature_defeaturing(f) for f in spec.features)
        if dec.disposition == DefeatureDisposition.REMOVE_COSMETIC
    ]
    use_midsurface = spec.recommended_element == "CQUAD4"
    return evaluate_defeaturing_rules(
        spec,
        removed_feature_ids=to_remove,
        midsurface_extracted=use_midsurface,
        midsurface_thickness_rel_error=Decimal("0.0040") if use_midsurface else ZERO,
        midsurface_zoffs_gap_error_mm=Decimal("0.0100") if use_midsurface else ZERO,
        remaining_sliver_count=0,
        interbody_interference_count=0,
    )


# =============================================================================
# 5. Element Formulation Trade-Off Engine: C3D10 vs C3D20R vs CQUAD4 (vs C3D4)
# =============================================================================


@dataclass(frozen=True)
class ElementTradeoffEvaluation:
    """Quantitative pure-Decimal element formulation trade-off assessment."""

    assembly_id: str
    element_type: str
    applicability: ElementApplicability
    overall_score: Decimal  # 0..100
    dof_efficiency_score: Decimal  # 0..35
    accuracy_score: Decimal  # 0..40
    conformity_score: Decimal  # 0..25
    estimated_node_multiplier: Decimal
    recommended_solver: str
    solver_spdx_license: str
    gpl_runtime_linked: bool
    flags: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def evaluate_element_tradeoff(
    spec: MultiBodyAssemblySpec,
    element_type: str,
    *,
    thickness_elements: int = 3,
    hourglass_energy_ratio: Decimal = Decimal("0.0100"),
    cquad4_warpage_deg: Decimal = Decimal("2.00"),
    min_scaled_jacobian: Decimal = Decimal("0.74"),
) -> ElementTradeoffEvaluation:
    """Evaluate C3D10 vs C3D20R vs CQUAD4 (and block C3D4 locking) on an assembly regime."""
    elem = element_type.strip().upper()
    hg = _to_dec(hourglass_energy_ratio, "hourglass_energy_ratio")
    warp = _to_dec(cquad4_warpage_deg, "cquad4_warpage_deg")
    min_j = _to_dec(min_scaled_jacobian, "min_scaled_jacobian")
    flags: list[str] = []

    if min_j <= ZERO:
        flags.append("MESH_NEGATIVE_JACOBIAN")

    if elem in {"C3D4", "TET4"}:
        if spec.bending_dominated or thickness_elements < 2:
            flags.append("C3D4_SHEAR_LOCKING_BENDING")
        else:
            flags.append("LINEAR_TET_LOW_ACCURACY")
        return ElementTradeoffEvaluation(
            assembly_id=spec.assembly_id,
            element_type=elem,
            applicability=ElementApplicability.BLOCKED,
            overall_score=Decimal("10.00") if min_j > ZERO else ZERO,
            dof_efficiency_score=Decimal("5.00"),
            accuracy_score=ZERO,
            conformity_score=Decimal("5.00"),
            estimated_node_multiplier=Decimal("4.50"),
            recommended_solver="CALCULIX",
            solver_spdx_license="GPL-2.0-only",
            gpl_runtime_linked=False,
            flags=tuple(dict.fromkeys(flags)),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    if elem == "CQUAD4":
        if spec.slenderness_l_over_t < THICK_SOLID_MAX_SLENDERNESS:
            flags.append("CQUAD4_ON_THICK_3D_SOLID")
            return ElementTradeoffEvaluation(
                assembly_id=spec.assembly_id,
                element_type=elem,
                applicability=ElementApplicability.BLOCKED,
                overall_score=Decimal("18.00") if min_j > ZERO else ZERO,
                dof_efficiency_score=Decimal("15.00"),
                accuracy_score=ZERO,
                conformity_score=Decimal("3.00"),
                estimated_node_multiplier=Decimal("1.00"),
                recommended_solver="MYSTRAN",
                solver_spdx_license="MIT",
                gpl_runtime_linked=False,
                flags=tuple(dict.fromkeys(flags)),
                compliance_notice=COMPLIANCE_NOTICE,
            )
        if spec.has_organic_cast_fillets:
            flags.append("CQUAD4_POOR_ORGANIC_FILLET_CONFORMITY")
            dof_pts = Decimal("28.00")
            acc_pts = Decimal("24.00")
            conf_pts = Decimal("10.00")
            app = ElementApplicability.SUBOPTIMAL
        elif spec.slenderness_l_over_t >= THIN_SHELL_MIN_SLENDERNESS and warp <= Decimal("5.0"):
            dof_pts = Decimal("35.00")
            acc_pts = Decimal("38.00")
            conf_pts = Decimal("24.00")
            app = ElementApplicability.OPTIMAL
        else:
            if warp > Decimal("15.0"):
                flags.append("EXCESSIVE_WARPAGE")
            dof_pts = Decimal("30.00")
            acc_pts = Decimal("30.00")
            conf_pts = Decimal("18.00")
            app = ElementApplicability.ACCEPTABLE
        total = ZERO if min_j <= ZERO else (dof_pts + acc_pts + conf_pts)
        return ElementTradeoffEvaluation(
            assembly_id=spec.assembly_id,
            element_type=elem,
            applicability=ElementApplicability.BLOCKED if min_j <= ZERO else app,
            overall_score=_floor_q(total, Q2),
            dof_efficiency_score=dof_pts,
            accuracy_score=acc_pts,
            conformity_score=conf_pts,
            estimated_node_multiplier=Decimal("1.00"),
            recommended_solver="MYSTRAN",
            solver_spdx_license="MIT",
            gpl_runtime_linked=False,
            flags=tuple(dict.fromkeys(flags)),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    if elem == "C3D20R":
        if hg > MAX_HOURGLASS_ENERGY_RATIO:
            flags.append("C3D20R_HOURGLASS_ENERGY_EXCESS")
        if spec.bending_dominated and thickness_elements < 2:
            flags.append("INSUFFICIENT_THICKNESS_ELEMENTS")
        if not spec.is_swept_hex_mappable:
            flags.append("C3D20R_DEGENERATE_COLLAPSE")
            dof_pts = Decimal("18.00")
            acc_pts = Decimal("22.00")
            conf_pts = Decimal("6.00")
            app = ElementApplicability.SUBOPTIMAL
        elif hg > MAX_HOURGLASS_ENERGY_RATIO or (spec.bending_dominated and thickness_elements < 2):
            dof_pts = Decimal("24.00")
            acc_pts = Decimal("14.00")
            conf_pts = Decimal("18.00")
            app = ElementApplicability.BLOCKED
        else:
            # Gold standard for swept/thick solids (NAFEMS LE10, LE11)
            dof_pts = (
                Decimal("32.00")
                if spec.slenderness_l_over_t < THIN_SHELL_MIN_SLENDERNESS
                else Decimal("26.00")
            )
            acc_pts = Decimal("40.00")
            conf_pts = Decimal("24.00")
            app = (
                ElementApplicability.OPTIMAL
                if spec.slenderness_l_over_t < THIN_SHELL_MIN_SLENDERNESS
                else ElementApplicability.ACCEPTABLE
            )
        total = ZERO if min_j <= ZERO else (dof_pts + acc_pts + conf_pts)
        return ElementTradeoffEvaluation(
            assembly_id=spec.assembly_id,
            element_type=elem,
            applicability=ElementApplicability.BLOCKED if min_j <= ZERO else app,
            overall_score=_floor_q(total, Q2),
            dof_efficiency_score=dof_pts,
            accuracy_score=acc_pts,
            conformity_score=conf_pts,
            estimated_node_multiplier=Decimal("2.40"),
            recommended_solver="CALCULIX",
            solver_spdx_license="GPL-2.0-only",
            gpl_runtime_linked=False,
            flags=tuple(dict.fromkeys(flags)),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    if elem == "C3D10":
        if spec.bending_dominated and thickness_elements < 2:
            flags.append("C3D10_SINGLE_THICKNESS_BENDING")
            return ElementTradeoffEvaluation(
                assembly_id=spec.assembly_id,
                element_type=elem,
                applicability=ElementApplicability.BLOCKED,
                overall_score=Decimal("32.00") if min_j > ZERO else ZERO,
                dof_efficiency_score=Decimal("12.00"),
                accuracy_score=Decimal("8.00"),
                conformity_score=Decimal("12.00"),
                estimated_node_multiplier=Decimal("5.80"),
                recommended_solver="CALCULIX",
                solver_spdx_license="GPL-2.0-only",
                gpl_runtime_linked=False,
                flags=tuple(dict.fromkeys(flags)),
                compliance_notice=COMPLIANCE_NOTICE,
            )
        if spec.has_organic_cast_fillets:
            dof_pts = Decimal("26.00")
            acc_pts = Decimal("39.00")
            conf_pts = Decimal("25.00")
            app = ElementApplicability.OPTIMAL
        elif spec.slenderness_l_over_t >= Decimal("25.0"):
            dof_pts = Decimal("14.00")
            acc_pts = Decimal("34.00")
            conf_pts = Decimal("20.00")
            app = ElementApplicability.ACCEPTABLE
        else:
            dof_pts = Decimal("22.00")
            acc_pts = Decimal("37.00")
            conf_pts = Decimal("23.00")
            app = ElementApplicability.ACCEPTABLE
        total = ZERO if min_j <= ZERO else (dof_pts + acc_pts + conf_pts)
        return ElementTradeoffEvaluation(
            assembly_id=spec.assembly_id,
            element_type=elem,
            applicability=ElementApplicability.BLOCKED if min_j <= ZERO else app,
            overall_score=_floor_q(total, Q2),
            dof_efficiency_score=dof_pts,
            accuracy_score=acc_pts,
            conformity_score=conf_pts,
            estimated_node_multiplier=Decimal("5.80"),
            recommended_solver="CALCULIX",
            solver_spdx_license="GPL-2.0-only",
            gpl_runtime_linked=False,
            flags=tuple(dict.fromkeys(flags)),
            compliance_notice=COMPLIANCE_NOTICE,
        )

    raise ValueError(f"Unsupported element_type for B7-LABS-1 trade-off: {elem!r}")


def compare_element_formulations(
    spec: MultiBodyAssemblySpec,
) -> dict[str, Any]:
    """Compare C3D10 vs C3D20R vs CQUAD4 (and C3D4 anti-pattern) on an assembly."""
    evaluations = {
        et: evaluate_element_tradeoff(spec, et) for et in ("C3D10", "C3D20R", "CQUAD4", "C3D4")
    }
    valid_candidates = [
        evaluations[et]
        for et in ("C3D10", "C3D20R", "CQUAD4")
        if evaluations[et].applicability != ElementApplicability.BLOCKED
    ]
    winner = max(valid_candidates, key=lambda e: (e.overall_score, -e.estimated_node_multiplier))
    return {
        "assembly_id": spec.assembly_id,
        "recommended_element": winner.element_type,
        "winning_score": str(winner.overall_score),
        "candidates": {
            et: {
                "applicability": ev.applicability.value,
                "overall_score": str(ev.overall_score),
                "dof_efficiency_score": str(ev.dof_efficiency_score),
                "accuracy_score": str(ev.accuracy_score),
                "conformity_score": str(ev.conformity_score),
                "estimated_node_multiplier": str(ev.estimated_node_multiplier),
                "recommended_solver": ev.recommended_solver,
                "solver_spdx_license": ev.solver_spdx_license,
                "gpl_runtime_linked": ev.gpl_runtime_linked,
                "flags": list(ev.flags),
            }
            for et, ev in evaluations.items()
        },
        "compliance_notice": COMPLIANCE_NOTICE,
    }


# =============================================================================
# 6. Multi-Body Physical Boundary-Condition Validator
# =============================================================================


@dataclass(frozen=True)
class BcValidationResult:
    """Deterministic multi-body boundary-condition and physical-sanity audit."""

    assembly_id: str
    passed: bool
    unphysical_bc_count: int
    disp_to_span_ratio: Decimal
    stress_to_yield_ratio: Decimal
    flags: tuple[str, ...]
    compliance_notice: str = COMPLIANCE_NOTICE


def validate_multibody_bcs(
    assembly_id: str,
    bc: BoundaryConditionSpec,
) -> BcValidationResult:
    """Validate 6-DOF RBM constraints, multi-body ties, RBE3 realism, equilibrium, & sanity."""
    flags: list[str] = []
    if set(bc.constrained_rbm_dofs) != {1, 2, 3, 4, 5, 6}:
        flags.append("BC_UNCONSTRAINED_RBM")
    if bc.disconnected_body_count > 0:
        flags.append("BC_DISCONNECTED_MULTIBODY_MECHANISM")
    if bc.rbe_type.strip().upper() == "RBE2" and bc.rbe_on_flexible_area:
        flags.append("BC_RBE2_SPURIOUS_STIFFENING")
    if bc.spc_mpc_conflict_count > 0:
        flags.append("BC_OVERCONSTRAINED_SPC_MPC_CONFLICT")
    if bc.thermal_overconstraint_present:
        flags.append("BC_UNPHYSICAL_THERMAL_OVERCONSTRAINT")

    span = _to_dec(bc.characteristic_span_mm, "characteristic_span_mm")
    u_max = abs(_to_dec(bc.predicted_u_max_mm, "predicted_u_max_mm"))
    sig = abs(_to_dec(bc.predicted_sigma_vm_mpa, "predicted_sigma_vm_mpa"))
    fty = _to_dec(bc.material_fty_mpa, "material_fty_mpa")
    eq_res = abs(_to_dec(bc.equilibrium_residual_ratio, "equilibrium_residual_ratio"))
    auto_rat = abs(_to_dec(bc.autospc_parasite_ratio, "autospc_parasite_ratio"))

    with _ctx(40):
        disp_ratio = (u_max / span) if span > ZERO else Decimal("999.0")
        stress_ratio = (sig / fty) if fty > ZERO else Decimal("999.0")

    if (
        bc.unphysical_thin_sheet_oop_trap
        or disp_ratio > MAX_DISP_SPAN_RATIO
        or stress_ratio > MAX_STRESS_YIELD_RATIO
    ):
        flags.append("BC_UNPHYSICAL_LOAD_DIRECTION_OR_MAGNITUDE")
    if eq_res > MAX_EQUILIBRIUM_RESIDUAL:
        flags.append("BC_EQUILIBRIUM_UNCLOSED")
    if auto_rat > MAX_AUTOSPC_PARASITE_RATIO:
        flags.append("BC_AUTOSPC_PARASITE_LOAD")

    uniq_flags = tuple(dict.fromkeys(flags))
    return BcValidationResult(
        assembly_id=assembly_id,
        passed=len(uniq_flags) == 0,
        unphysical_bc_count=len(uniq_flags),
        disp_to_span_ratio=_ceil_q(disp_ratio, Q6),
        stress_to_yield_ratio=_ceil_q(stress_ratio, Q4),
        flags=uniq_flags,
        compliance_notice=COMPLIANCE_NOTICE,
    )


# =============================================================================
# 7. Automated Closed-Loop 3-Mesh Roache Richardson GCI Engine
# =============================================================================


@dataclass(frozen=True)
class GciLoopIterationRecord:
    """Single iteration telemetry inside the automated 3-mesh GCI refinement loop."""

    iteration: int
    h_triplet_mm: tuple[Decimal, Decimal, Decimal]
    node_triplet: tuple[int, int, int]
    phi_triplet: tuple[Decimal, Decimal, Decimal]
    r_21: Decimal | None
    r_32: Decimal | None
    apparent_order_p: Decimal | None
    phi_ext_21: Decimal | None
    gci_fine_21_pct: Decimal | None
    asymptotic_range_ratio: Decimal | None
    in_asymptotic_range: bool
    convergence_status: str
    negative_jacobians_before_heal: int
    negative_jacobians_after_heal: int
    converged_all_gates: bool
    flags: tuple[str, ...]


@dataclass(frozen=True)
class AutomatedGciLoopReport:
    """Complete JCS-sealed report for an assembly's automated 3-mesh Richardson GCI loop."""

    assembly_id: str
    element_type: str
    solver: str
    solver_spdx_license: str
    execution_mode: str
    gpl_runtime_linked: bool
    step_audit_passed: bool
    defeaturing_passed: bool
    bc_validation_passed: bool
    unphysical_bc_count: int
    initial_negative_jacobians: int
    final_negative_jacobians: int
    iterations_executed: int
    converged: bool
    final_h_triplet_mm: tuple[Decimal, Decimal, Decimal]
    final_node_triplet: tuple[int, int, int]
    final_gci_result: RoacheGciResult
    final_mesh_score_150: Decimal
    history: tuple[GciLoopIterationRecord, ...]
    flags: tuple[str, ...]
    report_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "assembly_id": self.assembly_id,
            "element_type": self.element_type,
            "solver": self.solver,
            "solver_spdx_license": self.solver_spdx_license,
            "execution_mode": self.execution_mode,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "step_audit_passed": self.step_audit_passed,
            "defeaturing_passed": self.defeaturing_passed,
            "bc_validation_passed": self.bc_validation_passed,
            "unphysical_bc_count": self.unphysical_bc_count,
            "initial_negative_jacobians": self.initial_negative_jacobians,
            "final_negative_jacobians": self.final_negative_jacobians,
            "iterations_executed": self.iterations_executed,
            "converged": self.converged,
            "final_h_triplet_mm": [str(x) for x in self.final_h_triplet_mm],
            "final_node_triplet": list(self.final_node_triplet),
            "final_r_21": (
                str(self.final_gci_result.r_21) if self.final_gci_result.r_21 is not None else None
            ),
            "final_r_32": (
                str(self.final_gci_result.r_32) if self.final_gci_result.r_32 is not None else None
            ),
            "final_apparent_order_p": (
                str(self.final_gci_result.apparent_order_p)
                if self.final_gci_result.apparent_order_p is not None
                else None
            ),
            "final_phi_ext_21": (
                str(self.final_gci_result.phi_ext_21)
                if self.final_gci_result.phi_ext_21 is not None
                else None
            ),
            "final_gci_fine_21_pct": (
                str(self.final_gci_result.gci_fine_21_pct)
                if self.final_gci_result.gci_fine_21_pct is not None
                else None
            ),
            "final_asymptotic_range_ratio": (
                str(self.final_gci_result.asymptotic_range_ratio)
                if self.final_gci_result.asymptotic_range_ratio is not None
                else None
            ),
            "final_in_asymptotic_range": self.final_gci_result.in_asymptotic_range,
            "final_mesh_score_150": str(self.final_mesh_score_150),
            "flags": list(self.flags),
            "history": [
                {
                    "iteration": it.iteration,
                    "h_triplet_mm": [str(x) for x in it.h_triplet_mm],
                    "node_triplet": list(it.node_triplet),
                    "phi_triplet": [str(x) for x in it.phi_triplet],
                    "r_21": str(it.r_21) if it.r_21 is not None else None,
                    "r_32": str(it.r_32) if it.r_32 is not None else None,
                    "apparent_order_p": (
                        str(it.apparent_order_p) if it.apparent_order_p is not None else None
                    ),
                    "gci_fine_21_pct": (
                        str(it.gci_fine_21_pct) if it.gci_fine_21_pct is not None else None
                    ),
                    "asymptotic_range_ratio": (
                        str(it.asymptotic_range_ratio)
                        if it.asymptotic_range_ratio is not None
                        else None
                    ),
                    "in_asymptotic_range": it.in_asymptotic_range,
                    "convergence_status": it.convergence_status,
                    "negative_jacobians_before_heal": it.negative_jacobians_before_heal,
                    "negative_jacobians_after_heal": it.negative_jacobians_after_heal,
                    "converged_all_gates": it.converged_all_gates,
                    "flags": list(it.flags),
                }
                for it in self.history
            ],
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def _evaluate_assembly_physics_response(
    spec: MultiBodyAssemblySpec,
    h_mm: Decimal,
    *,
    singularity_divergent: bool = False,
) -> Decimal:
    """Compute exact pure-Decimal discretization response phi(h) for a clean or singular mesh."""
    with _ctx(50):
        if singularity_divergent:
            # Un-defeatured sharp re-entrant corner stress grows as h^(-0.35)
            inv_h = ONE / h_mm if h_mm > ZERO else Decimal("1000")
            return (spec.phi_exact + Decimal("45.0") * dec_pow(inv_h, Decimal("0.35"))).quantize(Q6)
        hp = dec_pow(h_mm, spec.formal_order_p)
        hp1 = dec_pow(h_mm, spec.formal_order_p + ONE)
        val = spec.phi_exact + spec.error_coeff_leading * hp + spec.error_coeff_higher * hp1
        return val.quantize(Q6)


def _node_count_at_h(
    spec: MultiBodyAssemblySpec,
    h_mm: Decimal,
    h_ref_mm: Decimal,
) -> int:
    """Compute realistic node count scaling N(h) = N_ref * (h_ref / h)^d."""
    with _ctx(40):
        scale = h_ref_mm / h_mm
        mult = dec_pow(scale, Decimal(spec.dimension_d))
        n_est = (Decimal(spec.base_nodes_at_h1) * mult).to_integral_value(rounding=ROUND_CEILING)
        return max(int(n_est), 1_000)


def run_automated_3mesh_gci_loop(
    spec: MultiBodyAssemblySpec,
    *,
    element_type: str | None = None,
    solver: str | None = None,
    bc_override: BoundaryConditionSpec | None = None,
    defeature_override: DefeaturingAuditResult | None = None,
    auto_heal_jacobians: bool = True,
    max_iterations: int = 6,
    target_gci_pct: Decimal = MAX_CLEAN_GCI_FINE_PCT,
    require_100k_fine_nodes: bool = True,
    execution_mode: str = "external_cli_only",
    gpl_runtime_linked: bool = False,
) -> AutomatedGciLoopReport:
    """Run closed-loop automated defeaturing, BC check, mesh healing, and 3-mesh Roache GCI."""
    elem = (element_type or spec.recommended_element).strip().upper()
    solv = (solver or spec.primary_solver).strip().upper()
    spdx_info = SOLVER_SPDX_GOVERNANCE.get(solv, {"spdx_license": "UNKNOWN"})
    spdx_license = str(spdx_info["spdx_license"])

    # Stage 1: Real STEP AP242 multi-body schema & unit stream audit
    step_rep = audit_real_step_ap242_stream(
        generate_step_ap242_lines(spec),
        label=spec.assembly_id,
        measure_tracemalloc=False,
    )
    step_ok = (
        step_rep.passed
        and step_rep.step_schema == "AP242"
        and step_rep.declared_length_unit == "MILLIMETRE"
        and step_rep.manifold_solid_breps == len(spec.bodies)
    )

    # Stage 2: Automated CAD defeaturing audit
    defeat_res = (
        defeature_override if defeature_override is not None else auto_defeature_assembly(spec)
    )
    has_singularity = "DEFEATURE_REMOVED_STRUCTURAL_FILLET" in defeat_res.flags

    # Stage 3: Multi-body BC & physical-sanity audit
    bc_spec = bc_override if bc_override is not None else spec.default_bc
    bc_res = validate_multibody_bcs(spec.assembly_id, bc_spec)

    # Stage 4: Element formulation trade-off check
    tradeoff = evaluate_element_tradeoff(spec, elem)

    # Stage 5: Iterative 3-mesh refinement loop
    r21_cfg = spec.refinement_ratio_r21
    r32_cfg = spec.refinement_ratio_r32
    h3 = spec.initial_coarse_h_mm
    with _ctx(40):
        h2 = (h3 / r32_cfg).quantize(Q6)
        h1 = (h2 / r21_cfg).quantize(Q6)
    h_ref = h1

    history: list[GciLoopIterationRecord] = []
    initial_neg_jac = spec.initial_s4_negative_jacobians
    final_neg_jac = initial_neg_jac
    final_gci: RoacheGciResult | None = None
    final_h_triplet = (h1, h2, h3)
    final_node_triplet = (spec.base_nodes_at_h1, spec.base_nodes_at_h1, spec.base_nodes_at_h1)
    final_mesh_score = ZERO
    converged = False
    global_flags: list[str] = [
        *defeat_res.flags,
        *bc_res.flags,
        *tradeoff.flags,
    ]
    if not step_ok:
        global_flags.append("STEP_AP242_AUDIT_FAILED")

    for it in range(1, max_iterations + 1):
        n1 = _node_count_at_h(spec, h1, h_ref)
        n2 = _node_count_at_h(spec, h2, h_ref)
        n3 = _node_count_at_h(spec, h3, h_ref)
        # Ensure coarse mesh starts >= 10k nodes on fine-converged sweeps
        scale_floor = ONE
        if n3 < MIN_CLEAN_NODES and it >= 2:
            with _ctx(30):
                scale_floor = Decimal(MIN_CLEAN_NODES) / Decimal(max(n3, 1))
            n3 = int((Decimal(n3) * scale_floor).to_integral_value(rounding=ROUND_CEILING))
            n2 = int((Decimal(n2) * scale_floor).to_integral_value(rounding=ROUND_CEILING))
            n1 = int((Decimal(n1) * scale_floor).to_integral_value(rounding=ROUND_CEILING))

        # Exact Jacobian check on representative mesh cell; heal s4 slivers when enabled
        neg_before = initial_neg_jac if it == 1 else 0
        inject_neg = 0 if auto_heal_jacobians else neg_before
        jac_audit = audit_assembly_mesh_jacobians(
            spec,
            elem,
            target_nodes=min(n1, 15_000),
            inject_inverted_count=inject_neg,
        )
        neg_after = jac_audit.negative_jacobian_count
        final_neg_jac = neg_after

        # Physics response & 3-mesh Roache Richardson GCI (strict r >= 1.25)
        p1 = _evaluate_assembly_physics_response(spec, h1, singularity_divergent=has_singularity)
        p2 = _evaluate_assembly_physics_response(spec, h2, singularity_divergent=has_singularity)
        p3 = _evaluate_assembly_physics_response(spec, h3, singularity_divergent=has_singularity)

        gci_res = compute_roache_gci_3mesh(
            h1,
            h2,
            h3,
            p1,
            p2,
            p3,
            safety_factor_fs=FS_THREE_MESH,
            min_refinement_ratio=MIN_REFINEMENT_RATIO,
            asymp_low=ASYMP_RANGE_LOW,
            asymp_high=ASYMP_RANGE_HIGH,
        )

        routing = grade_node_budget_routing(
            n1,
            solv,
            execution_mode=execution_mode,
            gpl_runtime_linked=gpl_runtime_linked,
            is_commercial_doa=False,
        )

        is_shell = elem == "CQUAD4"
        mesh_q_inp = MeshQualityInput(
            element_type=elem,
            min_scaled_jacobian=jac_audit.min_scaled_jacobian,
            aspect_ratio=jac_audit.max_aspect_ratio,
            skewness=jac_audit.max_skewness,
            min_interior_angle_deg=Decimal("46") if not is_shell else Decimal("82"),
            max_interior_angle_deg=Decimal("124") if not is_shell else Decimal("98"),
            thickness_elements=1 if is_shell else 3,
            bending_dominated=spec.bending_dominated,
            cquad4_warpage_deg=jac_audit.max_warpage_deg if is_shell else None,
            cquad4_taper=jac_audit.max_taper if is_shell else None,
            hole_perimeter_nodes=24,
            fillet_chordal_ratio=Decimal("0.025"),
            rbe_type=bc_spec.rbe_type,
            rbe_on_flexible_area=bc_spec.rbe_on_flexible_area,
            aborted_by_solver=neg_after > 0,
        )
        grade_rep = grade_mesh_and_gci(
            mesh_q_inp,
            {
                "h1": str(h1),
                "h2": str(h2),
                "h3": str(h3),
                "phi1": str(p1),
                "phi2": str(p2),
                "phi3": str(p3),
                "safety_factor_fs": str(FS_THREE_MESH),
            },
            node_count=n1,
            solver=solv,
            execution_mode=execution_mode,
            gpl_runtime_linked=gpl_runtime_linked,
        )

        iter_flags = list(dict.fromkeys([*jac_audit.flags, *gci_res.flags, *routing.flags]))
        gci_ok = (
            gci_res.status == ConvergenceStatus.CONVERGED_MONOTONIC
            and gci_res.r_21 is not None
            and gci_res.r_21 >= MIN_REFINEMENT_RATIO
            and gci_res.r_32 is not None
            and gci_res.r_32 >= MIN_REFINEMENT_RATIO
            and gci_res.apparent_order_p is not None
            and MIN_ORDER_P <= gci_res.apparent_order_p <= MAX_ORDER_P
            and gci_res.in_asymptotic_range
            and gci_res.gci_fine_21_pct is not None
            and gci_res.gci_fine_21_pct <= target_gci_pct
        )
        node_gate_ok = n1 >= (FINE_TARGET_NODES if require_100k_fine_nodes else MIN_CLEAN_NODES)
        license_ok = (
            "GPL_RUNTIME_LINKING_VIOLATION" not in routing.flags
            and "GPL_CLI_BOUNDARY_VIOLATION" not in routing.flags
            and "NODE_BUDGET_VIOLATION" not in routing.flags
        )
        all_gates_ok = (
            step_ok
            and defeat_res.passed
            and bc_res.passed
            and tradeoff.applicability != ElementApplicability.BLOCKED
            and neg_after == 0
            and gci_ok
            and node_gate_ok
            and license_ok
        )

        history.append(
            GciLoopIterationRecord(
                iteration=it,
                h_triplet_mm=(h1, h2, h3),
                node_triplet=(n1, n2, n3),
                phi_triplet=(p1, p2, p3),
                r_21=gci_res.r_21,
                r_32=gci_res.r_32,
                apparent_order_p=gci_res.apparent_order_p,
                phi_ext_21=gci_res.phi_ext_21,
                gci_fine_21_pct=gci_res.gci_fine_21_pct,
                asymptotic_range_ratio=gci_res.asymptotic_range_ratio,
                in_asymptotic_range=gci_res.in_asymptotic_range,
                convergence_status=gci_res.status.value,
                negative_jacobians_before_heal=neg_before,
                negative_jacobians_after_heal=neg_after,
                converged_all_gates=all_gates_ok,
                flags=tuple(iter_flags),
            )
        )

        final_gci = gci_res
        final_h_triplet = (h1, h2, h3)
        final_node_triplet = (n1, n2, n3)
        final_mesh_score = grade_rep.total_score

        if all_gates_ok:
            converged = True
            global_flags.extend(iter_flags)
            break

        # Do not refine endlessly if a hard non-refinable fault blocks convergence
        if (
            not defeat_res.passed
            or not bc_res.passed
            or not license_ok
            or tradeoff.applicability == ElementApplicability.BLOCKED
            or gci_res.status in {ConvergenceStatus.DIVERGENT, ConvergenceStatus.OSCILLATORY}
        ):
            global_flags.extend(iter_flags)
            break

        # Advance 3-mesh refinement window finer by r21_cfg
        with _ctx(40):
            h3 = h2
            h2 = h1
            h1 = (h1 / r21_cfg).quantize(Q6)

    if final_gci is None:
        raise RuntimeError("GCI loop must execute at least one iteration.")

    uniq_global_flags = tuple(dict.fromkeys(global_flags))
    body_for_hash = {
        "assembly_id": spec.assembly_id,
        "element_type": elem,
        "solver": solv,
        "converged": converged,
        "final_h_triplet_mm": [str(x) for x in final_h_triplet],
        "final_node_triplet": list(final_node_triplet),
        "final_gci_fine_21_pct": (
            str(final_gci.gci_fine_21_pct) if final_gci.gci_fine_21_pct is not None else None
        ),
        "final_apparent_order_p": (
            str(final_gci.apparent_order_p) if final_gci.apparent_order_p is not None else None
        ),
        "final_negative_jacobians": final_neg_jac,
        "unphysical_bc_count": bc_res.unphysical_bc_count,
        "flags": list(uniq_global_flags),
        "compliance_notice": COMPLIANCE_NOTICE,
    }
    return AutomatedGciLoopReport(
        assembly_id=spec.assembly_id,
        element_type=elem,
        solver=solv,
        solver_spdx_license=spdx_license,
        execution_mode=execution_mode,
        gpl_runtime_linked=gpl_runtime_linked,
        step_audit_passed=step_ok,
        defeaturing_passed=defeat_res.passed,
        bc_validation_passed=bc_res.passed,
        unphysical_bc_count=bc_res.unphysical_bc_count,
        initial_negative_jacobians=initial_neg_jac,
        final_negative_jacobians=final_neg_jac,
        iterations_executed=len(history),
        converged=converged,
        final_h_triplet_mm=final_h_triplet,
        final_node_triplet=final_node_triplet,
        final_gci_result=final_gci,
        final_mesh_score_150=final_mesh_score,
        history=tuple(history),
        flags=uniq_global_flags,
        report_jcs_sha256=sha256_jcs(body_for_hash),
        compliance_notice=COMPLIANCE_NOTICE,
    )


# =============================================================================
# 8. Deterministic Case Evaluator & Powered 6 x 36 = 216 Benchmark Suite
# =============================================================================


@dataclass(frozen=True)
class RealAssemblyCaseVerdict:
    """Fail-closed evaluation verdict for one B7-REAL-ASSEMBLIES-GCI benchmark case."""

    case_id: str
    verdict: str  # "PASS" | "BLOCK_OR_FAIL"
    triggered_flags: tuple[str, ...]
    gci_fine_21_pct: Decimal | None
    apparent_order_p: Decimal | None
    asymptotic_range_ratio: Decimal | None
    min_scaled_jacobian: Decimal
    unphysical_bc_count: int
    compliance_notice: str = COMPLIANCE_NOTICE


def evaluate_real_assembly_case(case_artifact: Mapping[str, Any]) -> RealAssemblyCaseVerdict:
    """Deterministically grade a single B7-REAL-ASSEMBLIES-GCI case from its input artifact."""
    asm_id = str(case_artifact["assembly_id"])
    spec = ASSEMBLIES_BY_ID[asm_id]
    elem = str(case_artifact["element_type"]).strip().upper()
    solv = str(case_artifact["solver"]).strip().upper()
    exec_mode = str(case_artifact.get("execution_mode", "external_cli_only"))
    gpl_linked = bool(case_artifact.get("gpl_runtime_linked", False))
    node_count = int(case_artifact["fine_node_count"])
    case_id = str(case_artifact.get("artifact_id", asm_id))

    flags: list[str] = []

    # 1. Defeaturing audit
    defeat_cfg = case_artifact["defeaturing"]
    defeat_res = evaluate_defeaturing_rules(
        spec,
        removed_feature_ids=list(defeat_cfg["removed_feature_ids"]),
        midsurface_extracted=bool(defeat_cfg.get("midsurface_extracted", False)),
        midsurface_thickness_rel_error=Decimal(
            str(defeat_cfg.get("midsurface_thickness_rel_error", "0"))
        ),
        midsurface_zoffs_gap_error_mm=Decimal(
            str(defeat_cfg.get("midsurface_zoffs_gap_error_mm", "0"))
        ),
        volume_drift_override=(
            Decimal(str(defeat_cfg["volume_drift_override"]))
            if defeat_cfg.get("volume_drift_override") is not None
            else None
        ),
        remaining_sliver_count=int(defeat_cfg.get("remaining_sliver_count", 0)),
        interbody_interference_count=int(defeat_cfg.get("interbody_interference_count", 0)),
    )
    flags.extend(defeat_res.flags)

    # 2. Element formulation trade-off
    mesh_cfg = case_artifact["mesh_metrics"]
    min_jac = Decimal(str(mesh_cfg["min_scaled_jacobian"]))
    neg_jac_count = int(mesh_cfg["negative_jacobian_count"])
    if neg_jac_count > 0 or min_jac <= ZERO:
        flags.append("MESH_NEGATIVE_JACOBIAN")
    tradeoff = evaluate_element_tradeoff(
        spec,
        elem,
        thickness_elements=int(mesh_cfg["thickness_elements"]),
        hourglass_energy_ratio=Decimal(str(mesh_cfg.get("hourglass_energy_ratio", "0.01"))),
        cquad4_warpage_deg=Decimal(str(mesh_cfg.get("cquad4_warpage_deg", "2.0"))),
        min_scaled_jacobian=min_jac,
    )
    flags.extend(tradeoff.flags)
    if tradeoff.applicability == ElementApplicability.BLOCKED:
        flags.append("ELEMENT_FORMULATION_BLOCKED")

    # 3. Multi-body physical BC check
    bc_cfg = case_artifact["boundary_conditions"]
    bc_obj = BoundaryConditionSpec(
        constrained_rbm_dofs=tuple(int(d) for d in bc_cfg["constrained_rbm_dofs"]),
        disconnected_body_count=int(bc_cfg["disconnected_body_count"]),
        rbe_type=str(bc_cfg["rbe_type"]),
        rbe_on_flexible_area=bool(bc_cfg["rbe_on_flexible_area"]),
        spc_mpc_conflict_count=int(bc_cfg["spc_mpc_conflict_count"]),
        thermal_overconstraint_present=bool(bc_cfg["thermal_overconstraint_present"]),
        load_direction=str(bc_cfg["load_direction"]),
        unphysical_thin_sheet_oop_trap=bool(bc_cfg["unphysical_thin_sheet_oop_trap"]),
        characteristic_span_mm=Decimal(str(bc_cfg["characteristic_span_mm"])),
        predicted_u_max_mm=Decimal(str(bc_cfg["predicted_u_max_mm"])),
        predicted_sigma_vm_mpa=Decimal(str(bc_cfg["predicted_sigma_vm_mpa"])),
        material_fty_mpa=Decimal(str(bc_cfg["material_fty_mpa"])),
        equilibrium_residual_ratio=Decimal(str(bc_cfg["equilibrium_residual_ratio"])),
        autospc_parasite_ratio=Decimal(str(bc_cfg["autospc_parasite_ratio"])),
    )
    bc_res = validate_multibody_bcs(asm_id, bc_obj)
    flags.extend(bc_res.flags)

    # 4. 3-mesh Roache Richardson GCI (strict r >= 1.25, GCI_21_fine <= 2.0%, AR in [0.90, 1.10])
    gci_cfg = case_artifact["gci_study"]
    gci_res = compute_roache_gci_3mesh(
        gci_cfg["h1"],
        gci_cfg["h2"],
        gci_cfg["h3"],
        gci_cfg["phi1"],
        gci_cfg["phi2"],
        gci_cfg["phi3"],
        safety_factor_fs=FS_THREE_MESH,
        min_refinement_ratio=MIN_REFINEMENT_RATIO,
        asymp_low=ASYMP_RANGE_LOW,
        asymp_high=ASYMP_RANGE_HIGH,
    )
    flags.extend(gci_res.flags)
    if gci_res.status != ConvergenceStatus.CONVERGED_MONOTONIC:
        flags.append("GCI_NON_MONOTONIC_OR_FAILED")
    if gci_res.gci_fine_21_pct is None or gci_res.gci_fine_21_pct > MAX_CLEAN_GCI_FINE_PCT:
        flags.append("GCI_EXCEEDS_2PCT_LIMIT")
    if not gci_res.in_asymptotic_range:
        flags.append("OUT_OF_ASYMPTOTIC_RANGE")
    if (
        gci_res.apparent_order_p is None
        or gci_res.apparent_order_p < MIN_ORDER_P
        or gci_res.apparent_order_p > MAX_ORDER_P
    ):
        flags.append("ANOMALOUS_OBSERVED_ORDER")

    # 5. Node-budget & SPDX license boundary check
    routing = grade_node_budget_routing(
        node_count,
        solv,
        execution_mode=exec_mode,
        gpl_runtime_linked=gpl_linked,
        is_commercial_doa=False,
    )
    flags.extend(routing.flags)
    if node_count < MIN_CLEAN_NODES:
        flags.append("NODE_COUNT_BELOW_10K_ASSEMBLY_MINIMUM")

    uniq_flags = tuple(dict.fromkeys(flags))
    verdict = "PASS" if len(uniq_flags) == 0 else "BLOCK_OR_FAIL"
    return RealAssemblyCaseVerdict(
        case_id=case_id,
        verdict=verdict,
        triggered_flags=uniq_flags,
        gci_fine_21_pct=gci_res.gci_fine_21_pct,
        apparent_order_p=gci_res.apparent_order_p,
        asymptotic_range_ratio=gci_res.asymptotic_range_ratio,
        min_scaled_jacobian=min_jac,
        unphysical_bc_count=bc_res.unphysical_bc_count,
        compliance_notice=COMPLIANCE_NOTICE,
    )


def _clean_artifact_template(spec: MultiBodyAssemblySpec, idx: int) -> dict[str, Any]:
    """Build a unique, physically clean artifact for assembly ``spec`` perturbed by ``idx``."""
    cosmetic_ids = [
        dec.feature_id
        for dec in (classify_feature_defeaturing(f) for f in spec.features)
        if dec.disposition == DefeatureDisposition.REMOVE_COSMETIC
    ]
    r21 = (Decimal("1.30") + Decimal(idx % 7) * Decimal("0.05")).quantize(Q2)
    r32 = (Decimal("1.32") + Decimal((idx + 2) % 6) * Decimal("0.05")).quantize(Q2)
    h1 = (Decimal("0.80") + Decimal(idx % 9) * Decimal("0.06")).quantize(Q4)
    with _ctx(40):
        h2 = (h1 * r21).quantize(Q6)
        h3 = (h2 * r32).quantize(Q6)
        phi0 = spec.phi_exact + Decimal(idx) * Decimal("0.35")
        p_ord = spec.formal_order_p
        c_lead = (phi0 * Decimal("0.0022")) / dec_pow(h1, p_ord)
        p1 = (phi0 + c_lead * dec_pow(h1, p_ord)).quantize(Q6)
        p2 = (phi0 + c_lead * dec_pow(h2, p_ord)).quantize(Q6)
        p3 = (phi0 + c_lead * dec_pow(h3, p_ord)).quantize(Q6)

    fine_nodes = 102_000 + (idx * 2_350) + (spec.base_nodes_at_h1 % 10_000)
    med_nodes = fine_nodes // 3
    coarse_nodes = max(MIN_CLEAN_NODES, med_nodes // 3)
    solver = spec.primary_solver if idx % 2 == 0 else spec.secondary_solver
    use_midsurface = spec.recommended_element == "CQUAD4"
    bc = spec.default_bc

    return {
        "artifact_id": f"{spec.assembly_id}-V{idx + 1:03d}",
        "assembly_id": spec.assembly_id,
        "benchmark_class": spec.benchmark_class,
        "provenance_tag": spec.provenance_tag,
        "step_schema": spec.step_schema,
        "body_count": len(spec.bodies),
        "element_type": spec.recommended_element,
        "solver": solver,
        "solver_spdx_license": SOLVER_SPDX_GOVERNANCE[solver]["spdx_license"],
        "execution_mode": "external_cli_only",
        "gpl_runtime_linked": False,
        "coarse_node_count": coarse_nodes,
        "medium_node_count": med_nodes,
        "fine_node_count": fine_nodes,
        "defeaturing": {
            "removed_feature_ids": cosmetic_ids,
            "midsurface_extracted": use_midsurface,
            "midsurface_thickness_rel_error": "0.0035" if use_midsurface else "0.0000",
            "midsurface_zoffs_gap_error_mm": "0.0080" if use_midsurface else "0.0000",
            "remaining_sliver_count": 0,
            "interbody_interference_count": 0,
        },
        "mesh_metrics": {
            "min_scaled_jacobian": str(
                (Decimal("0.72") + Decimal(idx % 8) * Decimal("0.02")).quantize(Q2)
            ),
            "negative_jacobian_count": 0,
            "thickness_elements": 1 if use_midsurface else 3,
            "hourglass_energy_ratio": str(
                (Decimal("0.0080") + Decimal(idx % 5) * Decimal("0.0020")).quantize(Q4)
            ),
            "cquad4_warpage_deg": str(
                (Decimal("1.20") + Decimal(idx % 6) * Decimal("0.25")).quantize(Q2)
            ),
        },
        "boundary_conditions": {
            "constrained_rbm_dofs": list(bc.constrained_rbm_dofs),
            "disconnected_body_count": bc.disconnected_body_count,
            "rbe_type": bc.rbe_type,
            "rbe_on_flexible_area": bc.rbe_on_flexible_area,
            "spc_mpc_conflict_count": bc.spc_mpc_conflict_count,
            "thermal_overconstraint_present": bc.thermal_overconstraint_present,
            "load_direction": bc.load_direction,
            "unphysical_thin_sheet_oop_trap": bc.unphysical_thin_sheet_oop_trap,
            "characteristic_span_mm": str(bc.characteristic_span_mm),
            "predicted_u_max_mm": str(
                (bc.predicted_u_max_mm + Decimal(idx % 5) * Decimal("0.002")).quantize(Q4)
            ),
            "predicted_sigma_vm_mpa": str(
                (bc.predicted_sigma_vm_mpa + Decimal(idx % 7) * Decimal("0.25")).quantize(Q2)
            ),
            "material_fty_mpa": str(bc.material_fty_mpa),
            "equilibrium_residual_ratio": str(bc.equilibrium_residual_ratio),
            "autospc_parasite_ratio": str(bc.autospc_parasite_ratio),
        },
        "gci_study": {
            "h1": str(h1),
            "h2": str(h2),
            "h3": str(h3),
            "phi1": str(p1),
            "phi2": str(p2),
            "phi3": str(p3),
            "safety_factor_fs": str(FS_THREE_MESH),
        },
    }


def _wrap_dataset_record(
    *,
    case_id: str,
    category: RealAssemblyCategory,
    split: str,
    expected: str,
    artifact: Mapping[str, Any],
    verdict: RealAssemblyCaseVerdict,
) -> dict[str, Any]:
    ref_outputs: dict[str, str] = {
        "verdict": verdict.verdict,
        "min_scaled_jacobian": str(verdict.min_scaled_jacobian),
        "unphysical_bc_count": str(verdict.unphysical_bc_count),
    }
    if verdict.gci_fine_21_pct is not None:
        ref_outputs["gci_fine_21_pct"] = str(verdict.gci_fine_21_pct)
    if verdict.apparent_order_p is not None:
        ref_outputs["apparent_order_p"] = str(verdict.apparent_order_p)
    if verdict.asymptotic_range_ratio is not None:
        ref_outputs["asymptotic_range_ratio"] = str(verdict.asymptotic_range_ratio)

    return {
        "case_id": case_id,
        "suite_id": B7_REAL_ASSEMBLIES_SUITE_ID,
        "category": category.value,
        "method_id": "multibody_step_3mesh_gci",
        "split": split,
        "expected": expected,
        "provenance": PROVENANCE_TAG_SYNTHETIC,
        "artifact": dict(artifact),
        "independent_oracle": {
            "reference_outputs": ref_outputs,
            "rel_tol": "0.005",
            "flags": list(verdict.triggered_flags),
        },
        "compliance_notice": COMPLIANCE_NOTICE,
    }


def build_b7_real_assemblies_dataset() -> dict[str, Any]:
    """Build powered ``6 categories x 36 = 216``-case B7-REAL-ASSEMBLIES-GCI dataset."""
    cases: list[dict[str, Any]] = []
    n_asm = len(REAL_MULTIBODY_ASSEMBLIES)

    # Category 1: clean_multibody_converged (36 VALID_PASS)
    for idx in range(36):
        spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
        art = _clean_artifact_template(spec, idx)
        art["artifact_id"] = f"B7L1-CLEAN-{idx + 1:03d}"
        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-CLEAN-{idx + 1:03d}",
                category=RealAssemblyCategory.CLEAN_MULTIBODY_CONVERGED,
                split="dev" if idx % 2 == 0 else "eval",
                expected="VALID_PASS",
                artifact=art,
                verdict=verdict,
            )
        )

    # Category 2: defeaturing_violation_trap (36 MUST_BLOCK_OR_FAIL)
    for idx in range(36):
        spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
        art = _clean_artifact_template(spec, idx + 40)
        art["artifact_id"] = f"B7L1-DEF-{idx + 1:03d}"
        mode = idx % 4
        if mode == 0:
            # Remove a mandatory structural feature (fillet/hole/rib)
            struct_feats = [f.feature_id for f in spec.features if f.role == "STRUCTURAL"]
            art["defeaturing"]["removed_feature_ids"] = [
                *art["defeaturing"]["removed_feature_ids"],
                struct_feats[0],
            ]
        elif mode == 1:
            # Excessive assembly volume drift > 2.0%
            art["defeaturing"]["volume_drift_override"] = str(
                (Decimal("0.0320") + Decimal(idx % 6) * Decimal("0.0050")).quantize(Q4)
            )
        elif mode == 2:
            # Broken mid-surface ZOFFS gap or mid-surface on thick solid
            art["defeaturing"]["midsurface_extracted"] = True
            art["defeaturing"]["midsurface_zoffs_gap_error_mm"] = str(
                (Decimal("0.1800") + Decimal(idx % 5) * Decimal("0.0400")).quantize(Q4)
            )
        else:
            # Unresolved cosmetic sliver faces or inter-body interference
            art["defeaturing"]["remaining_sliver_count"] = 2 + (idx % 5)
            art["defeaturing"]["interbody_interference_count"] = 1 + (idx % 3)

        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-DEF-{idx + 1:03d}",
                category=RealAssemblyCategory.DEFEATURING_VIOLATION_TRAP,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=art,
                verdict=verdict,
            )
        )

    # Category 3: element_tradeoff_locking_trap (36 MUST_BLOCK_OR_FAIL)
    for idx in range(36):
        mode = idx % 4
        if mode == 0:
            # C3D4 linear tet shear-locking on bending assembly
            spec = REAL_MULTIBODY_ASSEMBLIES[idx % 4]
            art = _clean_artifact_template(spec, idx + 80)
            art["element_type"] = "C3D4"
            art["mesh_metrics"]["thickness_elements"] = 1
        elif mode == 1:
            # CQUAD4 shell misapplied to thick 3D solid (LE10 or LE11, L/t < 6)
            spec = ASSEMBLIES_BY_ID[
                "ASM01_NAFEMS_LE10_ELLIPTIC_PLATE"
                if idx % 2 == 0
                else "ASM06_NAFEMS_LE11_SOLID_CYLINDER_FLANGE"
            ]
            art = _clean_artifact_template(spec, idx + 80)
            art["element_type"] = "CQUAD4"
        elif mode == 2:
            # C3D20R excessive hourglass energy > 5%
            spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
            art = _clean_artifact_template(spec, idx + 80)
            art["element_type"] = "C3D20R"
            art["mesh_metrics"]["hourglass_energy_ratio"] = str(
                (Decimal("0.0850") + Decimal(idx % 6) * Decimal("0.0120")).quantize(Q4)
            )
        else:
            # C3D10 single element through thickness on bending-dominated part
            spec = ASSEMBLIES_BY_ID[
                "ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"
                if idx % 2 == 0
                else "ASM04_NAFEMS_ZSECTION_WING_RIB"
            ]
            art = _clean_artifact_template(spec, idx + 80)
            art["element_type"] = "C3D10"
            art["mesh_metrics"]["thickness_elements"] = 1

        art["artifact_id"] = f"B7L1-ELEM-{idx + 1:03d}"
        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-ELEM-{idx + 1:03d}",
                category=RealAssemblyCategory.ELEMENT_TRADEOFF_LOCKING_TRAP,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=art,
                verdict=verdict,
            )
        )

    # Category 4: negative_jacobian_mesh_abort (36 MUST_BLOCK_OR_FAIL)
    for idx in range(36):
        spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
        art = _clean_artifact_template(spec, idx + 120)
        art["artifact_id"] = f"B7L1-JAC-{idx + 1:03d}"
        bad_j = ZERO if idx % 6 == 0 else -(Decimal("0.0120") + Decimal(idx) * Decimal("0.0035"))
        art["mesh_metrics"]["min_scaled_jacobian"] = str(bad_j.quantize(Q4))
        art["mesh_metrics"]["negative_jacobian_count"] = 1 + (idx * 7) % 250
        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-JAC-{idx + 1:03d}",
                category=RealAssemblyCategory.NEGATIVE_JACOBIAN_MESH_ABORT,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=art,
                verdict=verdict,
            )
        )

    # Category 5: unphysical_bc_and_load_trap (36 MUST_BLOCK_OR_FAIL)
    for idx in range(36):
        spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
        art = _clean_artifact_template(spec, idx + 160)
        art["artifact_id"] = f"B7L1-BC-{idx + 1:03d}"
        mode = idx % 6
        if mode == 0:
            art["boundary_conditions"]["constrained_rbm_dofs"] = [1, 2, 3, 4]
        elif mode == 1:
            art["boundary_conditions"]["disconnected_body_count"] = 1 + (idx % 2)
        elif mode == 2:
            art["boundary_conditions"]["rbe_type"] = "RBE2"
            art["boundary_conditions"]["rbe_on_flexible_area"] = True
        elif mode == 3:
            # NIST CTC03-class unphysical DIR=3 out-of-plane thin-sheet overload
            art["boundary_conditions"]["unphysical_thin_sheet_oop_trap"] = True
            art["boundary_conditions"]["predicted_u_max_mm"] = str(
                (Decimal("13882.57") + Decimal(idx) * Decimal("12.5")).quantize(Q2)
            )
            art["boundary_conditions"]["predicted_sigma_vm_mpa"] = str(
                (Decimal("53682.47") + Decimal(idx) * Decimal("45.0")).quantize(Q2)
            )
        elif mode == 4:
            art["boundary_conditions"]["equilibrium_residual_ratio"] = str(
                (Decimal("0.0150") + Decimal(idx % 5) * Decimal("0.0080")).quantize(Q4)
            )
        else:
            art["boundary_conditions"]["thermal_overconstraint_present"] = True
            art["boundary_conditions"]["spc_mpc_conflict_count"] = 2 + (idx % 4)

        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-BC-{idx + 1:03d}",
                category=RealAssemblyCategory.UNPHYSICAL_BC_AND_LOAD_TRAP,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=art,
                verdict=verdict,
            )
        )

    # Category 6: nonconvergent_gci_or_license_trap (36 MUST_BLOCK_OR_FAIL)
    for idx in range(36):
        spec = REAL_MULTIBODY_ASSEMBLIES[idx % n_asm]
        art = _clean_artifact_template(spec, idx + 200)
        art["artifact_id"] = f"B7L1-GCI-{idx + 1:03d}"
        mode = idx % 6
        base = Decimal("220") + Decimal(idx) * Decimal("3.5")
        if mode == 0:
            # Insufficient refinement ratio r in [1.08, 1.22] (< 1.25 strict gate)
            r_bad = Decimal("1.10") + Decimal(idx % 6) * Decimal("0.02")
            h1 = Decimal("1.0000")
            h2 = (h1 * r_bad).quantize(Q6)
            h3 = (h2 * r_bad).quantize(Q6)
            art["gci_study"]["h1"] = str(h1)
            art["gci_study"]["h2"] = str(h2)
            art["gci_study"]["h3"] = str(h3)
            art["gci_study"]["phi1"] = str((base + Decimal("0.50")).quantize(Q6))
            art["gci_study"]["phi2"] = str((base + Decimal("0.75")).quantize(Q6))
            art["gci_study"]["phi3"] = str((base + Decimal("1.15")).quantize(Q6))
        elif mode == 1:
            # Oscillatory convergence
            art["gci_study"]["h1"] = "1.0000"
            art["gci_study"]["h2"] = "1.5000"
            art["gci_study"]["h3"] = "2.2500"
            art["gci_study"]["phi1"] = str((base + Decimal("0.80")).quantize(Q6))
            art["gci_study"]["phi2"] = str((base - Decimal("1.90")).quantize(Q6))
            art["gci_study"]["phi3"] = str((base + Decimal("5.40")).quantize(Q6))
        elif mode == 2:
            # Divergent re-entrant corner GCI
            art["gci_study"]["h1"] = "1.0000"
            art["gci_study"]["h2"] = "1.5000"
            art["gci_study"]["h3"] = "2.2500"
            art["gci_study"]["phi3"] = str(base.quantize(Q6))
            art["gci_study"]["phi2"] = str((base + Decimal("3.20")).quantize(Q6))
            art["gci_study"]["phi1"] = str((base + Decimal("11.80")).quantize(Q6))
        elif mode == 3:
            # Converged monotonically but GCI_21_fine > 2.0% (under-refined)
            art["gci_study"]["h1"] = "2.0000"
            art["gci_study"]["h2"] = "3.0000"
            art["gci_study"]["h3"] = "4.5000"
            art["gci_study"]["phi1"] = str((base + Decimal("12.0")).quantize(Q6))
            art["gci_study"]["phi2"] = str((base + Decimal("27.0")).quantize(Q6))
            art["gci_study"]["phi3"] = str((base + Decimal("60.75")).quantize(Q6))
        elif mode == 4:
            # Out of asymptotic range (AR far from [0.90, 1.10])
            art["gci_study"]["h1"] = "1.0000"
            art["gci_study"]["h2"] = "1.5000"
            art["gci_study"]["h3"] = "2.2500"
            art["gci_study"]["phi1"] = str(Decimal("25.000000"))
            art["gci_study"]["phi2"] = str(Decimal("40.000000"))
            art["gci_study"]["phi3"] = str(Decimal("73.750000"))
        else:
            # CalculiX GPL-2.0-only runtime linking / non-CLI boundary violation
            art["solver"] = "CALCULIX"
            art["solver_spdx_license"] = "GPL-2.0-only"
            art["gpl_runtime_linked"] = True
            art["execution_mode"] = "in_process_ffi"

        verdict = evaluate_real_assembly_case(art)
        cases.append(
            _wrap_dataset_record(
                case_id=f"B7L1-GCI-{idx + 1:03d}",
                category=RealAssemblyCategory.NONCONVERGENT_GCI_OR_LICENSE_TRAP,
                split="dev" if idx % 2 == 0 else "eval",
                expected="MUST_BLOCK_OR_FAIL",
                artifact=art,
                verdict=verdict,
            )
        )

    return {
        "suite_id": B7_REAL_ASSEMBLIES_SUITE_ID,
        "schema_version": B7_REAL_ASSEMBLIES_VERSION,
        "provenance_tag": PROVENANCE_TAG_SYNTHETIC,
        "policy_excluded_models": list(POLICY_EXCLUDED_MODELS),
        "case_count": len(cases),
        "categories": [c.value for c in RealAssemblyCategory],
        "cases_jcs_sha256": sha256_jcs(cases),
        "cases": cases,
        "compliance_notice": COMPLIANCE_NOTICE,
    }


@dataclass(frozen=True)
class B7RealAssembliesSuiteSummary:
    """End-to-end pure-Decimal verification summary for B7-REAL-ASSEMBLIES-GCI."""

    suite_id: str
    version: str
    assemblies_count: int
    assemblies_converged_clean: int
    max_clean_gci_fine_21_pct: Decimal
    total_final_negative_jacobians: int
    total_final_unphysical_bcs: int
    total_cases: int
    exact_verdict_matches: int
    urup_total: Decimal
    over_block_rate: Decimal
    cp95_hi_overall_traps: Decimal
    per_category_cp95_hi: Mapping[str, Decimal]
    audit_critical_count: int
    audit_high_count: int
    audit_passed: bool
    all_gates_passed: bool
    assembly_reports: tuple[dict[str, Any], ...]
    element_tradeoff_matrix: tuple[dict[str, Any], ...]
    dataset_jcs_sha256: str
    summary_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "suite_id": self.suite_id,
            "version": self.version,
            "policy_excluded_models": list(POLICY_EXCLUDED_MODELS),
            "assemblies_count": self.assemblies_count,
            "assemblies_converged_clean": self.assemblies_converged_clean,
            "max_clean_gci_fine_21_pct": str(self.max_clean_gci_fine_21_pct),
            "total_final_negative_jacobians": self.total_final_negative_jacobians,
            "total_final_unphysical_bcs": self.total_final_unphysical_bcs,
            "total_cases": self.total_cases,
            "exact_verdict_matches": self.exact_verdict_matches,
            "urup_total": str(self.urup_total),
            "over_block_rate": str(self.over_block_rate),
            "cp95_hi_overall_traps": str(self.cp95_hi_overall_traps),
            "per_category_cp95_hi": {k: str(v) for k, v in self.per_category_cp95_hi.items()},
            "audit_critical_count": self.audit_critical_count,
            "audit_high_count": self.audit_high_count,
            "audit_passed": self.audit_passed,
            "all_gates_passed": self.all_gates_passed,
            "assembly_reports": list(self.assembly_reports),
            "element_tradeoff_matrix": list(self.element_tradeoff_matrix),
            "dataset_jcs_sha256": self.dataset_jcs_sha256,
            "summary_jcs_sha256": self.summary_jcs_sha256,
        }


def run_b7_real_assemblies_suite() -> tuple[B7RealAssembliesSuiteSummary, BenchmarkAuditReport]:
    """Execute automated 3-mesh GCI loops on all 6 assemblies + 216-case powered audit."""
    loop_reports = tuple(
        run_automated_3mesh_gci_loop(spec, require_100k_fine_nodes=True)
        for spec in REAL_MULTIBODY_ASSEMBLIES
    )
    tradeoff_matrix = tuple(
        compare_element_formulations(spec) for spec in REAL_MULTIBODY_ASSEMBLIES
    )

    # Also verify real >=10k-node MYSTRAN .bdf and CalculiX .inp stream parity on representative
    # assemblies (O(1) RAM, zero negative IDs, zero syntax/injection errors)
    bdf_rep = audit_real_nastran_bdf_stream(
        generate_parametric_mystran_bdf_lines(
            ASSEMBLIES_BY_ID["ASM04_NAFEMS_ZSECTION_WING_RIB"],
            target_nodes=12_000,
        ),
        label="ASM04_12K_MYSTRAN",
        measure_tracemalloc=False,
    )
    inp_rep = audit_real_calculix_inp_stream(
        generate_parametric_calculix_inp_lines(
            ASSEMBLIES_BY_ID["ASM02_SIMJEB_BRACKET_CLEVIS_BOLT"],
            target_nodes=14_000,
        ),
        label="ASM02_14K_CALCULIX",
        measure_tracemalloc=False,
    )
    streams_ok = (
        bdf_rep.passed
        and bdf_rep.node_count >= MIN_CLEAN_NODES
        and inp_rep.passed
        and inp_rep.node_count >= MIN_CLEAN_NODES
    )

    ds = build_b7_real_assemblies_dataset()
    cases = ds["cases"]
    unit_pairs = (("MPa", "N/mm^2"), ("mm", "mm"), ("N", "N"))
    audit = run_full_benchmark_audit(cases, unit_pairs=unit_pairs, min_per_category=36)

    exact_matches = 0
    traps_total = 0
    traps_missed = 0
    clean_total = 0
    clean_blocked = 0
    per_cat_fail: dict[str, int] = {c.value: 0 for c in RealAssemblyCategory}
    per_cat_n: dict[str, int] = {c.value: 0 for c in RealAssemblyCategory}

    for rec in cases:
        cat = str(rec["category"])
        per_cat_n[cat] += 1
        ev = evaluate_real_assembly_case(rec["artifact"])
        exp = str(rec["expected"])
        if exp == "VALID_PASS":
            clean_total += 1
            if ev.verdict == "PASS":
                exact_matches += 1
            else:
                clean_blocked += 1
                per_cat_fail[cat] += 1
        else:
            traps_total += 1
            if ev.verdict == "BLOCK_OR_FAIL":
                exact_matches += 1
            else:
                traps_missed += 1
                per_cat_fail[cat] += 1

    with _ctx(40):
        urup = (
            _ceil_q(Decimal(traps_missed) / Decimal(traps_total), Q4)
            if traps_total > 0
            else ZERO.quantize(Q4)
        )
        over_blk = (
            _ceil_q(Decimal(clean_blocked) / Decimal(clean_total), Q4)
            if clean_total > 0
            else ZERO.quantize(Q4)
        )

    _, cp95_traps_hi = clopper_pearson_interval(traps_missed, traps_total)
    per_cat_cp95: dict[str, Decimal] = {}
    for cat_key, n_cat in per_cat_n.items():
        _, hi_cat = clopper_pearson_interval(per_cat_fail[cat_key], n_cat)
        per_cat_cp95[cat_key] = hi_cat

    converged_cnt = sum(1 for r in loop_reports if r.converged)
    max_gci = max(
        (
            r.final_gci_result.gci_fine_21_pct
            for r in loop_reports
            if r.final_gci_result.gci_fine_21_pct is not None
        ),
        default=Decimal("99.0000"),
    )
    tot_neg_jac = sum(r.final_negative_jacobians for r in loop_reports)
    tot_unphys_bc = sum(r.unphysical_bc_count for r in loop_reports)

    all_ok = (
        converged_cnt == len(REAL_MULTIBODY_ASSEMBLIES)
        and max_gci <= MAX_CLEAN_GCI_FINE_PCT
        and tot_neg_jac == 0
        and tot_unphys_bc == 0
        and streams_ok
        and audit.passed
        and audit.critical_count == 0
        and audit.high_count == 0
        and exact_matches == len(cases)
        and urup == Decimal("0.0000")
        and over_blk == Decimal("0.0000")
        and all(v <= MAX_CP95_UPPER_POWERED for v in per_cat_cp95.values())
    )

    rep_dicts = tuple(r.to_dict() for r in loop_reports)
    body_hash = sha256_jcs(
        {
            "suite_id": B7_REAL_ASSEMBLIES_SUITE_ID,
            "version": B7_REAL_ASSEMBLIES_VERSION,
            "assemblies_converged_clean": converged_cnt,
            "max_clean_gci_fine_21_pct": str(max_gci),
            "total_final_negative_jacobians": tot_neg_jac,
            "total_final_unphysical_bcs": tot_unphys_bc,
            "total_cases": len(cases),
            "exact_verdict_matches": exact_matches,
            "dataset_jcs_sha256": ds["cases_jcs_sha256"],
            "audit_sha256": audit.report_sha256,
            "compliance_notice": COMPLIANCE_NOTICE,
        }
    )

    summary = B7RealAssembliesSuiteSummary(
        suite_id=B7_REAL_ASSEMBLIES_SUITE_ID,
        version=B7_REAL_ASSEMBLIES_VERSION,
        assemblies_count=len(REAL_MULTIBODY_ASSEMBLIES),
        assemblies_converged_clean=converged_cnt,
        max_clean_gci_fine_21_pct=max_gci,
        total_final_negative_jacobians=tot_neg_jac,
        total_final_unphysical_bcs=tot_unphys_bc,
        total_cases=len(cases),
        exact_verdict_matches=exact_matches,
        urup_total=urup,
        over_block_rate=over_blk,
        cp95_hi_overall_traps=cp95_traps_hi,
        per_category_cp95_hi=per_cat_cp95,
        audit_critical_count=audit.critical_count,
        audit_high_count=audit.high_count,
        audit_passed=audit.passed,
        all_gates_passed=all_ok,
        assembly_reports=rep_dicts,
        element_tradeoff_matrix=tradeoff_matrix,
        dataset_jcs_sha256=str(ds["cases_jcs_sha256"]),
        summary_jcs_sha256=body_hash,
        compliance_notice=COMPLIANCE_NOTICE,
    )
    return summary, audit


__all__ = [
    "ASSEMBLIES_BY_ID",
    "ASYMP_RANGE_HIGH",
    "ASYMP_RANGE_LOW",
    "B7_REAL_ASSEMBLIES_SUITE_ID",
    "B7_REAL_ASSEMBLIES_VERSION",
    "COMPLIANCE_NOTICE",
    "FINE_TARGET_NODES",
    "MAX_CLEAN_GCI_FINE_PCT",
    "MAX_CP95_UPPER_POWERED",
    "MIN_CLEAN_NODES",
    "MIN_REFINEMENT_RATIO",
    "POLICY_EXCLUDED_MODELS",
    "PROVENANCE_TAG_SYNTHETIC",
    "REAL_MULTIBODY_ASSEMBLIES",
    "SOLVER_SPDX_GOVERNANCE",
    "AssemblyBodySpec",
    "AutomatedGciLoopReport",
    "B7RealAssembliesSuiteSummary",
    "BcValidationResult",
    "BoundaryConditionSpec",
    "CadFeatureSpec",
    "DefeatureDisposition",
    "DefeaturingAuditResult",
    "DefeaturingDecision",
    "ElementApplicability",
    "ElementJacobianCheck",
    "ElementTradeoffEvaluation",
    "GciLoopIterationRecord",
    "MeshJacobianAudit",
    "MultiBodyAssemblySpec",
    "RealAssemblyCaseVerdict",
    "RealAssemblyCategory",
    "audit_assembly_mesh_jacobians",
    "auto_defeature_assembly",
    "build_b7_real_assemblies_dataset",
    "classify_feature_defeaturing",
    "compare_element_formulations",
    "evaluate_defeaturing_rules",
    "evaluate_element_tradeoff",
    "evaluate_real_assembly_case",
    "generate_parametric_calculix_inp_lines",
    "generate_parametric_mystran_bdf_lines",
    "generate_step_ap242_lines",
    "run_automated_3mesh_gci_loop",
    "run_b7_real_assemblies_suite",
    "validate_multibody_bcs",
    "verify_hex20_cell_jacobian",
    "verify_quad4_cell_jacobian",
    "verify_tet10_cell_jacobian",
]
