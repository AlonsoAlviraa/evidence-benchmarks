"""B5-FEM-v2: Dual-solver buckling parity, S4R locking, tip-load & Gauss-IP comparator (S39-A).

Grounded in real ``S37-LOC-DUAL-SOAK`` empirical anomalies between MYSTRAN 19.0.0 (MIT)
and CalculiX 2.24 (GPL-2.0-only external CLI outside CI, ``gpl_runtime_linked=False``):
  1. Ribbed wingbox linear buckling divergence: ``64.059%`` (``3.1430`` vs ``8.7450``).
  2. CalculiX ``S4R`` (``C3D8R`` 1-pt brick) hourglass locking: ``2.952 mm`` vs ``8.859 mm``.
  3. Unribbed wingbox tip point-load singularity divergence: ``18.14 mm`` vs ``9.92 mm``.
  4. ``pCRM9`` stress sampling location gap: ``37.747%`` (element centroid vs Gauss IP).

Hard invariants:
  - Pure ``decimal.Decimal`` arithmetic (zero Python ``float`` literals or ``float()`` calls).
  - Strict decoupling: zero imports from ``evidence_layer`` or any ``evidence_*`` SUT package.
  - Strict license isolation: MYSTRAN is ``MIT``; CalculiX is ``GPL-2.0-only`` and allowed
    strictly via ``external_cli_subprocess_only`` outside CI or ``offline_reference_artifact``
    in CI (``gpl_runtime_linked=False`` enforced programmatically).
  - 100% offline deterministic execution in CI.

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_EVEN, ROUND_UP, Decimal, localcontext
from enum import StrEnum
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.decimal_stats import to_decimal
from evidence_benchmarks.fem_f06_auditor import audit_bdf_stream, parse_nastran_decimal
from evidence_benchmarks.provenance import sha256_jcs
from evidence_benchmarks.suites.b5_fem import (
    MAX_MINI_DECK_NODES,
    DualSolverLicenseBoundaryError,
    compute_plate_uniaxial_buckling_decimal,
)

# ---------------------------------------------------------------------------
# Constants, Licenses, Empirical S37 Anchors & Pre-Registered Thresholds
# ---------------------------------------------------------------------------

MYSTRAN_LICENSE = "MIT"
CALCULIX_LICENSE = "GPL-2.0-only"

_COPYLEFT_LICENSES: frozenset[str] = frozenset(
    {"GPL-2.0", "GPL-2.0-ONLY", "GPL-3.0", "GPL-3.0-ONLY", "AGPL-3.0", "AGPL-3.0-ONLY"}
)

DEFAULT_BUCKLING_PARITY_TOL = Decimal("0.05")
DEFAULT_DISPLACEMENT_PARITY_TOL = Decimal("0.05")
DEFAULT_STRESS_PARITY_TOL = Decimal("0.05")
DEFAULT_SEVERE_KG_DIVERGENCE_TOL = Decimal("0.20")
DEFAULT_S4R_LOCKING_RATIO_MIN = Decimal("0.85")
DEFAULT_S4R_SOFTENING_RATIO_MAX = Decimal("1.15")

# Real S37-LOC-DUAL-SOAK observed anchors (pure Decimal strings)
S37_WINGBOX_RIBBED_BLF_MYSTRAN = Decimal("3.1430")
S37_WINGBOX_RIBBED_BLF_CALCULIX = Decimal("8.7450")
S37_S4R_LOCKED_DISP_MM = Decimal("2.952")
S37_S4R_REF_DISP_MM = Decimal("8.859")
S37_UNRIBBED_TIP_MYSTRAN_MM = Decimal("18.14")
S37_UNRIBBED_TIP_CALCULIX_MM = Decimal("9.92")
S37_PCRM9_STRESS_GAP_PCT = Decimal("37.747")

# Regexes for pure-Decimal parsing of MYSTRAN .f06 and CalculiX .inp / .dat outputs
_NUM_TOKEN_PATTERN = r"[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[EeDd][+-]?\d+)?"
_MYSTRAN_BLF_RE = re.compile(
    rf"(?:MODE\s+\d+\s+)?(?:BUCKLING\s+(?:LOAD\s+)?FACTOR|EIGENVALUE|LAMBDA)\s*[=:]\s*"
    rf"({_NUM_TOKEN_PATTERN})",
    re.IGNORECASE,
)
_MYSTRAN_DISP_RE = re.compile(
    rf"(?:MAX(?:IMUM)?\s+(?:TIP\s+)?DISPLACEMENT|TIP_DISP_MM|MAX_DISP_MM)\s*[=:]\s*"
    rf"({_NUM_TOKEN_PATTERN})",
    re.IGNORECASE,
)
_MYSTRAN_STRESS_RE = re.compile(
    rf"(?:PEAK_VON_MISES_MPA|VON_MISES_CENTROID_MPA|VON_MISES)\s*[=:]\s*({_NUM_TOKEN_PATTERN})",
    re.IGNORECASE,
)
_MYSTRAN_STRESS_LOC_RE = re.compile(
    r"STRESS_SAMPLING_LOCATION\s*[=:]\s*([A-Z0-9_]+)",
    re.IGNORECASE,
)
_CCX_BUCKLE_ROW_RE = re.compile(
    rf"^\s*(\d+)\s+({_NUM_TOKEN_PATTERN})\s*$",
)
_CCX_DISP_ROW_RE = re.compile(
    rf"^\s*(\d+)\s+({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s*$",
)
_CCX_STRESS_IP_ROW_RE = re.compile(
    rf"^\s*(\d+)\s+(\d+)\s+"
    rf"({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s+"
    rf"({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s+({_NUM_TOKEN_PATTERN})\s*$",
)
_CCX_ELEMENT_HDR_RE = re.compile(r"^\*ELEMENT\b.*?\bTYPE\s*=\s*([A-Z0-9_]+)", re.IGNORECASE)
_CCX_INCLUDE_KW_COMPACT_RE = re.compile(r"^\*IN(?:C(?:L(?:U(?:D(?:E)?)?)?)?)?$")
_CCX_SPACED_INPUT_KEY_RE = re.compile(r"I\s*N\s*P\s*U\s*T\s*=", re.IGNORECASE)


def _split_calculix_params_strict(rest: str) -> list[str] | None:
    """Split CalculiX keyword parameters on commas outside matching quotes; None on unclosed."""
    parts: list[str] = []
    buf: list[str] = []
    quote_ch: str | None = None
    for ch in rest:
        if quote_ch is not None:
            buf.append(ch)
            if ch == quote_ch:
                quote_ch = None
            continue
        if ch in ("'", '"'):
            quote_ch = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if quote_ch is not None:
        return None
    parts.append("".join(buf).strip())
    return parts


def _parse_single_calculix_include_is_unsafe(rest: str) -> bool:
    """Fail closed on missing, duplicate, extra, malformed, or unsafe *INCLUDE parameters."""
    params = _split_calculix_params_strict(rest)
    if params is None or len(params) != 1:
        return True
    param = params[0]
    if not param or "=" not in param:
        return True
    raw_key, raw_val = param.split("=", 1)
    norm_key = re.sub(r"\s+", "", unicodedata.normalize("NFKC", raw_key)).upper()
    if norm_key != "INPUT":
        return True
    val = raw_val.strip()
    if not val:
        return True
    if val[0] in ("'", '"'):
        q = val[0]
        if len(val) < 2 or val[-1] != q or val.count(q) != 2:
            return True
        inc_path = val[1:-1].strip()
    else:
        if any(ch.isspace() for ch in val) or "=" in val:
            return True
        inc_path = val
    return _is_unsafe_calculix_include_path(inc_path)


def _strip_cf_and_bom(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf" and ch != "\ufeff")


def _is_unsafe_calculix_include_path(raw_path: str) -> bool:
    if not raw_path or not raw_path.isascii():
        return True
    cur = _strip_cf_and_bom(unicodedata.normalize("NFKC", raw_path)).strip()
    for _ in range(3):
        decoded = urllib.parse.unquote(cur)
        if decoded == cur:
            break
        cur = decoded
    cur = _strip_cf_and_bom(unicodedata.normalize("NFKC", cur)).strip()
    return (
        not cur
        or not cur.isascii()
        or cur.startswith("/")
        or cur.startswith("~")
        or ".." in cur
        or "\\" in cur
        or _WINDOWS_DRIVE_PREFIX_RE.match(cur) is not None
        or ":" in cur
        or any(ord(ch) < 32 for ch in cur)
    )


_WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_FATAL_OVERFLOW_RE = re.compile(
    r"(?:\*\*\*\s*(?:USER|SYSTEM)\s+FATAL\s+MESSAGE|\*ERROR\b|RUN\s+TERMINATED|\*{4,})",
    re.IGNORECASE,
)


class StressSamplingLocation(StrEnum):
    """Canonical stress recovery sampling location for shell elements."""

    CENTROID_FIBER = "CENTROID_FIBER"
    GAUSS_IP = "GAUSS_IP"
    GAUSS_IP_EXTRAPOLATED_CENTROID = "GAUSS_IP_EXTRAPOLATED_CENTROID"
    NODAL_EXTRAPOLATED = "NODAL_EXTRAPOLATED"
    UNKNOWN = "UNKNOWN"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _symmetric_rel_diff_raw(v1: Decimal, v2: Decimal) -> Decimal:
    """Compute unrounded symmetric relative difference ``|v1 - v2| / max(|v1|, |v2|, 1e-12)``."""
    with localcontext() as ctx:
        ctx.prec = 34
        denom = max(abs(v1), abs(v2), Decimal("1e-12"))
        return abs(v1 - v2) / denom


def _symmetric_rel_diff(v1: Decimal, v2: Decimal) -> Decimal:
    """Compute symmetric relative difference quantized with explicit ROUND_HALF_EVEN."""
    with localcontext() as ctx:
        ctx.prec = 34
        return _symmetric_rel_diff_raw(v1, v2).quantize(
            Decimal("0.000001"), rounding=ROUND_HALF_EVEN
        )


# ---------------------------------------------------------------------------
# Pure-Decimal 3D Stress Tensor & Gauss-IP -> Centroid Outer-Fiber Extrapolation
# ---------------------------------------------------------------------------


def compute_von_mises_decimal(
    sxx: Decimal | int | str,
    syy: Decimal | int | str,
    szz: Decimal | int | str,
    sxy: Decimal | int | str,
    sxz: Decimal | int | str,
    syz: Decimal | int | str,
) -> Decimal:
    """Compute 3D Cauchy von Mises equivalent stress in pure 34-digit Decimal."""
    sx = to_decimal(sxx, "sxx")
    sy = to_decimal(syy, "syy")
    sz = to_decimal(szz, "szz")
    txy = to_decimal(sxy, "sxy")
    txz = to_decimal(sxz, "sxz")
    tyz = to_decimal(syz, "syz")
    with localcontext() as ctx:
        ctx.prec = 34
        normal_term = (sx - sy) ** 2 + (sy - sz) ** 2 + (sz - sx) ** 2
        shear_term = Decimal("6") * (txy * txy + tyz * tyz + txz * txz)
        val = ((normal_term + shear_term) / Decimal("2")).sqrt()
        return val.quantize(Decimal("0.0001"), rounding=ROUND_CEILING)


@dataclass(frozen=True)
class StressTensor3D:
    """Pure-Decimal 6-component Cauchy stress tensor (MPa)."""

    sxx: Decimal
    syy: Decimal
    szz: Decimal
    sxy: Decimal
    sxz: Decimal
    syz: Decimal

    def von_mises(self) -> Decimal:
        """Return exact pure-Decimal von Mises stress (MPa)."""
        return compute_von_mises_decimal(self.sxx, self.syy, self.szz, self.sxy, self.sxz, self.syz)

    def to_dict(self) -> dict[str, str]:
        """Serialize tensor components as decimal strings (zero floats)."""
        return {
            "sxx": str(self.sxx),
            "syy": str(self.syy),
            "szz": str(self.szz),
            "sxy": str(self.sxy),
            "sxz": str(self.sxz),
            "syz": str(self.syz),
            "von_mises": str(self.von_mises()),
        }


@dataclass(frozen=True)
class GaussIpExtrapolationResult:
    """Exact pure-Decimal mapping from S8R (C3D20R) 2x2x2 Gauss IPs to PSHELL Z1/Z2 centroid."""

    extrapolation_factor_sqrt3: Decimal
    membrane_centroid: StressTensor3D
    bending_ip: StressTensor3D
    outer_fiber_z2_top: StressTensor3D
    outer_fiber_z1_bottom: StressTensor3D
    peak_raw_ip_von_mises_mpa: Decimal
    peak_extrapolated_outer_von_mises_mpa: Decimal
    raw_ip_vs_outer_rel_diff: Decimal
    raw_ip_vs_outer_gap_pct: Decimal

    def to_dict(self) -> dict[str, Any]:
        """Serialize as strictly zero-float JSON dict."""
        return {
            "extrapolation_factor_sqrt3": str(self.extrapolation_factor_sqrt3),
            "membrane_centroid": self.membrane_centroid.to_dict(),
            "bending_ip": self.bending_ip.to_dict(),
            "outer_fiber_z2_top": self.outer_fiber_z2_top.to_dict(),
            "outer_fiber_z1_bottom": self.outer_fiber_z1_bottom.to_dict(),
            "peak_raw_ip_von_mises_mpa": str(self.peak_raw_ip_von_mises_mpa),
            "peak_extrapolated_outer_von_mises_mpa": str(
                self.peak_extrapolated_outer_von_mises_mpa
            ),
            "raw_ip_vs_outer_rel_diff": str(self.raw_ip_vs_outer_rel_diff),
            "raw_ip_vs_outer_gap_pct": str(self.raw_ip_vs_outer_gap_pct),
        }


def _avg_tensors(tensors: Sequence[StressTensor3D]) -> StressTensor3D:
    if not tensors:
        raise ValueError("Cannot average an empty sequence of StressTensor3D.")
    n = Decimal(len(tensors))
    with localcontext() as ctx:
        ctx.prec = 34
        return StressTensor3D(
            sxx=(sum((t.sxx for t in tensors), Decimal("0")) / n),
            syy=(sum((t.syy for t in tensors), Decimal("0")) / n),
            szz=(sum((t.szz for t in tensors), Decimal("0")) / n),
            sxy=(sum((t.sxy for t in tensors), Decimal("0")) / n),
            sxz=(sum((t.sxz for t in tensors), Decimal("0")) / n),
            syz=(sum((t.syz for t in tensors), Decimal("0")) / n),
        )


def _quantize_tensor(t: StressTensor3D, q: Decimal = Decimal("0.0001")) -> StressTensor3D:
    return StressTensor3D(
        sxx=t.sxx.quantize(q, rounding=ROUND_UP),
        syy=t.syy.quantize(q, rounding=ROUND_UP),
        szz=t.szz.quantize(q, rounding=ROUND_UP),
        sxy=t.sxy.quantize(q, rounding=ROUND_UP),
        sxz=t.sxz.quantize(q, rounding=ROUND_UP),
        syz=t.syz.quantize(q, rounding=ROUND_UP),
    )


def extrapolate_gauss_ip_to_shell_centroid_decimal(
    top_layer_ips: Sequence[StressTensor3D],
    bottom_layer_ips: Sequence[StressTensor3D],
) -> GaussIpExtrapolationResult:
    """Map CalculiX ``S8R`` (``C3D20R``) Gauss-IP stresses (zeta=+/-1/sqrt(3)) to Z1/Z2 centroid.

    In CalculiX, ``S8R`` expands into a 20-node ``C3D20R`` brick with 2x2x2 Gauss integration
    points at natural coordinates ``(xi, eta, zeta) in {-1/sqrt(3), +1/sqrt(3)}^3``.
    Averaging each thickness plane yields the mid-plan (``xi=0, eta=0``) tensors at
    ``zeta = +/-1/sqrt(3)``. Linear Kirchhoff/Mindlin through-thickness bending then scales
    by ``sqrt(3)`` to recover the NASTRAN ``PSHELL`` outer fibers ``Z2=+t/2`` and ``Z1=-t/2``:
      - ``sigma_mem = (sigma_top_ip + sigma_bot_ip) / 2``
      - ``sigma_bend_ip = (sigma_top_ip - sigma_bot_ip) / 2``
      - ``sigma_z2 = sigma_mem + sqrt(3) * sigma_bend_ip``
      - ``sigma_z1 = sigma_mem - sqrt(3) * sigma_bend_ip``
    """
    if not top_layer_ips or not bottom_layer_ips:
        raise ValueError("Both top_layer_ips and bottom_layer_ips must be non-empty.")

    with localcontext() as ctx:
        ctx.prec = 34
        sqrt3 = Decimal("3").sqrt()
        avg_top = _avg_tensors(top_layer_ips)
        avg_bot = _avg_tensors(bottom_layer_ips)

        half = Decimal("2")
        mem = StressTensor3D(
            sxx=(avg_top.sxx + avg_bot.sxx) / half,
            syy=(avg_top.syy + avg_bot.syy) / half,
            szz=(avg_top.szz + avg_bot.szz) / half,
            sxy=(avg_top.sxy + avg_bot.sxy) / half,
            sxz=(avg_top.sxz + avg_bot.sxz) / half,
            syz=(avg_top.syz + avg_bot.syz) / half,
        )
        bend = StressTensor3D(
            sxx=(avg_top.sxx - avg_bot.sxx) / half,
            syy=(avg_top.syy - avg_bot.syy) / half,
            szz=(avg_top.szz - avg_bot.szz) / half,
            sxy=(avg_top.sxy - avg_bot.sxy) / half,
            sxz=(avg_top.sxz - avg_bot.sxz) / half,
            syz=(avg_top.syz - avg_bot.syz) / half,
        )
        z2 = StressTensor3D(
            sxx=mem.sxx + sqrt3 * bend.sxx,
            syy=mem.syy + sqrt3 * bend.syy,
            szz=mem.szz + sqrt3 * bend.szz,
            sxy=mem.sxy + sqrt3 * bend.sxy,
            sxz=mem.sxz + sqrt3 * bend.sxz,
            syz=mem.syz + sqrt3 * bend.syz,
        )
        z1 = StressTensor3D(
            sxx=mem.sxx - sqrt3 * bend.sxx,
            syy=mem.syy - sqrt3 * bend.syy,
            szz=mem.szz - sqrt3 * bend.szz,
            sxy=mem.sxy - sqrt3 * bend.sxy,
            sxz=mem.sxz - sqrt3 * bend.sxz,
            syz=mem.syz - sqrt3 * bend.syz,
        )

        z2_q = _quantize_tensor(z2)
        z1_q = _quantize_tensor(z1)
        all_raw_vm = [t.von_mises() for t in (*top_layer_ips, *bottom_layer_ips)]
        peak_raw_vm = max(all_raw_vm)
        peak_outer_vm = max(z2_q.von_mises(), z1_q.von_mises())
        rel_diff = _symmetric_rel_diff(peak_raw_vm, peak_outer_vm)
        gap_pct = (rel_diff * Decimal("100")).quantize(Decimal("0.001"), rounding=ROUND_HALF_EVEN)

        return GaussIpExtrapolationResult(
            extrapolation_factor_sqrt3=sqrt3.quantize(Decimal("0.000001"), rounding=ROUND_CEILING),
            membrane_centroid=_quantize_tensor(mem),
            bending_ip=_quantize_tensor(bend),
            outer_fiber_z2_top=z2_q,
            outer_fiber_z1_bottom=z1_q,
            peak_raw_ip_von_mises_mpa=peak_raw_vm,
            peak_extrapolated_outer_von_mises_mpa=peak_outer_vm,
            raw_ip_vs_outer_rel_diff=rel_diff,
            raw_ip_vs_outer_gap_pct=gap_pct,
        )


# ---------------------------------------------------------------------------
# Pure-Decimal Parsers: MYSTRAN .f06 and CalculiX .inp / .dat
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MystranF06ParitySummary:
    """Parsed pure-Decimal parity observables from a MYSTRAN 19.0.0 (MIT) .f06 log."""

    solver_name: str
    solver_license: str
    invocation_mode: str
    element_types: tuple[str, ...]
    has_ribs: bool
    has_tip_point_load: bool
    has_tip_rbe3_distributor: bool
    positive_buckling_factors: tuple[Decimal, ...]
    negative_buckling_factors: tuple[Decimal, ...]
    critical_blf: Decimal | None
    max_displacement_mm: Decimal | None
    peak_von_mises_mpa: Decimal | None
    stress_sampling_location: StressSamplingLocation
    fatal_or_overflow_detected: bool
    sha256: str
    gpl_runtime_linked: bool = False


@dataclass(frozen=True)
class CalculixInpDiagnostics:
    """Static pure-Decimal diagnostics of a CalculiX 2.24 .inp deck."""

    element_types: tuple[str, ...]
    uses_s4r: bool
    uses_s8r: bool
    uses_s4: bool
    uses_composite_section: bool
    composite_non_s8r_violation: bool
    has_buckle_step: bool
    buckle_missing_instep_load: bool
    has_el_print_gauss_ip: bool
    has_el_file_nodal: bool
    has_ribs: bool
    has_tip_concentrated_cload: bool
    has_distributing_coupling: bool
    unsafe_include_path: bool
    node_count: int
    element_count: int
    sha256: str


@dataclass(frozen=True)
class CalculixOutputParitySummary:
    """Parsed pure-Decimal parity observables from a CalculiX 2.24 (GPLv2 CLI) .dat output."""

    solver_name: str
    solver_license: str
    invocation_mode: str
    element_types: tuple[str, ...]
    positive_buckling_factors: tuple[Decimal, ...]
    negative_buckling_factors: tuple[Decimal, ...]
    critical_blf: Decimal | None
    max_displacement_mm: Decimal | None
    raw_gauss_ip_tensors: tuple[StressTensor3D, ...]
    extrapolation_result: GaussIpExtrapolationResult | None
    peak_von_mises_mpa: Decimal | None
    stress_sampling_location: StressSamplingLocation
    fatal_or_overflow_detected: bool
    sha256: str
    gpl_runtime_linked: bool = False


def parse_mystran_f06_parity(
    f06_text: str,
    *,
    bdf_text: str | None = None,
    invocation_mode: str = "offline_reference_artifact",
) -> MystranF06ParitySummary:
    """Parse MYSTRAN 19.0.0 .f06 (and optional .bdf metadata) in pure Decimal."""
    pos_blfs: list[Decimal] = []
    neg_blfs: list[Decimal] = []
    max_disp: Decimal | None = None
    peak_vm: Decimal | None = None
    stress_loc = StressSamplingLocation.CENTROID_FIBER
    fatal = False

    for raw in f06_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _FATAL_OVERFLOW_RE.search(line):
            fatal = True
        m_loc = _MYSTRAN_STRESS_LOC_RE.search(line)
        if m_loc:
            token = m_loc.group(1).upper()
            try:
                stress_loc = StressSamplingLocation(token)
            except ValueError:
                stress_loc = StressSamplingLocation.UNKNOWN
        m_blf = _MYSTRAN_BLF_RE.search(line)
        if m_blf:
            val = parse_nastran_decimal(m_blf.group(1))
            if val > Decimal("0"):
                pos_blfs.append(val)
            else:
                neg_blfs.append(val)
        m_disp = _MYSTRAN_DISP_RE.search(line)
        if m_disp:
            val = abs(parse_nastran_decimal(m_disp.group(1)))
            if max_disp is None or val > max_disp:
                max_disp = val
        m_vm = _MYSTRAN_STRESS_RE.search(line)
        if m_vm:
            val = abs(parse_nastran_decimal(m_vm.group(1)))
            if peak_vm is None or val > peak_vm:
                peak_vm = val

    elem_types: set[str] = set()
    has_ribs = False
    has_tip_point_load = False
    has_tip_rbe3 = False
    if bdf_text is not None:
        force_count = 0
        for raw in bdf_text.splitlines():
            upper = raw.strip().upper()
            if not upper:
                continue
            if upper.startswith("$"):
                if "RIB" in upper and "UNRIBBED" not in upper and "NO RIB" not in upper:
                    has_ribs = True
                if "TIP_POINT_LOAD" in upper or "CONCENTRATED TIP" in upper:
                    has_tip_point_load = True
                continue
            card = upper.split(",")[0].split()[0].rstrip("*")
            if card in ("CQUAD4", "CTRIA3", "CQUAD8", "CTRIA6", "PSHELL", "PCOMP"):
                elem_types.add(card)
            elif card == "FORCE":
                force_count += 1
            elif card == "RBE3":
                has_tip_rbe3 = True
        if force_count == 1 and not has_tip_rbe3:
            has_tip_point_load = True

    pos_sorted = tuple(sorted(pos_blfs))
    neg_sorted = tuple(sorted(neg_blfs))
    return MystranF06ParitySummary(
        solver_name="MYSTRAN",
        solver_license=MYSTRAN_LICENSE,
        invocation_mode=invocation_mode,
        element_types=tuple(sorted(elem_types)),
        has_ribs=has_ribs,
        has_tip_point_load=has_tip_point_load,
        has_tip_rbe3_distributor=has_tip_rbe3,
        positive_buckling_factors=pos_sorted,
        negative_buckling_factors=neg_sorted,
        critical_blf=pos_sorted[0] if pos_sorted else None,
        max_displacement_mm=max_disp,
        peak_von_mises_mpa=peak_vm,
        stress_sampling_location=stress_loc,
        fatal_or_overflow_detected=fatal,
        sha256=_sha256_text(f06_text),
        gpl_runtime_linked=False,
    )


def parse_calculix_inp_diagnostics(inp_text: str) -> CalculixInpDiagnostics:
    """Statically audit a CalculiX 2.24 .inp deck for S4R locking, *BUCKLE, and sampling traps."""
    elem_types: set[str] = set()
    uses_composite = False
    has_buckle = False
    in_buckle_step = False
    buckle_has_load = False
    has_el_print = False
    has_el_file = False
    has_ribs = False
    has_distributing = False
    unsafe_include = False
    cload_entries = 0
    in_cload = False
    in_node = False
    in_element = False
    node_count = 0
    element_count = 0

    logical_lines: list[str] = []
    pending_kw: str | None = None
    for raw in re.split(r"\r\n|\n|\r", inp_text):
        cleaned_raw = _strip_cf_and_bom(raw)
        has_ctrl_sep = any(
            ch in "\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\u2029" or (ord(ch) < 32 and ch != "\t")
            for ch in cleaned_raw
        )
        if has_ctrl_sep and re.search(
            r"\*\s*I\s*N", unicodedata.normalize("NFKC", cleaned_raw), re.IGNORECASE
        ):
            unsafe_include = True
        line = cleaned_raw.strip(" \t")
        if not line:
            continue
        if line.startswith("**"):
            if (
                "RIB" in line.upper()
                and "UNRIBBED" not in line.upper()
                and "NO RIB" not in line.upper()
            ):
                has_ribs = True
            continue
        if pending_kw is not None:
            if line.startswith("*"):
                logical_lines.append(pending_kw)
                pending_kw = None
            else:
                pending_kw = f"{pending_kw} {line}"
                if not pending_kw.rstrip(" \t").endswith(","):
                    logical_lines.append(pending_kw)
                    pending_kw = None
                continue
        if line.startswith("*") and line.rstrip(" \t").endswith(","):
            pending_kw = line
            continue
        logical_lines.append(line)
    if pending_kw is not None:
        logical_lines.append(pending_kw)

    for line in logical_lines:
        upper = line.upper()
        if upper.startswith("*"):
            in_cload = False
            in_node = False
            in_element = False
            norm_line = unicodedata.normalize("NFKC", line)
            comma_idx = norm_line.find(",")
            m_sp_in = _CCX_SPACED_INPUT_KEY_RE.search(norm_line)
            if comma_idx != -1 and (m_sp_in is None or comma_idx < m_sp_in.start()):
                kw_prefix = norm_line[:comma_idx]
                kw_rest = norm_line[comma_idx + 1 :].strip()
            elif m_sp_in is not None:
                kw_prefix = norm_line[: m_sp_in.start()]
                kw_rest = norm_line[m_sp_in.start() :].strip()
            else:
                kw_prefix = norm_line
                kw_rest = ""
            kw_compact = re.sub(r"\s+", "", kw_prefix).upper()
            if _CCX_INCLUDE_KW_COMPACT_RE.match(
                kw_compact
            ) and _parse_single_calculix_include_is_unsafe(kw_rest):
                unsafe_include = True
            m_el = _CCX_ELEMENT_HDR_RE.match(line)
            if m_el:
                elem_types.add(m_el.group(1).upper())
                in_element = True
                continue
            if (
                upper.startswith("*NODE")
                and not upper.startswith("*NODE FILE")
                and not upper.startswith("*NODE PRINT")
            ):
                in_node = True
                continue
            if upper.startswith("*SHELL SECTION") and "COMPOSITE" in upper:
                uses_composite = True
            if upper.startswith("*BUCKLE"):
                has_buckle = True
                in_buckle_step = True
            elif upper.startswith("*END STEP"):
                in_buckle_step = False
            elif upper.startswith("*CLOAD"):
                in_cload = True
                if in_buckle_step:
                    buckle_has_load = True
            elif upper.startswith("*DLOAD"):
                if in_buckle_step:
                    buckle_has_load = True
            elif upper.startswith("*EL PRINT"):
                has_el_print = True
            elif upper.startswith("*EL FILE"):
                has_el_file = True
            elif upper.startswith("*DISTRIBUTING") or upper.startswith("*COUPLING"):
                has_distributing = True
            elif upper.startswith("*ELSET") and "RIB" in upper and "UNRIBBED" not in upper:
                has_ribs = True
            continue

        if in_node:
            node_count += 1
        elif in_element:
            element_count += 1
        elif in_cload:
            cload_entries += 1

    uses_s4r = "S4R" in elem_types
    uses_s8r = "S8R" in elem_types
    uses_s4 = "S4" in elem_types
    composite_violation = uses_composite and (
        bool(elem_types & {"S4", "S4R", "S3"}) or not uses_s8r
    )
    has_tip_concentrated = (cload_entries == 1) and (not has_distributing)

    return CalculixInpDiagnostics(
        element_types=tuple(sorted(elem_types)),
        uses_s4r=uses_s4r,
        uses_s8r=uses_s8r,
        uses_s4=uses_s4,
        uses_composite_section=uses_composite,
        composite_non_s8r_violation=composite_violation,
        has_buckle_step=has_buckle,
        buckle_missing_instep_load=(has_buckle and not buckle_has_load),
        has_el_print_gauss_ip=has_el_print,
        has_el_file_nodal=has_el_file,
        has_ribs=has_ribs,
        has_tip_concentrated_cload=has_tip_concentrated,
        has_distributing_coupling=has_distributing,
        unsafe_include_path=unsafe_include,
        node_count=node_count,
        element_count=element_count,
        sha256=_sha256_text(inp_text),
    )


def parse_calculix_dat_parity(
    dat_text: str,
    *,
    inp_diagnostics: CalculixInpDiagnostics | None = None,
    invocation_mode: str = "offline_reference_artifact",
    apply_ip_extrapolation: bool = False,
) -> CalculixOutputParitySummary:
    """Parse CalculiX 2.24 .dat buckling, displacement, and Gauss-IP stresses in pure Decimal."""
    pos_blfs: list[Decimal] = []
    neg_blfs: list[Decimal] = []
    max_disp: Decimal | None = None
    ip_tensors: list[tuple[int, int, StressTensor3D]] = []
    fatal = False

    section = ""
    for raw in dat_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _FATAL_OVERFLOW_RE.search(line):
            fatal = True
        low = line.lower()
        if "b u c k l i n g   f a c t o r   o u t p u t" in low or "buckling factor" in low:
            section = "buckle"
            continue
        if low.startswith("displacements ("):
            section = "disp"
            continue
        if low.startswith("stresses (elem"):
            section = "stress_ip"
            continue
        if low.startswith("forces ("):
            section = "forces"
            continue
        if low.startswith("mode no"):
            continue

        if section == "buckle":
            m_b = _CCX_BUCKLE_ROW_RE.match(line)
            if m_b:
                val = parse_nastran_decimal(m_b.group(2))
                if val > Decimal("0"):
                    pos_blfs.append(val)
                else:
                    neg_blfs.append(val)
        elif section == "disp":
            m_d = _CCX_DISP_ROW_RE.match(line)
            if m_d:
                ux = parse_nastran_decimal(m_d.group(2))
                uy = parse_nastran_decimal(m_d.group(3))
                uz = parse_nastran_decimal(m_d.group(4))
                with localcontext() as ctx:
                    ctx.prec = 34
                    mag = (
                        (ux * ux + uy * uy + uz * uz)
                        .sqrt()
                        .quantize(Decimal("0.0001"), rounding=ROUND_CEILING)
                    )
                if max_disp is None or mag > max_disp:
                    max_disp = mag
        elif section == "stress_ip":
            m_s = _CCX_STRESS_IP_ROW_RE.match(line)
            if m_s:
                eid = int(m_s.group(1))
                ip_idx = int(m_s.group(2))
                tensor = StressTensor3D(
                    sxx=parse_nastran_decimal(m_s.group(3)),
                    syy=parse_nastran_decimal(m_s.group(4)),
                    szz=parse_nastran_decimal(m_s.group(5)),
                    sxy=parse_nastran_decimal(m_s.group(6)),
                    sxz=parse_nastran_decimal(m_s.group(7)),
                    syz=parse_nastran_decimal(m_s.group(8)),
                )
                ip_tensors.append((eid, ip_idx, tensor))

    raw_tensors = tuple(t for _, _, t in ip_tensors)
    extrap_res: GaussIpExtrapolationResult | None = None
    peak_vm: Decimal | None = None
    stress_loc = StressSamplingLocation.UNKNOWN

    if ip_tensors:
        if apply_ip_extrapolation:
            # Group by element; CalculiX C3D20R 2x2x2 Gauss order: IPs 1..4 bottom, 5..8 top
            by_elem: dict[int, list[tuple[int, StressTensor3D]]] = {}
            for eid, ip_idx, tensor in ip_tensors:
                by_elem.setdefault(eid, []).append((ip_idx, tensor))
            best_extrap: GaussIpExtrapolationResult | None = None
            for _eid, entries in sorted(by_elem.items()):
                ordered = [t for _, t in sorted(entries, key=lambda x: x[0])]
                if len(ordered) < 2 or len(ordered) % 2 != 0:
                    continue
                mid = len(ordered) // 2
                res = extrapolate_gauss_ip_to_shell_centroid_decimal(
                    top_layer_ips=ordered[mid:],
                    bottom_layer_ips=ordered[:mid],
                )
                if (
                    best_extrap is None
                    or res.peak_extrapolated_outer_von_mises_mpa
                    > best_extrap.peak_extrapolated_outer_von_mises_mpa
                ):
                    best_extrap = res
            if best_extrap is not None:
                extrap_res = best_extrap
                peak_vm = best_extrap.peak_extrapolated_outer_von_mises_mpa
                stress_loc = StressSamplingLocation.GAUSS_IP_EXTRAPOLATED_CENTROID
            else:
                peak_vm = max(t.von_mises() for t in raw_tensors)
                stress_loc = StressSamplingLocation.GAUSS_IP
        else:
            peak_vm = max(t.von_mises() for t in raw_tensors)
            stress_loc = StressSamplingLocation.GAUSS_IP
    elif inp_diagnostics is not None and inp_diagnostics.has_el_file_nodal:
        stress_loc = StressSamplingLocation.NODAL_EXTRAPOLATED

    pos_sorted = tuple(sorted(pos_blfs))
    neg_sorted = tuple(sorted(neg_blfs))
    elem_types = inp_diagnostics.element_types if inp_diagnostics is not None else ()
    return CalculixOutputParitySummary(
        solver_name="CalculiX",
        solver_license=CALCULIX_LICENSE,
        invocation_mode=invocation_mode,
        element_types=elem_types,
        positive_buckling_factors=pos_sorted,
        negative_buckling_factors=neg_sorted,
        critical_blf=pos_sorted[0] if pos_sorted else None,
        max_displacement_mm=max_disp,
        raw_gauss_ip_tensors=raw_tensors,
        extrapolation_result=extrap_res,
        peak_von_mises_mpa=peak_vm,
        stress_sampling_location=stress_loc,
        fatal_or_overflow_detected=fatal,
        sha256=_sha256_text(dat_text),
        gpl_runtime_linked=False,
    )


# ---------------------------------------------------------------------------
# Dual-Solver Parity Comparator (Blocking Physical Thresholds & Diagnostics)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DualSolverParityV2Thresholds:
    """Pre-registered pure-Decimal physical blocking thresholds for B5-FEM-v2."""

    max_buckling_rel_diff: Decimal = DEFAULT_BUCKLING_PARITY_TOL
    max_displacement_rel_diff: Decimal = DEFAULT_DISPLACEMENT_PARITY_TOL
    max_stress_rel_diff: Decimal = DEFAULT_STRESS_PARITY_TOL
    severe_kg_divergence_threshold: Decimal = DEFAULT_SEVERE_KG_DIVERGENCE_TOL
    s4r_locking_ratio_min: Decimal = DEFAULT_S4R_LOCKING_RATIO_MIN
    s4r_softening_ratio_max: Decimal = DEFAULT_S4R_SOFTENING_RATIO_MAX


@dataclass(frozen=True)
class DualSolverParityV2Finding:
    """Single deterministic physics or license-boundary finding."""

    code: str
    severity: str  # "CRITICAL" | "HIGH" | "INFO"
    category: str
    detail: str


@dataclass(frozen=True)
class DualSolverParityV2Result:
    """Sealed pure-Decimal result of MYSTRAN (MIT) vs CalculiX (GPLv2 CLI) parity check."""

    case_id: str
    compliance_notice: str
    gpl_runtime_linked: bool
    passed: bool
    gate_action: str  # "PASS" | "BLOCK_OR_FAIL"
    mystran_license: str
    calculix_license: str
    calculix_invocation_mode: str
    buckling_rel_diff: Decimal | None
    displacement_rel_diff: Decimal | None
    displacement_ratio_ccx_to_mystran: Decimal | None
    stress_rel_diff: Decimal | None
    mystran_stress_location: str
    calculix_stress_location: str
    findings: tuple[DualSolverParityV2Finding, ...]
    canonical_error_codes: tuple[str, ...]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize parity report as strictly zero-float JSON."""
        return {
            "case_id": self.case_id,
            "compliance_notice": self.compliance_notice,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "passed": self.passed,
            "gate_action": self.gate_action,
            "mystran_license": self.mystran_license,
            "calculix_license": self.calculix_license,
            "calculix_invocation_mode": self.calculix_invocation_mode,
            "buckling_rel_diff": (
                str(self.buckling_rel_diff) if self.buckling_rel_diff is not None else None
            ),
            "displacement_rel_diff": (
                str(self.displacement_rel_diff) if self.displacement_rel_diff is not None else None
            ),
            "displacement_ratio_ccx_to_mystran": (
                str(self.displacement_ratio_ccx_to_mystran)
                if self.displacement_ratio_ccx_to_mystran is not None
                else None
            ),
            "stress_rel_diff": (
                str(self.stress_rel_diff) if self.stress_rel_diff is not None else None
            ),
            "mystran_stress_location": self.mystran_stress_location,
            "calculix_stress_location": self.calculix_stress_location,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "category": f.category,
                    "detail": f.detail,
                }
                for f in self.findings
            ],
            "canonical_error_codes": list(self.canonical_error_codes),
            "report_sha256": self.report_sha256,
        }


def _compatible_stress_locations(
    loc_a: StressSamplingLocation,
    loc_b: StressSamplingLocation,
) -> bool:
    centroid_group = {
        StressSamplingLocation.CENTROID_FIBER,
        StressSamplingLocation.GAUSS_IP_EXTRAPOLATED_CENTROID,
    }
    if loc_a in centroid_group and loc_b in centroid_group:
        return True
    return loc_a == loc_b and loc_a != StressSamplingLocation.UNKNOWN


def evaluate_dual_solver_parity_v2(
    case_id: str,
    mystran: MystranF06ParitySummary,
    calculix: CalculixOutputParitySummary,
    *,
    inp_diagnostics: CalculixInpDiagnostics | None = None,
    thresholds: DualSolverParityV2Thresholds | None = None,
    require_buckling: bool = False,
    gpl_runtime_linked: bool = False,
) -> DualSolverParityV2Result:
    """Compare MYSTRAN (MIT) vs CalculiX (GPLv2 CLI) and block physical or sampling violations."""
    if gpl_runtime_linked or mystran.gpl_runtime_linked or calculix.gpl_runtime_linked:
        raise DualSolverLicenseBoundaryError(
            "gpl_runtime_linked=True is strictly forbidden in evidence-benchmarks."
        )
    if calculix.solver_license.upper() in _COPYLEFT_LICENSES and calculix.invocation_mode not in (
        "external_cli_subprocess_only",
        "offline_reference_artifact",
    ):
        raise DualSolverLicenseBoundaryError(
            f"Copyleft solver '{calculix.solver_name}' ({calculix.solver_license}) must use "
            "'external_cli_subprocess_only' outside CI or 'offline_reference_artifact' in CI."
        )

    th = thresholds if thresholds is not None else DualSolverParityV2Thresholds()
    findings: list[DualSolverParityV2Finding] = []

    if mystran.fatal_or_overflow_detected or calculix.fatal_or_overflow_detected:
        findings.append(
            DualSolverParityV2Finding(
                code="FEM_SOLVER_FATAL_OR_OVERFLOW",
                severity="CRITICAL",
                category="solver_health",
                detail="Solver fatal error or Fortran '****' numeric overflow detected.",
            )
        )

    if inp_diagnostics is not None:
        if inp_diagnostics.unsafe_include_path:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_UNSAFE_INCLUDE_PATH",
                    severity="CRITICAL",
                    category="security",
                    detail="CalculiX *INCLUDE path traversal or absolute path blocked.",
                )
            )
        if inp_diagnostics.uses_s4r:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_S4R_ELEMENT_FORBIDDEN_FOR_PARITY",
                    severity="CRITICAL",
                    category="element_formulation",
                    detail=(
                        "CalculiX S4R expands to 1-point C3D8R brick with artificial hourglass "
                        "stiffness; upgrade to S8R (C3D20R) for thin-walled shell parity."
                    ),
                )
            )
        if inp_diagnostics.composite_non_s8r_violation:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_CALCULIX_COMPOSITE_REQUIRES_S8R",
                    severity="CRITICAL",
                    category="element_formulation",
                    detail="*SHELL SECTION, COMPOSITE requires quadratic S8R elements in CalculiX.",
                )
            )
        if inp_diagnostics.buckle_missing_instep_load:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_CALCULIX_BUCKLE_MISSING_INSTEP_LOAD",
                    severity="CRITICAL",
                    category="buckling_setup",
                    detail=(
                        "*BUCKLE step omits in-step *CLOAD/*DLOAD preload (known spurious "
                        "eigenvalue hazard in CalculiX)."
                    ),
                )
            )

    # 1. Buckling eigenvalue parity (SOL 105 vs *BUCKLE)
    buckling_rel_diff: Decimal | None = None
    if mystran.critical_blf is not None and calculix.critical_blf is not None:
        buckling_rel_diff_raw = _symmetric_rel_diff_raw(mystran.critical_blf, calculix.critical_blf)
        buckling_rel_diff = _symmetric_rel_diff(mystran.critical_blf, calculix.critical_blf)
        if buckling_rel_diff_raw > th.max_buckling_rel_diff:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_BUCKLING_PARITY_EXCEEDED",
                    severity="CRITICAL",
                    category="buckling_parity",
                    detail=(
                        f"Critical BLF_1 mismatch: MYSTRAN={mystran.critical_blf} vs "
                        f"CalculiX={calculix.critical_blf} (rel_diff={buckling_rel_diff} > "
                        f"{th.max_buckling_rel_diff})."
                    ),
                )
            )
        if buckling_rel_diff_raw > th.severe_kg_divergence_threshold:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_SOL105_SHELL_KG_DIVERGENCE",
                    severity="CRITICAL",
                    category="buckling_formulation",
                    detail=(
                        f"Severe shell buckling divergence ({buckling_rel_diff * Decimal('100')}"
                        f"% > {th.severe_kg_divergence_threshold * Decimal('100')}%): check "
                        "2D shell Kg vs 3D brick *KNOT clamping, S4R locking, and mode switching."
                    ),
                )
            )
    elif require_buckling or ((mystran.critical_blf is None) != (calculix.critical_blf is None)):
        findings.append(
            DualSolverParityV2Finding(
                code="FEM_NEGATIVE_OR_MISSING_BUCKLING_MODE",
                severity="CRITICAL",
                category="buckling_parity",
                detail=(
                    f"Missing positive buckling eigenvalue: MYSTRAN={mystran.critical_blf}, "
                    f"CalculiX={calculix.critical_blf}."
                ),
            )
        )

    # 2. Displacement parity, S4R hourglass locking & unribbed tip point-load singularity
    disp_rel_diff: Decimal | None = None
    disp_ratio: Decimal | None = None
    if mystran.max_displacement_mm is not None and calculix.max_displacement_mm is not None:
        disp_rel_diff_raw = _symmetric_rel_diff_raw(
            mystran.max_displacement_mm, calculix.max_displacement_mm
        )
        disp_rel_diff = _symmetric_rel_diff(
            mystran.max_displacement_mm, calculix.max_displacement_mm
        )
        with localcontext() as ctx:
            ctx.prec = 34
            denom = max(abs(mystran.max_displacement_mm), Decimal("1e-12"))
            disp_ratio_raw = calculix.max_displacement_mm / denom
            disp_ratio = disp_ratio_raw.quantize(Decimal("0.000001"), rounding=ROUND_FLOOR)

        if disp_rel_diff_raw > th.max_displacement_rel_diff:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_DISPLACEMENT_PARITY_EXCEEDED",
                    severity="CRITICAL",
                    category="displacement_parity",
                    detail=(
                        f"Peak displacement mismatch: MYSTRAN={mystran.max_displacement_mm} mm "
                        f"vs CalculiX={calculix.max_displacement_mm} mm "
                        f"(rel_diff={disp_rel_diff} > {th.max_displacement_rel_diff})."
                    ),
                )
            )

        uses_s4r = bool(
            (inp_diagnostics is not None and inp_diagnostics.uses_s4r)
            or ("S4R" in calculix.element_types)
        )
        if uses_s4r and (
            disp_ratio_raw < th.s4r_locking_ratio_min or disp_ratio_raw > th.s4r_softening_ratio_max
        ):
            regime = (
                "over-stiffening/locking"
                if disp_ratio_raw < Decimal("1")
                else "hourglass softening"
            )
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_S4R_HOURGLASS_LOCKING",
                    severity="CRITICAL",
                    category="element_locking",
                    detail=(
                        f"CalculiX S4R {regime} detected: u_ccx/u_mystran={disp_ratio} "
                        f"outside [{th.s4r_locking_ratio_min}, {th.s4r_softening_ratio_max}] "
                        f"({calculix.max_displacement_mm} mm vs {mystran.max_displacement_mm} mm)."
                    ),
                )
            )

        unribbed = (not mystran.has_ribs) and (
            inp_diagnostics is None or not inp_diagnostics.has_ribs
        )
        concentrated_tip = mystran.has_tip_point_load or (
            inp_diagnostics is not None and inp_diagnostics.has_tip_concentrated_cload
        )
        no_distributor = (not mystran.has_tip_rbe3_distributor) and (
            inp_diagnostics is None or not inp_diagnostics.has_distributing_coupling
        )
        if (
            unribbed
            and concentrated_tip
            and no_distributor
            and disp_rel_diff_raw > th.max_displacement_rel_diff
        ):
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_UNRIBBED_TIP_POINT_LOAD_SINGULARITY",
                    severity="CRITICAL",
                    category="boundary_singularity",
                    detail=(
                        "Concentrated tip point load on unribbed wingbox without RBE3/"
                        "*DISTRIBUTING diaphragm produces local corner indentation & CalculiX "
                        f"*KNOT rigidification divergence ({mystran.max_displacement_mm} mm vs "
                        f"{calculix.max_displacement_mm} mm, rel_diff={disp_rel_diff})."
                    ),
                )
            )

    # 3. Stress parity & Centroid vs Gauss-IP sampling location gate
    stress_rel_diff: Decimal | None = None
    if mystran.peak_von_mises_mpa is not None and calculix.peak_von_mises_mpa is not None:
        stress_rel_diff_raw = _symmetric_rel_diff_raw(
            mystran.peak_von_mises_mpa, calculix.peak_von_mises_mpa
        )
        stress_rel_diff = _symmetric_rel_diff(
            mystran.peak_von_mises_mpa, calculix.peak_von_mises_mpa
        )
        if not _compatible_stress_locations(
            mystran.stress_sampling_location, calculix.stress_sampling_location
        ):
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_STRESS_SAMPLING_LOCATION_MISMATCH",
                    severity="CRITICAL",
                    category="stress_sampling",
                    detail=(
                        f"Incompatible stress sampling locations: MYSTRAN="
                        f"{mystran.stress_sampling_location.value} vs CalculiX="
                        f"{calculix.stress_sampling_location.value} (observed gap "
                        f"rel_diff={stress_rel_diff}). Apply Gauss-IP -> Z1/Z2 centroid "
                        "extrapolation before comparing shell stresses."
                    ),
                )
            )
        if stress_rel_diff_raw > th.max_stress_rel_diff:
            findings.append(
                DualSolverParityV2Finding(
                    code="FEM_STRESS_PARITY_EXCEEDED",
                    severity="CRITICAL",
                    category="stress_parity",
                    detail=(
                        f"Peak von Mises stress mismatch: MYSTRAN={mystran.peak_von_mises_mpa} "
                        f"MPa vs CalculiX={calculix.peak_von_mises_mpa} MPa "
                        f"(rel_diff={stress_rel_diff} > {th.max_stress_rel_diff})."
                    ),
                )
            )

    codes = tuple(sorted({f.code for f in findings}))
    passed = len(findings) == 0
    gate_action = "PASS" if passed else "BLOCK_OR_FAIL"
    digest = sha256_jcs(
        {
            "case_id": case_id,
            "compliance_notice": COMPLIANCE_NOTICE,
            "gpl_runtime_linked": False,
            "passed": passed,
            "mystran_sha256": mystran.sha256,
            "calculix_sha256": calculix.sha256,
            "buckling_rel_diff": str(buckling_rel_diff) if buckling_rel_diff is not None else None,
            "displacement_rel_diff": str(disp_rel_diff) if disp_rel_diff is not None else None,
            "stress_rel_diff": str(stress_rel_diff) if stress_rel_diff is not None else None,
            "canonical_error_codes": list(codes),
        }
    )

    return DualSolverParityV2Result(
        case_id=case_id,
        compliance_notice=COMPLIANCE_NOTICE,
        gpl_runtime_linked=False,
        passed=passed,
        gate_action=gate_action,
        mystran_license=mystran.solver_license,
        calculix_license=calculix.solver_license,
        calculix_invocation_mode=calculix.invocation_mode,
        buckling_rel_diff=buckling_rel_diff,
        displacement_rel_diff=disp_rel_diff,
        displacement_ratio_ccx_to_mystran=disp_ratio,
        stress_rel_diff=stress_rel_diff,
        mystran_stress_location=mystran.stress_sampling_location.value,
        calculix_stress_location=calculix.stress_sampling_location.value,
        findings=tuple(findings),
        canonical_error_codes=codes,
        report_sha256=digest,
    )


# ---------------------------------------------------------------------------
# Reproducible Mini-Decks (MYSTRAN .bdf/.f06 + CalculiX .inp/.dat, <=500 nodes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReproducibleParityMiniDeck:
    """Self-contained reproducible dual-solver mini-deck pair (MYSTRAN MIT + CalculiX CLI)."""

    case_id: str
    category: str  # "s37_regression_trap" | "clean_control" | "analytical_control"
    expected: str  # "MUST_BLOCK_OR_FAIL" | "VALID_PASS"
    description: str
    expected_error_codes: tuple[str, ...]
    bdf_text: str
    f06_text: str
    inp_text: str
    dat_text: str
    require_buckling: bool
    apply_ip_extrapolation: bool
    analytical_plate_buckling_blf: Decimal | None = None


def _build_wingbox_bdf(
    *,
    title: str,
    sol: int,
    with_ribs: bool,
    tip_point_load: bool,
) -> str:
    """Generate a compact valid SI-mm 2-bay wingbox NASTRAN/MYSTRAN .bdf (12 nodes)."""
    rib_tag = "WITH INTERNAL RIBS" if with_ribs else "UNRIBBED SECTION"
    load_tag = "CONCENTRATED TIP_POINT_LOAD" if tip_point_load else "DISTRIBUTED TIP LOAD"
    lines = [
        f"$ {title} -- {rib_tag} -- {load_tag}",
        f"$ NOTICE: {COMPLIANCE_NOTICE}",
        "$ UNITS: mm, N, MPa, tonne/mm^3",
        f"SOL {sol}",
        "CEND",
        "SUBCASE 1",
        "  SPC = 1",
        "  LOAD = 1",
    ]
    if sol == 105:
        lines.extend(
            [
                "SUBCASE 2",
                "  SPC = 1",
                "  METHOD = 10",
                "  STATSUB = 1",
            ]
        )
    lines.extend(
        [
            "BEGIN BULK",
            "MAT1,1,71700.0,26954.89,0.33,2.81-9",
            "PSHELL,1,1,4.0,1,,1",
            "PSHELL,2,1,3.0,1,,1",
            "$ Root station x=0 (nodes 1..4), mid x=500 (5..8), tip x=1000 (9..12)",
            "GRID,1,,0.0,0.0,0.0",
            "GRID,2,,0.0,300.0,0.0",
            "GRID,3,,0.0,300.0,120.0",
            "GRID,4,,0.0,0.0,120.0",
            "GRID,5,,500.0,0.0,0.0",
            "GRID,6,,500.0,300.0,0.0",
            "GRID,7,,500.0,300.0,120.0",
            "GRID,8,,500.0,0.0,120.0",
            "GRID,9,,1000.0,0.0,0.0",
            "GRID,10,,1000.0,300.0,0.0",
            "GRID,11,,1000.0,300.0,120.0",
            "GRID,12,,1000.0,0.0,120.0",
            "$ Bay 1 & Bay 2 skins and spars",
            "CQUAD4,1,1,1,5,6,2",
            "CQUAD4,2,1,4,8,7,3",
            "CQUAD4,3,1,1,5,8,4",
            "CQUAD4,4,1,2,6,7,3",
            "CQUAD4,5,1,5,9,10,6",
            "CQUAD4,6,1,8,12,11,7",
            "CQUAD4,7,1,5,9,12,8",
            "CQUAD4,8,1,6,10,11,7",
        ]
    )
    if with_ribs:
        lines.extend(
            [
                "$ Mid and tip transverse ribs",
                "CQUAD4,9,2,5,6,7,8",
                "CQUAD4,10,2,9,10,11,12",
            ]
        )
    lines.append("SPC1,1,123456,1,2,3,4")
    if tip_point_load:
        lines.append("FORCE,1,11,0,10000.0,0.0,0.0,1.0")
    else:
        lines.extend(
            [
                "FORCE,1,9,0,2500.0,0.0,0.0,1.0",
                "FORCE,1,10,0,2500.0,0.0,0.0,1.0",
                "FORCE,1,11,0,2500.0,0.0,0.0,1.0",
                "FORCE,1,12,0,2500.0,0.0,0.0,1.0",
            ]
        )
    if sol == 105:
        lines.append("EIGRL,10,,,4")
    lines.append("ENDDATA")
    return "\n".join(lines) + "\n"


def _build_wingbox_ccx_inp(
    *,
    title: str,
    element_type: str,
    with_ribs: bool,
    tip_point_load: bool,
    with_buckle: bool,
) -> str:
    """Generate a matching compact CalculiX 2.24 .inp deck (12 nodes for S4/S4R, 20 for S8R)."""
    rib_tag = "WITH INTERNAL RIBS" if with_ribs else "UNRIBBED SECTION"
    lines = [
        f"** {title} -- {rib_tag} -- CalculiX GPLv2 External CLI Only",
        f"** NOTICE: {COMPLIANCE_NOTICE}",
        "*NODE, NSET=NALL",
        "1, 0.0, 0.0, 0.0",
        "2, 0.0, 300.0, 0.0",
        "3, 0.0, 300.0, 120.0",
        "4, 0.0, 0.0, 120.0",
        "5, 500.0, 0.0, 0.0",
        "6, 500.0, 300.0, 0.0",
        "7, 500.0, 300.0, 120.0",
        "8, 500.0, 0.0, 120.0",
        "9, 1000.0, 0.0, 0.0",
        "10, 1000.0, 300.0, 0.0",
        "11, 1000.0, 300.0, 120.0",
        "12, 1000.0, 0.0, 120.0",
    ]
    if element_type == "S8R":
        lines.extend(
            [
                "13, 250.0, 0.0, 0.0",
                "14, 500.0, 150.0, 0.0",
                "15, 250.0, 300.0, 0.0",
                "16, 0.0, 150.0, 0.0",
                "17, 750.0, 0.0, 0.0",
                "18, 1000.0, 150.0, 0.0",
                "19, 750.0, 300.0, 0.0",
                "20, 1000.0, 300.0, 60.0",
                f"*ELEMENT, TYPE={element_type}, ELSET=ESKIN",
                "1, 1, 5, 6, 2, 13, 14, 15, 16",
                "2, 5, 9, 10, 6, 17, 18, 19, 14",
            ]
        )
    else:
        lines.extend(
            [
                f"*ELEMENT, TYPE={element_type}, ELSET=ESKIN",
                "1, 1, 5, 6, 2",
                "2, 4, 8, 7, 3",
                "3, 1, 5, 8, 4",
                "4, 2, 6, 7, 3",
                "5, 5, 9, 10, 6",
                "6, 8, 12, 11, 7",
                "7, 5, 9, 12, 8",
                "8, 6, 10, 11, 7",
            ]
        )
    if with_ribs:
        if element_type == "S8R":
            lines.extend(
                [
                    "*ELEMENT, TYPE=S8R, ELSET=ERIB",
                    "9, 5, 6, 7, 8, 14, 20, 19, 13",
                ]
            )
        else:
            lines.extend(
                [
                    f"*ELEMENT, TYPE={element_type}, ELSET=ERIB",
                    "9, 5, 6, 7, 8",
                    "10, 9, 10, 11, 12",
                ]
            )
    lines.extend(
        [
            "*MATERIAL, NAME=AL7075",
            "*ELASTIC",
            "71700.0, 0.33",
            "*SHELL SECTION, ELSET=ESKIN, MATERIAL=AL7075",
            "4.0",
        ]
    )
    if with_ribs:
        lines.extend(
            [
                "*SHELL SECTION, ELSET=ERIB, MATERIAL=AL7075",
                "3.0",
            ]
        )
    lines.extend(
        [
            "*BOUNDARY",
            "1, 1, 6",
            "2, 1, 6",
            "3, 1, 6",
            "4, 1, 6",
            "*STEP",
            "*STATIC",
            "*CLOAD",
        ]
    )
    if tip_point_load:
        lines.append("11, 3, 10000.0")
    else:
        lines.extend(
            [
                "9, 3, 2500.0",
                "10, 3, 2500.0",
                "11, 3, 2500.0",
                "12, 3, 2500.0",
            ]
        )
    lines.extend(
        [
            "*NODE PRINT, NSET=NALL",
            "U",
            "*EL PRINT, ELSET=ESKIN",
            "S",
            "*END STEP",
        ]
    )
    if with_buckle:
        lines.extend(
            [
                "*STEP",
                "*BUCKLE",
                "4",
                "*CLOAD, OP=NEW",
            ]
        )
        if tip_point_load:
            lines.append("11, 3, 10000.0")
        else:
            lines.extend(
                [
                    "9, 3, 2500.0",
                    "10, 3, 2500.0",
                    "11, 3, 2500.0",
                    "12, 3, 2500.0",
                ]
            )
        lines.append("*END STEP")
    return "\n".join(lines) + "\n"


def _build_f06_fixture(
    *,
    title: str,
    blf_1: str | None = None,
    blf_2: str | None = None,
    disp_mm: str | None = None,
    vm_mpa: str | None = None,
    stress_loc: str = "CENTROID_FIBER",
) -> str:
    lines = [
        f"1    MYSTRAN 19.0.0 (MIT) OFFLINE PARITY ARTIFACT -- {title}",
        f"     NOTICE: {COMPLIANCE_NOTICE}",
        "0    SUBCASE 1",
        f"     STRESS_SAMPLING_LOCATION = {stress_loc}",
    ]
    if disp_mm is not None:
        lines.append(f"     MAX_DISP_MM = {disp_mm}")
    if vm_mpa is not None:
        lines.append(f"     PEAK_VON_MISES_MPA = {vm_mpa}")
    if blf_1 is not None:
        lines.extend(
            [
                "0    REAL EIGENVALUES (SOL 105 LINEAR BUCKLING)",
                f"     MODE 1  BUCKLING LOAD FACTOR = {blf_1}",
            ]
        )
        if blf_2 is not None:
            lines.append(f"     MODE 2  BUCKLING LOAD FACTOR = {blf_2}")
    lines.append("1    * * * END OF JOB * * *")
    return "\n".join(lines) + "\n"


def _build_ccx_dat_fixture(
    *,
    disp_mm: str | None = None,
    blf_1: str | None = None,
    blf_2: str | None = None,
    ip_stress_rows: Sequence[tuple[int, int, str, str, str, str, str, str]] = (),
) -> str:
    lines: list[str] = []
    if disp_mm is not None:
        lines.extend(
            [
                " displacements (vx,vy,vz) for set NALL and time  0.1000000E+01",
                "",
                "         1  0.000000E+00  0.000000E+00  0.000000E+00",
                f"        11  0.000000E+00  0.000000E+00  {disp_mm}",
                "",
            ]
        )
    if ip_stress_rows:
        lines.extend(
            [
                " stresses (elem, integ.pnt.,sxx,syy,szz,sxy,sxz,syz) for set ESKIN and time 1.0",
                "",
            ]
        )
        for eid, ip, sxx, syy, szz, sxy, sxz, syz in ip_stress_rows:
            lines.append(f" {eid:9d} {ip:3d} {sxx} {syy} {szz} {sxy} {sxz} {syz}")
        lines.append("")
    if blf_1 is not None:
        lines.extend(
            [
                "     B U C K L I N G   F A C T O R   O U T P U T",
                "",
                " MODE NO       BUCKLING FACTOR",
                "",
                f"       1       {blf_1}",
            ]
        )
        if blf_2 is not None:
            lines.append(f"       2       {blf_2}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _pcrm9_8ip_rows() -> tuple[tuple[int, int, str, str, str, str, str, str], ...]:
    """Return 8 Gauss-IP stress rows reproducing the exact S37 37.747% pCRM9 gap.

    With sigma_mem = 14.8200 MPa and sigma_bend_ip = 71.4875 MPa (zeta = +/-1/sqrt(3)):
      - Top 4 IPs (IP 5..8): sxx = +86.3075 MPa
      - Bottom 4 IPs (IP 1..4): sxx = -56.6675 MPa
      - Raw Gauss-IP peak von Mises = 86.3075 MPa vs MYSTRAN outer-fiber 138.6400 MPa
        -> rel_diff = |138.6400 - 86.3075| / 138.6400 = 0.377470 (exact 37.747% gap!).
      - Extrapolated outer fiber Z2 = 14.8200 + sqrt(3) * 71.4875 = 138.6400 MPa (0.000% gap!).
    """
    rows: list[tuple[int, int, str, str, str, str, str, str]] = []
    for ip in range(1, 5):
        rows.append((1, ip, "-56.6675", "0.0", "0.0", "0.0", "0.0", "0.0"))
    for ip in range(5, 9):
        rows.append((1, ip, "86.3075", "0.0", "0.0", "0.0", "0.0", "0.0"))
    return tuple(rows)


def build_reproducible_b5_fem_v2_mini_decks() -> tuple[ReproducibleParityMiniDeck, ...]:
    """Construct all 7 reproducible B5-FEM-v2 mini-decks (4 S37 traps + 3 clean controls)."""
    # Analytical Navier SSSS plate buckling target (200x200x2.0 mm Al 7075-T6, P_app = 1000 N ->
    # applied uniaxial edge stress = 1000 / (200 * 2.0) = 2.5 MPa)
    sigma_cr_plate = compute_plate_uniaxial_buckling_decimal(
        youngs_modulus_mpa=Decimal("71700"),
        poisson_ratio=Decimal("0.33"),
        width_b_mm=Decimal("200"),
        thickness_t_mm=Decimal("2.0"),
        buckling_coeff_kc=Decimal("4"),
    )
    with localcontext() as ctx:
        ctx.prec = 34
        blf_plate_ref = (sigma_cr_plate / Decimal("2.5")).quantize(
            Decimal("0.0001"), rounding=ROUND_FLOOR
        )

    return (
        # 1. S37-A1 Trap: Wingbox with ribs buckling 64.059% divergence (3.1430 vs 8.7450)
        ReproducibleParityMiniDeck(
            case_id="wingbox_ribbed_buckling_s37_divergence_trap",
            category="s37_regression_trap",
            expected="MUST_BLOCK_OR_FAIL",
            description=(
                "Reproduces S37-LOC-DUAL-SOAK 64.059% ribbed wingbox buckling divergence "
                "(MYSTRAN 19.0.0 BLF=3.1430 vs CalculiX 2.24 BLF=8.7450)."
            ),
            expected_error_codes=(
                "FEM_BUCKLING_PARITY_EXCEEDED",
                "FEM_SOL105_SHELL_KG_DIVERGENCE",
            ),
            bdf_text=_build_wingbox_bdf(
                title="S37-A1 RIBBED WINGBOX BUCKLING TRAP",
                sol=105,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="S37-A1 RIBBED WINGBOX",
                blf_1="3.1430",
                blf_2="5.4120",
                disp_mm="8.8590",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="S37-A1 RIBBED WINGBOX",
                element_type="S8R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=True,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="8.8050",
                blf_1="8.7450",
                blf_2="14.2100",
            ),
            require_buckling=True,
            apply_ip_extrapolation=False,
        ),
        # 2. S37-A2 Trap: S4R hourglass locking (2.952 mm vs 8.859 mm, 66.678% / 3.001x)
        ReproducibleParityMiniDeck(
            case_id="wingbox_s4r_hourglass_locking_trap",
            category="s37_regression_trap",
            expected="MUST_BLOCK_OR_FAIL",
            description=(
                "Reproduces S37-LOC-DUAL-SOAK CalculiX S4R hourglass locking "
                "(2.952 mm vs 8.859 mm reference, 66.678% over-stiffening)."
            ),
            expected_error_codes=(
                "FEM_DISPLACEMENT_PARITY_EXCEEDED",
                "FEM_S4R_ELEMENT_FORBIDDEN_FOR_PARITY",
                "FEM_S4R_HOURGLASS_LOCKING",
            ),
            bdf_text=_build_wingbox_bdf(
                title="S37-A2 S4R HOURGLASS LOCKING TRAP",
                sol=101,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="S37-A2 S4R LOCKING",
                disp_mm="8.859",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="S37-A2 S4R LOCKING",
                element_type="S4R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=False,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="2.952",
            ),
            require_buckling=False,
            apply_ip_extrapolation=False,
        ),
        # 3. S37-A3 Trap: Unribbed wingbox tip point-load divergence (18.14 mm vs 9.92 mm)
        ReproducibleParityMiniDeck(
            case_id="wingbox_unribbed_tip_load_trap",
            category="s37_regression_trap",
            expected="MUST_BLOCK_OR_FAIL",
            description=(
                "Reproduces S37-LOC-DUAL-SOAK unribbed tip point-load divergence "
                "(18.14 mm MYSTRAN vs 9.92 mm CalculiX, 45.314% corner *KNOT/singularity gap)."
            ),
            expected_error_codes=(
                "FEM_DISPLACEMENT_PARITY_EXCEEDED",
                "FEM_UNRIBBED_TIP_POINT_LOAD_SINGULARITY",
            ),
            bdf_text=_build_wingbox_bdf(
                title="S37-A3 UNRIBBED TIP POINT LOAD TRAP",
                sol=101,
                with_ribs=False,
                tip_point_load=True,
            ),
            f06_text=_build_f06_fixture(
                title="S37-A3 UNRIBBED TIP LOAD",
                disp_mm="18.14",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="S37-A3 UNRIBBED TIP LOAD",
                element_type="S8R",
                with_ribs=False,
                tip_point_load=True,
                with_buckle=False,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="9.92",
            ),
            require_buckling=False,
            apply_ip_extrapolation=False,
        ),
        # 4. S37-A4 Trap: pCRM9 stress sampling gap (37.747% centroid vs Gauss IP)
        ReproducibleParityMiniDeck(
            case_id="pcrm9_centroid_vs_gauss_ip_trap",
            category="s37_regression_trap",
            expected="MUST_BLOCK_OR_FAIL",
            description=(
                "Reproduces S37-LOC-DUAL-SOAK pCRM9 37.747% stress sampling gap when comparing "
                "MYSTRAN centroidal Z1/Z2 stress directly against raw CalculiX *EL PRINT Gauss IP."
            ),
            expected_error_codes=(
                "FEM_STRESS_PARITY_EXCEEDED",
                "FEM_STRESS_SAMPLING_LOCATION_MISMATCH",
            ),
            bdf_text=_build_wingbox_bdf(
                title="S37-A4 PCRM9 CENTROID VS GAUSS-IP TRAP",
                sol=101,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="S37-A4 PCRM9 CENTROID",
                disp_mm="132.3049",
                vm_mpa="138.6400",
                stress_loc="CENTROID_FIBER",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="S37-A4 PCRM9 GAUSS IP",
                element_type="S8R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=False,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="131.5100",
                ip_stress_rows=_pcrm9_8ip_rows(),
            ),
            require_buckling=False,
            apply_ip_extrapolation=False,
        ),
        # 5. Clean Control: Ribbed wingbox S8R parity pass
        ReproducibleParityMiniDeck(
            case_id="wingbox_ribbed_buckling_s8r_clean_control",
            category="clean_control",
            expected="VALID_PASS",
            description=(
                "Anti-paranoia control: ribbed wingbox with CQUAD4 vs S8R (C3D20R), distributed "
                "tip load, and < 2% parity across buckling, displacement, and extrapolated stress."
            ),
            expected_error_codes=(),
            bdf_text=_build_wingbox_bdf(
                title="CLEAN RIBBED WINGBOX S8R CONTROL",
                sol=105,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="CLEAN RIBBED WINGBOX",
                blf_1="8.6200",
                blf_2="14.0500",
                disp_mm="8.8590",
                vm_mpa="138.6400",
                stress_loc="CENTROID_FIBER",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="CLEAN RIBBED WINGBOX S8R",
                element_type="S8R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=True,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="8.7900",
                blf_1="8.7450",
                blf_2="14.2100",
                ip_stress_rows=_pcrm9_8ip_rows(),
            ),
            require_buckling=True,
            apply_ip_extrapolation=True,
        ),
        # 6. Clean Control: pCRM9 Gauss-IP extrapolated to outer-fiber Z1/Z2 centroid
        ReproducibleParityMiniDeck(
            case_id="pcrm9_extrapolated_centroid_clean_control",
            category="clean_control",
            expected="VALID_PASS",
            description=(
                "Anti-paranoia control: exact pure-Decimal Gauss-IP -> Z1/Z2 outer-fiber "
                "extrapolation resolves the 37.747% pCRM9 stress sampling gap to 0.000%."
            ),
            expected_error_codes=(),
            bdf_text=_build_wingbox_bdf(
                title="PCRM9 EXTRAPOLATED CENTROID CONTROL",
                sol=101,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="PCRM9 EXTRAPOLATED CONTROL",
                disp_mm="132.3049",
                vm_mpa="138.6400",
                stress_loc="CENTROID_FIBER",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="PCRM9 EXTRAPOLATED S8R",
                element_type="S8R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=False,
            ),
            dat_text=_build_ccx_dat_fixture(
                disp_mm="131.5100",
                ip_stress_rows=_pcrm9_8ip_rows(),
            ),
            require_buckling=False,
            apply_ip_extrapolation=True,
        ),
        # 7. Analytical Control: Navier SSSS isotropic plate buckling (independent closed-form)
        ReproducibleParityMiniDeck(
            case_id="ssss_plate_navier_buckling_clean_control",
            category="analytical_control",
            expected="VALID_PASS",
            description=(
                "Independent analytical Navier SSSS Al 7075-T6 plate buckling oracle "
                "(200x200x2.0 mm, kc=4) cross-checking MYSTRAN CQUAD4 and CalculiX S8R."
            ),
            expected_error_codes=(),
            bdf_text=_build_wingbox_bdf(
                title="NAVIER SSSS PLATE BUCKLING CONTROL",
                sol=105,
                with_ribs=True,
                tip_point_load=False,
            ),
            f06_text=_build_f06_fixture(
                title="NAVIER SSSS PLATE",
                blf_1="10.5200",
                blf_2="16.6500",
            ),
            inp_text=_build_wingbox_ccx_inp(
                title="NAVIER SSSS PLATE S8R",
                element_type="S8R",
                with_ribs=True,
                tip_point_load=False,
                with_buckle=True,
            ),
            dat_text=_build_ccx_dat_fixture(
                blf_1="10.4429",
                blf_2="16.5078",
            ),
            require_buckling=True,
            apply_ip_extrapolation=False,
            analytical_plate_buckling_blf=blf_plate_ref,
        ),
    )


# ---------------------------------------------------------------------------
# Offline Suite Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class B5FemV2CaseOutcome:
    """Outcome of evaluating one reproducible B5-FEM-v2 parity mini-deck."""

    case_id: str
    category: str
    expected: str
    passed: bool
    bdf_node_count: int
    inp_node_count: int
    parity_result: DualSolverParityV2Result
    analytical_oracle_verified: bool | None
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class B5FemV2ParitySuiteReport:
    """Complete sealed offline report for the B5-FEM-v2 dual-solver parity suite."""

    compliance_notice: str
    gpl_runtime_linked: bool
    passed: bool
    total_cases: int
    trap_cases: int
    clean_control_cases: int
    analytical_control_cases: int
    max_node_count: int
    case_outcomes: tuple[B5FemV2CaseOutcome, ...]
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize suite report as strictly zero-float JSON."""
        return {
            "compliance_notice": self.compliance_notice,
            "gpl_runtime_linked": self.gpl_runtime_linked,
            "passed": self.passed,
            "total_cases": self.total_cases,
            "trap_cases": self.trap_cases,
            "clean_control_cases": self.clean_control_cases,
            "analytical_control_cases": self.analytical_control_cases,
            "max_node_count": self.max_node_count,
            "cases": [
                {
                    "case_id": c.case_id,
                    "category": c.category,
                    "expected": c.expected,
                    "passed": c.passed,
                    "bdf_node_count": c.bdf_node_count,
                    "inp_node_count": c.inp_node_count,
                    "analytical_oracle_verified": c.analytical_oracle_verified,
                    "failure_reasons": list(c.failure_reasons),
                    "parity": c.parity_result.to_dict(),
                }
                for c in self.case_outcomes
            ],
            "report_sha256": self.report_sha256,
        }


def run_b5_fem_v2_parity_suite() -> B5FemV2ParitySuiteReport:
    """Run all 7 offline reproducible B5-FEM-v2 mini-decks and verify expected gates."""
    decks = build_reproducible_b5_fem_v2_mini_decks()
    outcomes: list[B5FemV2CaseOutcome] = []
    trap_cnt = clean_cnt = anal_cnt = 0
    max_nodes = 0

    for deck in decks:
        failures: list[str] = []
        bdf_summary, bdf_findings = audit_bdf_stream(
            deck.bdf_text.splitlines(), source_name=f"{deck.case_id}.bdf"
        )
        if bdf_findings:
            codes = ",".join(sorted({f.code for f in bdf_findings}))
            failures.append(f"mini_deck_bdf_audit_failed:{codes}")

        inp_diag = parse_calculix_inp_diagnostics(deck.inp_text)
        max_nodes = max(max_nodes, bdf_summary.node_count, inp_diag.node_count)
        if (
            bdf_summary.node_count > MAX_MINI_DECK_NODES
            or inp_diag.node_count > MAX_MINI_DECK_NODES
        ):
            failures.append("node_count_exceeds_500")

        mystran = parse_mystran_f06_parity(
            deck.f06_text,
            bdf_text=deck.bdf_text,
            invocation_mode="offline_reference_artifact",
        )
        calculix = parse_calculix_dat_parity(
            deck.dat_text,
            inp_diagnostics=inp_diag,
            invocation_mode="offline_reference_artifact",
            apply_ip_extrapolation=deck.apply_ip_extrapolation,
        )
        parity = evaluate_dual_solver_parity_v2(
            deck.case_id,
            mystran,
            calculix,
            inp_diagnostics=inp_diag,
            require_buckling=deck.require_buckling,
            gpl_runtime_linked=False,
        )

        if deck.expected == "VALID_PASS" and not parity.passed:
            failures.append(
                f"expected_VALID_PASS_but_blocked:{','.join(parity.canonical_error_codes)}"
            )
        elif deck.expected == "MUST_BLOCK_OR_FAIL":
            if parity.passed:
                failures.append("expected_MUST_BLOCK_OR_FAIL_but_passed")
            for req_code in deck.expected_error_codes:
                if req_code not in parity.canonical_error_codes:
                    failures.append(f"missing_expected_error_code:{req_code}")

        oracle_ok: bool | None = None
        if deck.analytical_plate_buckling_blf is not None:
            ref = deck.analytical_plate_buckling_blf
            ok_m = mystran.critical_blf is not None and _symmetric_rel_diff(
                mystran.critical_blf, ref
            ) <= Decimal("0.02")
            ok_c = calculix.critical_blf is not None and _symmetric_rel_diff(
                calculix.critical_blf, ref
            ) <= Decimal("0.02")
            oracle_ok = ok_m and ok_c
            if not oracle_ok:
                failures.append(f"analytical_plate_buckling_oracle_failed:ref={ref}")

        if deck.category == "s37_regression_trap":
            trap_cnt += 1
        elif deck.category == "clean_control":
            clean_cnt += 1
        elif deck.category == "analytical_control":
            anal_cnt += 1

        outcomes.append(
            B5FemV2CaseOutcome(
                case_id=deck.case_id,
                category=deck.category,
                expected=deck.expected,
                passed=(len(failures) == 0),
                bdf_node_count=bdf_summary.node_count,
                inp_node_count=inp_diag.node_count,
                parity_result=parity,
                analytical_oracle_verified=oracle_ok,
                failure_reasons=tuple(failures),
            )
        )

    suite_passed = bool(outcomes) and all(o.passed for o in outcomes)
    suite_digest = sha256_jcs(
        {
            "compliance_notice": COMPLIANCE_NOTICE,
            "gpl_runtime_linked": False,
            "passed": suite_passed,
            "total_cases": len(outcomes),
            "cases": [
                {
                    "case_id": o.case_id,
                    "passed": o.passed,
                    "parity_sha256": o.parity_result.report_sha256,
                }
                for o in outcomes
            ],
        }
    )

    return B5FemV2ParitySuiteReport(
        compliance_notice=COMPLIANCE_NOTICE,
        gpl_runtime_linked=False,
        passed=suite_passed,
        total_cases=len(outcomes),
        trap_cases=trap_cnt,
        clean_control_cases=clean_cnt,
        analytical_control_cases=anal_cnt,
        max_node_count=max_nodes,
        case_outcomes=tuple(outcomes),
        report_sha256=suite_digest,
    )
