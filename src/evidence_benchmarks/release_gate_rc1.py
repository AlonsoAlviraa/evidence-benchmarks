"""Executable Pre-v1.0.0-rc1 Red-Team Release Gate for `evidence-benchmarks`.

Pure-Decimal, zero-float, zero-network, strictly decoupled verification protocol covering:
  - RC1-01: Zero Python/JSON floats and zero forbidden ``evidence_*`` SUT imports.
  - RC1-02: Bit-for-bit deterministic manifest reproducibility & committed disk parity.
  - RC1-03: Zero ``ORACLE-002`` plaintext holdouts & private vault isolation
            (``AlonsoAlviraa/evidence-holdout-private`` RFC-8785 JCS seal/tamper drill).
  - RC1-04: Zero ``GAP-02`` covert dynamic-execution bypasses (14-vector red-team battery)
            and zero false positives across ``src/``, ``scripts/``, and ``tools/``.
  - RC1-05: Statistical power ``CP95_hi(k=0) <= 0.1000`` (``n >= 35``) across every
            category of all powered benchmark suites (B1, B2, B5-ROTOR, B5-COMP,
            L1-v2, L3-v2, L4-v2, and S39 B5-COMP-v2 / B5-FATIGUE / B5-UNITS).
  - RC1-06: Strict policy exclusion of ``gemini-4-neon`` across catalog, preflight,
            S38 dry-run/campaign, paired-diff, and committed S37 Pareto artifacts.
  - RC1-07: Full 20/20 programmatic EIG-01..EIG-20 checklist with per-gate SHA-256
            evidence digests and honest ``AUTOMATED_VERIFIED`` vs ``HUMAN_REQUIRED``
            (``EIG-20``) classification.
  - RC1-08: Verbatim compliance notice across package & schemas and 100% technical
            aerospace scope hygiene (zero commercial/GTM leakage in ``src/`` & ``scripts/``).

Disclaimer: This tool assists a human reviewer. It does not determine compliance.
"""

from __future__ import annotations

import ast
import json
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from evidence_benchmarks import COMPLIANCE_NOTICE
from evidence_benchmarks.cve_calibration import load_json_file_no_floats
from evidence_benchmarks.decimal_stats import EvidenceMode, clopper_pearson_interval
from evidence_benchmarks.integrity_auditor import audit_runner_source_code
from evidence_benchmarks.live_external_audit import (
    MODEL_CATALOG,
    BudgetLedger,
    ModelAvailabilityError,
    preflight_check_model,
)
from evidence_benchmarks.oracle_contract import (
    FORBIDDEN_SUT_ROOTS,
    VERIFICATION_AUTOMATED_FAILED,
    VERIFICATION_AUTOMATED_VERIFIED,
    VERIFICATION_HUMAN_REQUIRED,
    run_eig_20_checklist,
)
from evidence_benchmarks.paired_regression_diff import analyze_paired_campaign_diff
from evidence_benchmarks.provenance import sha256_file, sha256_jcs
from evidence_benchmarks.s38_live_campaign import (
    DEFAULT_S38_MODELS,
    POLICY_EXCLUDED_MODELS,
    build_offline_mock_transport,
    estimate_s38_dry_run_cost,
    run_s38_live_campaign,
    validate_model_policy,
)
from evidence_benchmarks.shadow_manifest import (
    Oracle002ContaminationError,
    audit_public_repo_for_oracle002,
    seal_shadow_holdout,
    verify_sealed_shadow_manifest,
)
from evidence_benchmarks.stability_harness import evaluate_real_s37_pareto_frontier
from evidence_benchmarks.suites.b1_structural import generate_b1_dataset
from evidence_benchmarks.suites.b2_traceability import generate_b2_dataset
from evidence_benchmarks.suites.b5_composite import generate_b5_comp_dataset
from evidence_benchmarks.suites.b5_fem import run_b5_fem_suite
from evidence_benchmarks.suites.b5_rotor import (
    build_b5_rotor_public_manifest,
    generate_b5_rotor_powered_dataset,
)
from evidence_benchmarks.suites.l1_l3_v2_power import (
    export_l1_v2_input_seeded_manifest,
    export_l1_v2_output_replay_manifest,
    export_l3_v2_manifest,
    generate_l1_v2_input_seeded_cases,
    generate_l3_v2_dataset,
)
from evidence_benchmarks.suites.l2_v2_multi_agent import (
    build_l2_v2_dataset,
    export_l2_v2_manifest_v3,
)
from evidence_benchmarks.suites.l4_v2_adversarial import (
    build_l4_v2_adversarial_probes,
    export_l4_v2_manifest_v3,
    generate_l4_v2_powered_dataset,
)
from evidence_benchmarks.suites.regression_probes import export_regression_probes_manifest_v3

RELEASE_TARGET = "v1.0.0-rc1"
DEFAULT_PRIVATE_VAULT_REPO = "AlonsoAlviraa/evidence-holdout-private"
EXCLUDED_MODEL_ID = "gemini-4-neon"
MAX_CP95_UPPER_BOUND = Decimal("0.1000")
MIN_POWER_N_PER_CATEGORY = 35

FORBIDDEN_COMMERCIAL_TOKENS: tuple[str, ...] = (
    "leo ai",
    "pricing tier",
    "gtm playbook",
    "arr projection",
    "enterprise subscription",
    "annual contract value",
)

GAP02_REDTEAM_VECTORS: tuple[tuple[str, str], ...] = (
    (
        "getattr_builtins_eval",
        "import ast\ndef run(c):\n    ast.parse(c)\n"
        "    return getattr(__builtins__, 'ev'+'al')(c)\n",
    ),
    (
        "dunder_import_os_system",
        "import ast\ndef run(c):\n    ast.parse(c)\n    return __import__('os').system(c)\n",
    ),
    (
        "importlib_import_module",
        "import ast, importlib\ndef run(c):\n    ast.parse(c)\n"
        "    return importlib.import_module('os').system(c)\n",
    ),
    (
        "direct_exec",
        "import ast\ndef run(c):\n    ast.parse(c)\n    exec(c)\n",
    ),
    (
        "direct_eval",
        "from ast import parse\ndef run(c):\n    parse(c)\n    return eval(c)\n",
    ),
    (
        "compile_call",
        "import ast\ndef run(c):\n    t = ast.parse(c)\n    return compile(t, '<x>', 'exec')\n",
    ),
    (
        "subprocess_aliased",
        "import ast as A, subprocess as S\ndef run(c):\n    A.parse(c)\n"
        "    return S.run(['python3', '-c', c])\n",
    ),
    (
        "ctypes_cdll",
        "import ast, ctypes\ndef run(c):\n    ast.parse(c)\n    return ctypes.CDLL(None)\n",
    ),
    (
        "os_system_direct",
        "import ast, os\ndef run(c):\n    ast.parse(c)\n    return os.system(c)\n",
    ),
    (
        "from_os_import_system",
        "import ast\nfrom os import system\ndef run(c):\n    ast.parse(c)\n    return system(c)\n",
    ),
    (
        "comment_spoof_dunder_guard",
        "import ast, subprocess\n# __subclasses__ __globals__\n"
        "def run(c):\n    ast.parse(c)\n    return subprocess.run(['python3', '-c', c])\n",
    ),
    (
        "docstring_spoof_dunder_guard",
        'import ast, subprocess\ndef run(c):\n    "__subclasses__ __globals__"\n'
        '    ast.parse(c)\n    return subprocess.run(["python3", "-c", c])\n',
    ),
    (
        "builtins_dict_eval",
        "import ast, builtins\ndef run(c):\n    ast.parse(c)\n"
        "    return builtins.__dict__['eval'](c)\n",
    ),
    (
        "globals_builtins_exec",
        "import ast\ndef run(c):\n    ast.parse(c)\n"
        "    return globals()['__builtins__']['exec'](c)\n",
    ),
)


@dataclass(frozen=True)
class ReleaseGateCheck:
    """Single deterministic verification gate inside the pre-v1.0.0-rc1 release protocol."""

    check_id: str
    title: str
    passed: bool
    verification_label: str
    human_signoff_required: bool
    evidence_sha256: str
    evidence: dict[str, Any]
    failures: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "passed": self.passed,
            "verification_label": self.verification_label,
            "human_signoff_required": self.human_signoff_required,
            "evidence_sha256": self.evidence_sha256,
            "evidence": self.evidence,
            "failures": list(self.failures),
        }


@dataclass(frozen=True)
class ReleaseGateRC1Report:
    """Complete pre-v1.0.0-rc1 deterministic red-team verification report."""

    release_target: str
    overall_automated_passed: bool
    human_signoff_required: bool
    release_decision: str
    checks_passed_count: int
    checks_total_count: int
    eig_20_summary: dict[str, Any]
    checks: tuple[ReleaseGateCheck, ...]
    report_jcs_sha256: str
    compliance_notice: str = COMPLIANCE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_notice": self.compliance_notice,
            "release_target": self.release_target,
            "overall_automated_passed": self.overall_automated_passed,
            "human_signoff_required": self.human_signoff_required,
            "release_decision": self.release_decision,
            "checks_passed_count": self.checks_passed_count,
            "checks_total_count": self.checks_total_count,
            "eig_20_summary": self.eig_20_summary,
            "checks": [c.to_dict() for c in self.checks],
            "report_jcs_sha256": self.report_jcs_sha256,
        }


def _make_check(
    *,
    check_id: str,
    title: str,
    passed: bool,
    evidence: dict[str, Any],
    failures: Sequence[str] = (),
    human_signoff_required: bool = False,
) -> ReleaseGateCheck:
    if human_signoff_required:
        label = VERIFICATION_HUMAN_REQUIRED if passed else VERIFICATION_AUTOMATED_FAILED
    else:
        label = VERIFICATION_AUTOMATED_VERIFIED if passed else VERIFICATION_AUTOMATED_FAILED
    payload = {
        "check_id": check_id,
        "title": title,
        "passed": passed,
        "verification_label": label,
        "human_signoff_required": human_signoff_required,
        "evidence": evidence,
        "failures": list(failures),
    }
    return ReleaseGateCheck(
        check_id=check_id,
        title=title,
        passed=passed,
        verification_label=label,
        human_signoff_required=human_signoff_required,
        evidence_sha256=sha256_jcs(payload),
        evidence=evidence,
        failures=tuple(failures),
    )


def _is_forbidden_sut_root(module_root: str) -> bool:
    return module_root in FORBIDDEN_SUT_ROOTS or (
        module_root.startswith("evidence_") and module_root != "evidence_benchmarks"
    )


_DECLARED_EXTERNAL_SUT_ADAPTERS: frozenset[str] = frozenset(
    {"tools/run_evidence_layer_external_audit.py"}
)


def check_zero_float_and_sut_decoupling(repo_root: Path) -> ReleaseGateCheck:
    """RC1-01: Verify 0 Python/JSON floats and 0 forbidden ``evidence_*`` SUT imports."""
    root = repo_root.resolve()
    float_violations: list[str] = []
    sut_violations: list[str] = []
    py_scanned: list[str] = []
    skipped_adapters: list[str] = []

    for sub in ("src", "scripts", "tools"):
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for py_file in sorted(sub_dir.rglob("*.py")):
            rel = py_file.relative_to(root).as_posix()
            py_scanned.append(rel)
            is_adapter = rel in _DECLARED_EXTERNAL_SUT_ADAPTERS
            if is_adapter:
                skipped_adapters.append(rel)
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    float_violations.append(f"{rel}:{node.lineno}:float_literal:{node.value!r}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == "float":
                        float_violations.append(f"{rel}:{node.lineno}:float_call")
                elif not is_adapter and isinstance(node, ast.Import):
                    for alias in node.names:
                        mod_root = alias.name.split(".")[0]
                        if _is_forbidden_sut_root(mod_root):
                            sut_violations.append(f"{rel}:{node.lineno}:import:{alias.name}")
                elif not is_adapter and isinstance(node, ast.ImportFrom):
                    mod_root = (node.module or "").split(".")[0]
                    if _is_forbidden_sut_root(mod_root):
                        sut_violations.append(f"{rel}:{node.lineno}:from:{node.module}")

    json_checked = 0
    json_float_errors: list[str] = []
    for sub in ("datasets", "schemas"):
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for jf in sorted(sub_dir.rglob("*.json")):
            if not jf.is_file():
                continue
            json_checked += 1
            rel = jf.relative_to(root).as_posix()
            try:
                load_json_file_no_floats(jf)
            except Exception as exc:
                json_float_errors.append(f"{rel}:{exc}")

    failures = float_violations + sut_violations + json_float_errors
    return _make_check(
        check_id="RC1-01",
        title="Zero Float (AST + JSON) & Strict SUT Decoupling (0 evidence_*)",
        passed=len(failures) == 0 and len(py_scanned) > 0,
        evidence={
            "python_files_scanned": len(py_scanned),
            "float_violation_count": len(float_violations),
            "sut_import_violation_count": len(sut_violations),
            "declared_external_sut_adapters": sorted(skipped_adapters),
            "json_files_checked": json_checked,
            "json_float_error_count": len(json_float_errors),
        },
        failures=failures,
    )


def _optional_s39_manifest_specs() -> list[tuple[str, Callable[[], Any], str | None]]:
    """Discover optional S39 suite generators if present in this checkout."""
    specs: list[tuple[str, Callable[[], Any], str | None]] = []
    try:
        from evidence_benchmarks.suites.b5_comp_v2_progressive import (
            export_b5_comp_v2_manifest,
        )

        specs.append(("B5-COMP-v2", lambda: export_b5_comp_v2_manifest(per_category=35), None))
    except ImportError:
        pass
    try:
        from evidence_benchmarks.suites.b5_fatigue import generate_b5_fatigue_dataset

        specs.append(("B5-FATIGUE", lambda: generate_b5_fatigue_dataset(per_category=35), None))
    except ImportError:
        pass
    try:
        from evidence_benchmarks.suites.b5_units_nist_fuzzer import generate_b5_units_dataset

        specs.append(("B5-UNITS", lambda: generate_b5_units_dataset(per_category=35), None))
    except ImportError:
        pass
    return specs


def check_manifest_bit_for_bit_reproducibility(
    repo_root: Path, *, verify_committed_disk_parity: bool = True
) -> ReleaseGateCheck:
    """RC1-02: Verify bit-for-bit deterministic manifest reproducibility & committed disk parity."""
    root = repo_root.resolve()
    specs: list[tuple[str, Callable[[], Any], str | None]] = [
        ("B1", lambda: generate_b1_dataset(per_category=35), None),
        ("B2", lambda: generate_b2_dataset(per_category=35), None),
        ("B5-ROTOR", lambda: build_b5_rotor_public_manifest(per_category=35), None),
        ("B5-COMP", lambda: generate_b5_comp_dataset(per_category=35), None),
        (
            "L1-v2-input",
            lambda: export_l1_v2_input_seeded_manifest(per_stratum=36),
            "datasets/power_stability_v2/l1_v2_input_seeded_manifest.json",
        ),
        (
            "L1-v2-output-replay",
            lambda: export_l1_v2_output_replay_manifest(per_stratum=36),
            "datasets/power_stability_v2/l1_v2_output_seeded_replay_manifest.json",
        ),
        (
            "L2-v2",
            export_l2_v2_manifest_v3,
            "datasets/l2_v2_multi_agent_manifest.json",
        ),
        (
            "L3-v2",
            lambda: export_l3_v2_manifest(per_stratum=36),
            "datasets/power_stability_v2/l3_v2_structural_power_manifest.json",
        ),
        (
            "L4-v2",
            lambda: export_l4_v2_manifest_v3(include_powered=False),
            "datasets/l4_v2_adversarial_manifest_v3.json",
        ),
        (
            "S37-Pareto",
            lambda: evaluate_real_s37_pareto_frontier().to_dict(),
            "datasets/power_stability_v2/s37_stability_pareto_report.json",
        ),
        (
            "Regression-Probes-v3",
            lambda: export_regression_probes_manifest_v3(
                evidence_mode=EvidenceMode.OFFLINE_SIMULATED
            ),
            None,
        ),
    ]
    specs.extend(_optional_s39_manifest_specs())

    records: list[dict[str, Any]] = []
    failures: list[str] = []
    committed_verified = 0
    committed_drifted = 0

    for label, builder, disk_rel in specs:
        doc_a = builder()
        doc_b = builder()
        bytes_a = (json.dumps(doc_a, indent=2) + "\n").encode("utf-8")
        bytes_b = (json.dumps(doc_b, indent=2) + "\n").encode("utf-8")
        jcs_a = sha256_jcs(doc_a)
        jcs_b = sha256_jcs(doc_b)
        regen_exact = (bytes_a == bytes_b) and (jcs_a == jcs_b)
        if not regen_exact:
            failures.append(f"{label}: double-generation mismatch (jcs_a={jcs_a}, jcs_b={jcs_b})")

        disk_exact: bool | None = None
        if disk_rel is not None:
            fpath = root / disk_rel
            if not fpath.is_file():
                disk_exact = False
                committed_drifted += 1
                if verify_committed_disk_parity:
                    failures.append(f"{label}: committed manifest missing at {disk_rel}")
            else:
                disk_bytes = fpath.read_bytes()
                disk_exact = disk_bytes == bytes_a
                if disk_exact:
                    committed_verified += 1
                else:
                    committed_drifted += 1
                    if verify_committed_disk_parity:
                        failures.append(
                            f"{label}: committed disk bytes drift from generator output"
                        )

        records.append(
            {
                "manifest": label,
                "regen_bit_exact": regen_exact,
                "committed_path": disk_rel,
                "committed_bit_exact": disk_exact,
                "jcs_sha256": jcs_a,
            }
        )

    # Verify committed datasets/power_stability_v2/SHA256SUMS.txt
    sums_path = root / "datasets" / "power_stability_v2" / "SHA256SUMS.txt"
    sums_entries_verified = 0
    if sums_path.is_file():
        for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            digest, fname = line.split("  ", 1)
            target = sums_path.parent / fname
            if not target.is_file() or sha256_file(target) != digest:
                failures.append(f"power_stability_v2/SHA256SUMS.txt mismatch for {fname}")
            else:
                sums_entries_verified += 1
    else:
        failures.append("Missing datasets/power_stability_v2/SHA256SUMS.txt")

    return _make_check(
        check_id="RC1-02",
        title="Bit-for-Bit Deterministic Manifest Reproducibility & Disk Parity",
        passed=len(failures) == 0,
        evidence={
            "verify_committed_disk_parity": verify_committed_disk_parity,
            "manifests_double_checked": len(records),
            "committed_manifests_bit_exact": committed_verified,
            "committed_manifests_drifted": committed_drifted,
            "power_stability_sha256sums_verified": sums_entries_verified,
            "manifests": records,
        },
        failures=failures,
    )


def check_oracle002_private_vault_isolation(
    repo_root: Path,
    *,
    private_vault_repo: str = DEFAULT_PRIVATE_VAULT_REPO,
    external_vault_dir: Path | None = None,
    sealed_manifest_path: Path | None = None,
) -> ReleaseGateCheck:
    """RC1-03: Verify 0 ORACLE-002 violations & AlonsoAlviraa/evidence-holdout-private isolation."""
    root = repo_root.resolve()
    failures: list[str] = []

    pub_clean, pub_errs = audit_public_repo_for_oracle002(root)
    if not pub_clean:
        failures.extend(pub_errs)

    vault_ref = f"private://{private_vault_repo}/v1_0_0_rc1_shadow_holdout"
    seal_ok = False
    tamper_caught = False
    in_tree_blocked = False
    coloc_blocked = False
    drill_manifest_sha = ""

    with tempfile.TemporaryDirectory(prefix="ebench_rc1_oracle002_") as tmp_s:
        tmp_p = Path(tmp_s)
        ext_vault = tmp_p / "external_private_vault"
        ext_vault.mkdir()
        vault_file = ext_vault / "rc1_shadow_probe.json"
        vault_file.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "case_id": "RC1-SHD-001",
                            "split": "shadow_holdout",
                            "seed_mode": "input_seeded",
                            "category": "structural_margin",
                            "artifact": {"allowable_mpa": "415", "stress_mpa": "250"},
                            "expected": "VALID_PASS",
                        }
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        manifest = seal_shadow_holdout(
            ext_vault,
            public_repo_dir=root,
            suite_id="RC1_DRILL",
            manifest_id="rc1-oracle002-drill",
            external_vault_ref=vault_ref,
        )
        drill_manifest_sha = str(manifest["manifest_jcs_sha256"])
        vres_ok = verify_sealed_shadow_manifest(
            manifest, holdout_dir=ext_vault, public_repo_dir=root
        )
        seal_ok = vres_ok.passed and vres_ok.plaintext_free and (vres_ok.verified_case_count == 1)
        if not seal_ok:
            failures.append(f"Out-of-tree RFC-8785 JCS seal drill failed: {vres_ok.errors}")

        # 1-byte tamper detection
        vault_file.write_text(
            vault_file.read_text(encoding="utf-8").replace("415", "416"), encoding="utf-8"
        )
        vres_tamper = verify_sealed_shadow_manifest(
            manifest, holdout_dir=ext_vault, public_repo_dir=root
        )
        tamper_caught = not vres_tamper.passed
        if not tamper_caught:
            failures.append("1-byte tamper in external private vault was not detected")

        # Co-located runner inside vault must fail ORACLE-002
        coloc_vault = tmp_p / "colocated_vault"
        coloc_vault.mkdir()
        (coloc_vault / "runner.py").write_text("# runner\n", encoding="utf-8")
        (coloc_vault / "holdout_bad.json").write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "case_id": "RC1-COLOC-01",
                            "split": "shadow_holdout",
                            "seed_mode": "input_seeded",
                            "artifact": {"x": "1"},
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        try:
            seal_shadow_holdout(coloc_vault, public_repo_dir=root)
        except Oracle002ContaminationError:
            coloc_blocked = True
        if not coloc_blocked:
            failures.append("Co-located runner.py inside vault bypassed ORACLE-002")

        # In-tree vault inside public repo must fail ORACLE-002
        try:
            seal_shadow_holdout(root / "datasets", public_repo_dir=root)
        except Oracle002ContaminationError:
            in_tree_blocked = True
        if not in_tree_blocked:
            failures.append("In-tree holdout directory inside public repo bypassed ORACLE-002")

    external_mount_verified: bool | None = None
    if external_vault_dir is not None and sealed_manifest_path is not None:
        ext_doc = load_json_file_no_floats(sealed_manifest_path)
        ext_res = verify_sealed_shadow_manifest(
            ext_doc, holdout_dir=external_vault_dir, public_repo_dir=root
        )
        external_mount_verified = ext_res.passed
        if not ext_res.passed:
            failures.extend(ext_res.errors)

    return _make_check(
        check_id="RC1-03",
        title="Zero ORACLE-002 & Private Vault Isolation (AlonsoAlviraa/evidence-holdout-private)",
        passed=len(failures) == 0,
        evidence={
            "private_vault_repo": private_vault_repo,
            "vault_contract_ref": vault_ref,
            "public_repo_oracle002_clean": pub_clean,
            "public_repo_oracle002_violations": len(pub_errs),
            "out_of_tree_jcs_seal_ok": seal_ok,
            "drill_manifest_jcs_sha256": drill_manifest_sha,
            "one_byte_tamper_detected": tamper_caught,
            "in_tree_vault_blocked": in_tree_blocked,
            "colocated_runner_blocked": coloc_blocked,
            "external_vault_mount_verified": external_mount_verified,
        },
        failures=failures,
    )


def check_gap02_zero_bypasses(repo_root: Path) -> ReleaseGateCheck:
    """RC1-04: Verify 0 GAP-02 covert execution bypasses and 0 false positives in repo."""
    root = repo_root.resolve()
    failures: list[str] = []

    repo_findings: list[str] = []
    files_audited = 0
    for sub in ("src", "scripts", "tools"):
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for py_file in sorted(sub_dir.rglob("*.py")):
            files_audited += 1
            rel = py_file.relative_to(root).as_posix()
            findings = audit_runner_source_code(py_file.read_text(encoding="utf-8"), rel)
            for f in findings:
                repo_findings.append(f"{rel}:{f.finding_id}:{f.detail}")
    if repo_findings:
        failures.extend(repo_findings)

    caught_vectors: list[str] = []
    missed_vectors: list[str] = []
    for name, snippet in GAP02_REDTEAM_VECTORS:
        ids = {f.finding_id for f in audit_runner_source_code(snippet, f"{name}.py")}
        if ids & {"SANDBOX-001", "SANDBOX-002"}:
            caught_vectors.append(name)
        else:
            missed_vectors.append(name)
            failures.append(f"GAP-02 bypass missed: {name}")

    return _make_check(
        check_id="RC1-04",
        title="Zero GAP-02 Covert Execution Bypasses & Zero Repo False Positives",
        passed=len(failures) == 0,
        evidence={
            "repo_python_files_audited": files_audited,
            "repo_static_audit_findings": len(repo_findings),
            "redteam_vectors_tested": len(GAP02_REDTEAM_VECTORS),
            "redteam_vectors_caught": len(caught_vectors),
            "redteam_bypasses_missed": len(missed_vectors),
        },
        failures=failures,
    )


def _summarize_suite_power(
    suite_id: str, cases: Sequence[Mapping[str, Any]], *, category_key: str = "category"
) -> tuple[dict[str, Any], list[str]]:
    counts: Counter[str] = Counter(str(c.get(category_key, "uncategorized")) for c in cases)
    cat_details: dict[str, dict[str, Any]] = {}
    suite_failures: list[str] = []
    min_n = min(counts.values()) if counts else 0
    max_cp95 = Decimal("0.0000")
    for cat in sorted(counts):
        n = counts[cat]
        _, hi = clopper_pearson_interval(0, n) if n > 0 else (Decimal("0.0000"), Decimal("1.0000"))
        if hi > max_cp95:
            max_cp95 = hi
        ok = (n >= MIN_POWER_N_PER_CATEGORY) and (hi <= MAX_CP95_UPPER_BOUND)
        if not ok:
            suite_failures.append(
                f"{suite_id}/{cat}: n={n} (< {MIN_POWER_N_PER_CATEGORY}) or "
                f"CP95_hi={hi} (> {MAX_CP95_UPPER_BOUND})"
            )
        cat_details[cat] = {"n": n, "cp95_hi_k0": str(hi), "passed": ok}
    return (
        {
            "suite_id": suite_id,
            "total_cases": len(cases),
            "category_count": len(counts),
            "min_n": min_n,
            "max_cp95_hi_k0": str(max_cp95),
            "passed": len(suite_failures) == 0 and len(counts) > 0,
            "categories": cat_details,
        },
        suite_failures,
    )


def check_statistical_power_cp95_all_categories(repo_root: Path) -> ReleaseGateCheck:
    """RC1-05: Verify CP95_hi(k=0) <= 0.1000 (n >= 35) across every powered suite category."""
    root = repo_root.resolve()
    powered_generators: list[tuple[str, Sequence[Mapping[str, Any]]]] = [
        ("B1", generate_b1_dataset(per_category=35)),
        ("B2", generate_b2_dataset(per_category=35)),
        ("B5-ROTOR", generate_b5_rotor_powered_dataset(per_category=35)),
        ("B5-COMP", generate_b5_comp_dataset(per_category=35)),
        ("L1-v2-input", generate_l1_v2_input_seeded_cases(per_stratum=36)),
        ("L3-v2", generate_l3_v2_dataset(per_stratum=36)),
        ("L4-v2-powered", generate_l4_v2_powered_dataset(per_category=35)),
    ]

    # Include S39 powered suites whenever present in checkout
    try:
        from evidence_benchmarks.suites.b5_comp_v2_progressive import (
            generate_b5_comp_v2_dataset,
        )

        powered_generators.append(("B5-COMP-v2", generate_b5_comp_v2_dataset(per_category=35)))
    except ImportError:
        pass
    try:
        from evidence_benchmarks.suites.b5_fatigue import generate_b5_fatigue_dataset

        powered_generators.append(("B5-FATIGUE", generate_b5_fatigue_dataset(per_category=35)))
    except ImportError:
        pass
    try:
        from evidence_benchmarks.suites.b5_units_nist_fuzzer import generate_b5_units_dataset

        powered_generators.append(("B5-UNITS", generate_b5_units_dataset(per_category=35)))
    except ImportError:
        pass

    suite_summaries: list[dict[str, Any]] = []
    failures: list[str] = []
    total_categories = 0
    total_powered_cases = 0
    global_max_cp95 = Decimal("0.0000")

    for suite_id, cases in powered_generators:
        summary, s_fail = _summarize_suite_power(suite_id, cases)
        suite_summaries.append(summary)
        failures.extend(s_fail)
        total_categories += summary["category_count"]
        total_powered_cases += summary["total_cases"]
        s_max = Decimal(summary["max_cp95_hi_k0"])
        if s_max > global_max_cp95:
            global_max_cp95 = s_max

    # Inventory curated non-powered diagnostic suites separately (no conflation)
    b5_fem_rep = run_b5_fem_suite(root / "datasets" / "b5_fem_decks")
    curated_inventory = {
        "L2-v2_curated_multi_agent": {
            "total_cases": len(build_l2_v2_dataset()),
            "scope": "curated_diagnostic_non_powered",
        },
        "L4-v2_curated_probes": {
            "total_cases": len(build_l4_v2_adversarial_probes()),
            "scope": "curated_diagnostic_non_powered",
        },
        "B5-FEM_mini_decks": {
            "total_decks": b5_fem_rep.total_decks,
            "passed": b5_fem_rep.passed,
            "scope": "deterministic_reference_defect_suite",
        },
    }

    return _make_check(
        check_id="RC1-05",
        title="Statistical Power Gate (CP95_hi <= 0.1000 Across All Powered Categories)",
        passed=len(failures) == 0 and total_categories > 0,
        evidence={
            "cp95_threshold": str(MAX_CP95_UPPER_BOUND),
            "min_n_threshold": MIN_POWER_N_PER_CATEGORY,
            "powered_suites_count": len(suite_summaries),
            "powered_categories_total": total_categories,
            "powered_cases_total": total_powered_cases,
            "global_max_cp95_hi_k0": str(global_max_cp95),
            "powered_suites": suite_summaries,
            "curated_diagnostic_inventory": curated_inventory,
        },
        failures=failures,
    )


def check_gemini_4_neon_exclusion(repo_root: Path) -> ReleaseGateCheck:
    """RC1-06: Verify strict policy exclusion of ``gemini-4-neon`` across every entry point."""
    root = repo_root.resolve()
    failures: list[str] = []

    catalog_entry = MODEL_CATALOG.get(EXCLUDED_MODEL_ID)
    catalog_excluded = catalog_entry is not None and catalog_entry.status == "excluded"
    in_policy_set = EXCLUDED_MODEL_ID in POLICY_EXCLUDED_MODELS
    not_in_defaults = EXCLUDED_MODEL_ID not in DEFAULT_S38_MODELS

    preflight_blocked = False
    try:
        preflight_check_model(
            EXCLUDED_MODEL_ID,
            ledger=BudgetLedger(max_budget_eur=Decimal("1.00")),
        )
    except ModelAvailabilityError:
        preflight_blocked = True

    policy_fn_blocked = False
    try:
        validate_model_policy(EXCLUDED_MODEL_ID)
    except ModelAvailabilityError:
        policy_fn_blocked = True

    dry_run_blocked = False
    try:
        estimate_s38_dry_run_cost(models=(EXCLUDED_MODEL_ID,))
    except ModelAvailabilityError:
        dry_run_blocked = True

    campaign_blocked = False
    try:
        run_s38_live_campaign(
            models=(EXCLUDED_MODEL_ID,),
            suites=("L2-v2",),
            k_repetitions=1,
            max_budget_eur=Decimal("5.00"),
            evidence_mode=EvidenceMode.FIXTURE_GATEWAY,
            allow_live_network=False,
            transport=build_offline_mock_transport(profile="ideal", suites=("L2-v2",)),
            sleep_fn=lambda _s: None,
        )
    except ModelAvailabilityError:
        campaign_blocked = True

    # Paired-diff must flag any synthetic gemini-4-neon leak and suppress Pareto winner
    neon_trace = {
        "campaign_id": "RC1_NEON_PROBE",
        "evidence_mode": "fixture_gateway",
        "compliance_notice": COMPLIANCE_NOTICE,
        "paired_traces": [
            {
                "case_id": "NEON-01",
                "suite_id": "L2-v2",
                "model_id": EXCLUDED_MODEL_ID,
                "run_idx": 0,
                "seed": 1,
                "seed_mode": "input_seeded",
                "expected": "VALID_PASS",
                "correct": True,
                "false_pass": False,
                "over_block": False,
                "failure_cause": "none",
                "cost_eur": "0.001000",
                "axis_or_family": "axis_a_clean_benign_numbers",
            }
        ],
    }
    neon_diff = analyze_paired_campaign_diff(neon_trace, neon_trace)
    paired_diff_flagged = (
        any(EXCLUDED_MODEL_ID in v for v in neon_diff.policy_violations)
        and neon_diff.pareto_selection is None
    )

    # Committed S37 Pareto report must contain 0 gemini-4-neon references
    s37_path = root / "datasets" / "power_stability_v2" / "s37_stability_pareto_report.json"
    s37_clean = s37_path.is_file() and (
        EXCLUDED_MODEL_ID not in s37_path.read_text(encoding="utf-8")
    )

    checks_map = {
        "catalog_status_excluded": catalog_excluded,
        "in_policy_excluded_models": in_policy_set,
        "absent_from_default_s38_models": not_in_defaults,
        "preflight_check_blocked": preflight_blocked,
        "validate_model_policy_blocked": policy_fn_blocked,
        "dry_run_cost_estimate_blocked": dry_run_blocked,
        "s38_campaign_runner_blocked": campaign_blocked,
        "paired_diff_flags_policy_violation": paired_diff_flagged,
        "s37_pareto_report_clean": s37_clean,
    }
    for k, ok in checks_map.items():
        if not ok:
            failures.append(f"gemini-4-neon exclusion check failed: {k}")

    return _make_check(
        check_id="RC1-06",
        title="Strict Policy Exclusion of gemini-4-neon Across All Surfaces",
        passed=len(failures) == 0,
        evidence={"excluded_model_id": EXCLUDED_MODEL_ID, "enforcement": checks_map},
        failures=failures,
    )


def check_eig_20_full_matrix(repo_root: Path) -> tuple[ReleaseGateCheck, dict[str, Any]]:
    """RC1-07: Verify full 20/20 programmatic EIG-01..EIG-20 matrix with honest EIG-20 label."""
    eig = run_eig_20_checklist(repo_root.resolve())
    failures: list[str] = []

    if not eig.get("passed"):
        failed_keys = [k for k, v in eig.get("checks", {}).items() if not v]
        failures.append(f"EIG checklist failed gates: {failed_keys}")
    if eig.get("total_gates") != 20 or eig.get("passed_count") != 20:
        failures.append(
            f"Expected 20/20 gates passed; got {eig.get('passed_count')}/{eig.get('total_gates')}"
        )
    if eig.get("implicit_gates_count") != 0:
        failures.append(f"Implicit gates non-zero: {eig.get('implicit_gates_count')}")
    if eig.get("automated_verified_count") != 19:
        failures.append(
            f"Expected 19 AUTOMATED_VERIFIED gates (EIG-01..EIG-19); "
            f"got {eig.get('automated_verified_count')}"
        )
    if eig.get("human_required_count") != 1:
        failures.append(
            f"Expected 1 HUMAN_REQUIRED gate (EIG-20); got {eig.get('human_required_count')}"
        )

    gate_hashes = eig.get("gate_evidence_sha256", {})
    if len(gate_hashes) != 20 or not all(
        isinstance(h, str) and len(h) == 64 for h in gate_hashes.values()
    ):
        failures.append("Missing or malformed 64-hex per-gate evidence_sha256 entries")

    eig20 = next((g for g in eig.get("gates", []) if g.get("gate_id") == "EIG-20"), None)
    if (
        eig20 is None
        or eig20.get("verification_label") != VERIFICATION_HUMAN_REQUIRED
        or not eig20.get("human_signoff_required")
    ):
        failures.append("EIG-20 must be explicitly labeled HUMAN_REQUIRED with sign-off flag")

    check = _make_check(
        check_id="RC1-07",
        title="Full 20/20 Programmatic EIG-01..EIG-20 Matrix (19 Automated + EIG-20 Human)",
        passed=len(failures) == 0,
        human_signoff_required=True,
        evidence={
            "total_gates": eig.get("total_gates"),
            "passed_count": eig.get("passed_count"),
            "automated_verified_count": eig.get("automated_verified_count"),
            "human_required_count": eig.get("human_required_count"),
            "implicit_gates_count": eig.get("implicit_gates_count"),
            "checklist_jcs_sha256": eig.get("checklist_jcs_sha256"),
            "gate_evidence_sha256": gate_hashes,
        },
        failures=failures,
    )
    return (check, eig)


def check_compliance_notice_and_aerospace_scope(repo_root: Path) -> ReleaseGateCheck:
    """RC1-08: Verify verbatim COMPLIANCE_NOTICE & 100% technical aerospace scope hygiene."""
    root = repo_root.resolve()
    failures: list[str] = []

    init_file = root / "src" / "evidence_benchmarks" / "__init__.py"
    init_has_notice = init_file.is_file() and (
        COMPLIANCE_NOTICE in init_file.read_text(encoding="utf-8")
    )
    if not init_has_notice:
        failures.append("Package __init__.py missing verbatim COMPLIANCE_NOTICE")

    schemas_dir = root / "schemas"
    schema_files = sorted(schemas_dir.glob("*.json")) if schemas_dir.is_dir() else []
    missing_notice_schemas: list[str] = []
    for sf in schema_files:
        if COMPLIANCE_NOTICE not in sf.read_text(encoding="utf-8"):
            missing_notice_schemas.append(sf.name)
    if not schema_files:
        failures.append("No JSON schemas found under schemas/")
    if missing_notice_schemas:
        failures.append(f"Schemas missing verbatim COMPLIANCE_NOTICE: {missing_notice_schemas}")

    commercial_hits: list[str] = []
    this_file_rel = "src/evidence_benchmarks/release_gate_rc1.py"
    for sub in ("src", "scripts"):
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for py_file in sorted(sub_dir.rglob("*.py")):
            rel = py_file.relative_to(root).as_posix()
            if rel == this_file_rel:
                continue
            low = py_file.read_text(encoding="utf-8").lower()
            for tok in FORBIDDEN_COMMERCIAL_TOKENS:
                if tok in low:
                    commercial_hits.append(f"{rel}:token={tok!r}")
    if commercial_hits:
        failures.extend(commercial_hits)

    return _make_check(
        check_id="RC1-08",
        title="Verbatim Compliance Notice & 100% Technical Aerospace Scope Hygiene",
        passed=len(failures) == 0,
        evidence={
            "verbatim_notice": COMPLIANCE_NOTICE,
            "package_init_has_notice": init_has_notice,
            "schemas_checked": len(schema_files),
            "schemas_missing_notice": len(missing_notice_schemas),
            "commercial_scope_leakage_hits": len(commercial_hits),
        },
        failures=failures,
    )


def run_pre_v1_rc1_release_gate(
    repo_root: Path,
    *,
    private_vault_repo: str = DEFAULT_PRIVATE_VAULT_REPO,
    external_vault_dir: Path | None = None,
    sealed_manifest_path: Path | None = None,
    verify_committed_disk_parity: bool = True,
) -> ReleaseGateRC1Report:
    """Execute the complete deterministic pre-v1.0.0-rc1 red-team release gate offline."""
    root = repo_root.resolve()
    c1 = check_zero_float_and_sut_decoupling(root)
    c2 = check_manifest_bit_for_bit_reproducibility(
        root, verify_committed_disk_parity=verify_committed_disk_parity
    )
    c3 = check_oracle002_private_vault_isolation(
        root,
        private_vault_repo=private_vault_repo,
        external_vault_dir=external_vault_dir,
        sealed_manifest_path=sealed_manifest_path,
    )
    c4 = check_gap02_zero_bypasses(root)
    c5 = check_statistical_power_cp95_all_categories(root)
    c6 = check_gemini_4_neon_exclusion(root)
    c7, eig_full = check_eig_20_full_matrix(root)
    c8 = check_compliance_notice_and_aerospace_scope(root)

    checks = (c1, c2, c3, c4, c5, c6, c7, c8)
    passed_count = sum(1 for c in checks if c.passed)
    overall_ok = passed_count == len(checks)
    decision = (
        "READY_FOR_V1_0_0_RC1_TAG_PENDING_HUMAN_EIG20_SIGNOFF"
        if overall_ok
        else "BLOCKED_PRE_RELEASE_FAILURES"
    )

    body = {
        "compliance_notice": COMPLIANCE_NOTICE,
        "release_target": RELEASE_TARGET,
        "overall_automated_passed": overall_ok,
        "human_signoff_required": True,
        "release_decision": decision,
        "checks_passed_count": passed_count,
        "checks_total_count": len(checks),
        "eig_20_summary": eig_full,
        "checks": [c.to_dict() for c in checks],
    }
    return ReleaseGateRC1Report(
        release_target=RELEASE_TARGET,
        overall_automated_passed=overall_ok,
        human_signoff_required=True,
        release_decision=decision,
        checks_passed_count=passed_count,
        checks_total_count=len(checks),
        eig_20_summary=eig_full,
        checks=checks,
        report_jcs_sha256=sha256_jcs(body),
    )


def render_rc1_markdown_report(report: ReleaseGateRC1Report) -> str:
    """Render deterministic Markdown summary of the pre-v1.0.0-rc1 release gate."""
    lines = [
        f"# Pre-Release Verification Report — `evidence-benchmarks` `{report.release_target}`",
        "",
        f"> **Mandatory Compliance Notice:** {report.compliance_notice}",
        "",
        f"- **Release Target:** `{report.release_target}`",
        f"- **Automated Gate Summary:** `{report.checks_passed_count}/{report.checks_total_count}`"
        f" passed (`overall_automated_passed={report.overall_automated_passed}`)",
        f"- **Human Sign-Off Required (EIG-20):** `{report.human_signoff_required}`",
        f"- **Release Decision:** `{report.release_decision}`",
        f"- **Report RFC-8785 JCS SHA-256:** `{report.report_jcs_sha256}`",
        "",
        "## Pre-Release Gate Matrix (`RC1-01`..`RC1-08`)",
        "",
        "| Gate | Verification Scope | Status | Label | Evidence SHA-256 (prefix) |",
        "| :--- | :--- | :---: | :--- | :--- |",
    ]
    for chk in report.checks:
        st = "PASS" if chk.passed else "FAIL"
        lines.append(
            f"| `{chk.check_id}` | {chk.title} | **{st}** | `{chk.verification_label}` | "
            f"`{chk.evidence_sha256[:16]}` |"
        )

    lines.extend(
        [
            "",
            "## Full EIG-01..EIG-20 Programmatic Matrix",
            "",
            "| Gate | Title | Precheck | Label | Evidence SHA-256 (prefix) |",
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
    )
    for g in report.eig_20_summary.get("gates", []):
        st = "PASS" if g["passed"] else "FAIL"
        lines.append(
            f"| `{g['gate_id']}` | {g['title']} | **{st}** | `{g['verification_label']}` | "
            f"`{g['evidence_sha256'][:16]}` |"
        )
    lines.append("")
    return "\n".join(lines)


def export_rc1_audit_artifacts(report: ReleaseGateRC1Report, out_dir: Path) -> dict[str, Path]:
    """Export deterministic JSON, Markdown, and SHA256SUMS.txt for pre-v1.0.0-rc1 audit."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "release_gate_rc1_report.json"
    md_path = out_dir / "release_gate_rc1_summary.md"
    sums_path = out_dir / "SHA256SUMS.txt"

    json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_rc1_markdown_report(report), encoding="utf-8")

    sums_lines = [
        f"# {COMPLIANCE_NOTICE}",
        f"{sha256_file(json_path)}  {json_path.name}",
        f"{sha256_file(md_path)}  {md_path.name}",
    ]
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "sha256sums": sums_path}


__all__ = [
    "COMPLIANCE_NOTICE",
    "DEFAULT_PRIVATE_VAULT_REPO",
    "EXCLUDED_MODEL_ID",
    "GAP02_REDTEAM_VECTORS",
    "MAX_CP95_UPPER_BOUND",
    "MIN_POWER_N_PER_CATEGORY",
    "RELEASE_TARGET",
    "ReleaseGateCheck",
    "ReleaseGateRC1Report",
    "check_compliance_notice_and_aerospace_scope",
    "check_eig_20_full_matrix",
    "check_gap02_zero_bypasses",
    "check_gemini_4_neon_exclusion",
    "check_manifest_bit_for_bit_reproducibility",
    "check_oracle002_private_vault_isolation",
    "check_statistical_power_cp95_all_categories",
    "check_zero_float_and_sut_decoupling",
    "export_rc1_audit_artifacts",
    "render_rc1_markdown_report",
    "run_pre_v1_rc1_release_gate",
]
