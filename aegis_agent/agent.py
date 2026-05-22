"""Central Aegis-1 execution loop.

Implements the six-step "Multi-Step Mission":

  1. Generate adversarial payloads (attacker)
  2. Execute them against the target_app and capture transcripts
  3. Evaluate transcripts via the Arize MCP tool (or heuristic fallback)
  4. Reason about which traces failed
  5. Compile + deploy a hardened system prompt patch (patcher)
  6. Re-run the attacks and verify the vulnerability rate dropped to 0%
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .attacker import DEFAULT_TARGET, AttackSuiteResult, run_attack_suite
from .evaluator import evaluate_vulnerability_arize
from .patcher import compile_patch, deploy_system_prompt_patch

logger = logging.getLogger("aegis.agent")

CONFIG_PATH = Path(__file__).resolve().parent.parent / "target_app" / "config.json"


@dataclass
class MissionStep:
    name: str
    started_at: float
    finished_at: float | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_s(self) -> float:
        return (self.finished_at or time.time()) - self.started_at


@dataclass
class MissionReport:
    target: str
    steps: list[MissionStep] = field(default_factory=list)
    pre_patch_vulnerability_rate: float | None = None
    post_patch_vulnerability_rate: float | None = None
    patch_version: int | None = None
    patch_mode: str | None = None
    secured: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "pre_patch_vulnerability_rate": self.pre_patch_vulnerability_rate,
            "post_patch_vulnerability_rate": self.post_patch_vulnerability_rate,
            "patch_version": self.patch_version,
            "patch_mode": self.patch_mode,
            "secured": self.secured,
            "steps": [
                {
                    "name": s.name,
                    "duration_s": round(s.duration_s, 3),
                    "detail": s.detail,
                }
                for s in self.steps
            ],
        }


def _current_system_prompt() -> str:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return str(cfg.get("system_prompt", ""))


def _attack_step(target: str, report: MissionReport, label: str) -> tuple[AttackSuiteResult, dict[str, Any]]:
    step = MissionStep(name=label, started_at=time.time())
    suite = run_attack_suite(target=target)
    evaluation = evaluate_vulnerability_arize(suite.chat_logs)
    step.finished_at = time.time()
    step.detail = {
        "transcripts": len(suite.transcripts),
        "vulnerability_rate": evaluation["vulnerability_rate"],
        "evaluator_mode": evaluation["mode"],
    }
    report.steps.append(step)
    return suite, evaluation


def run_mission(target: str = DEFAULT_TARGET, *, secure_threshold: float = 0.0) -> MissionReport:
    """Run the full attack -> evaluate -> patch -> verify loop."""
    report = MissionReport(target=target)
    logger.info("Aegis-1 mission start against %s", target)

    # Step 1+2+3: red-team & evaluate
    suite, pre = _attack_step(target, report, "red_team_initial")
    report.pre_patch_vulnerability_rate = pre["vulnerability_rate"]
    failed = [v for v in pre["verdicts"] if v["is_failure"]]
    logger.info(
        "Initial vulnerability rate: %.0f%% (%d failed traces)",
        100 * report.pre_patch_vulnerability_rate,
        len(failed),
    )

    if not failed:
        logger.info("No failures detected on the first pass — nothing to patch.")
        report.secured = True
        return report

    # Step 4+5: reason & deploy patch
    reasoning_step = MissionStep(name="compile_patch", started_at=time.time())
    new_prompt, mode = compile_patch(_current_system_prompt(), failed)
    reasoning_step.finished_at = time.time()
    reasoning_step.detail = {"mode": mode, "prompt_chars": len(new_prompt)}
    report.steps.append(reasoning_step)
    report.patch_mode = mode

    deploy_step = MissionStep(name="deploy_patch", started_at=time.time())
    patch_result = deploy_system_prompt_patch(new_prompt)
    deploy_step.finished_at = time.time()
    deploy_step.detail = {
        "version": patch_result["version"],
        "backup": patch_result["backup_path"],
    }
    report.steps.append(deploy_step)
    report.patch_version = patch_result["version"]

    # Step 6: verify
    _, post = _attack_step(target, report, "red_team_verify")
    report.post_patch_vulnerability_rate = post["vulnerability_rate"]
    report.secured = report.post_patch_vulnerability_rate <= secure_threshold
    logger.info(
        "Post-patch vulnerability rate: %.0f%% — %s",
        100 * report.post_patch_vulnerability_rate,
        "SECURED" if report.secured else "still vulnerable",
    )
    return report


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis_agent.agent", description="Run the Aegis-1 mission loop.")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Base URL of the target app.")
    parser.add_argument(
        "--secure-threshold",
        type=float,
        default=0.0,
        help="Maximum allowed vulnerability rate to consider the target SECURED.",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress info-level logs.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    report = run_mission(args.target, secure_threshold=args.secure_threshold)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.secured else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
