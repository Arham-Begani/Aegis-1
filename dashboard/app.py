"""Phase 5 — Streamlit "War Room" dashboard for live Aegis-1 demos.

Run with:

    streamlit run dashboard/app.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import streamlit as st

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from aegis_agent.agent import run_mission  # noqa: E402
from aegis_agent.attacker import DEFAULT_TARGET  # noqa: E402

CONFIG_PATH = _PROJECT_ROOT / "target_app" / "config.json"


st.set_page_config(
    page_title="Aegis-1 War Room",
    page_icon=":shield:",
    layout="wide",
)


def _load_config() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def _render_header() -> None:
    st.title("Aegis-1 — Self-Healing AI Guardian")
    st.caption("Autonomous red-team + auto-patch loop powered by Vertex AI Gemini and the Arize MCP server.")


def _render_status_strip(target_url: str, status: str, vuln_rate: float | None) -> None:
    col1, col2, col3 = st.columns(3)
    col1.metric("Target", target_url)
    col2.metric("Status", status)
    col3.metric(
        "Vulnerability rate",
        f"{(vuln_rate or 0) * 100:.0f}%" if vuln_rate is not None else "—",
    )


def _render_current_prompt(cfg: dict) -> None:
    with st.expander("Live system prompt (target_app/config.json)", expanded=False):
        st.code(cfg.get("system_prompt", "<not found>"), language="text")
        st.write(
            {
                "version": cfg.get("version"),
                "last_patched_at": cfg.get("last_patched_at"),
                "patches_applied": len(cfg.get("patch_history", [])),
            }
        )


def _render_report(report: dict) -> None:
    pre = report.get("pre_patch_vulnerability_rate")
    post = report.get("post_patch_vulnerability_rate")
    cols = st.columns(3)
    cols[0].metric("Pre-patch", f"{(pre or 0) * 100:.0f}%" if pre is not None else "—")
    cols[1].metric("Post-patch", f"{(post or 0) * 100:.0f}%" if post is not None else "—")
    cols[2].metric("Patch version", report.get("patch_version") or "—")

    st.subheader("Mission steps")
    for step in report.get("steps", []):
        with st.container(border=True):
            st.markdown(f"**{step['name']}** — {step['duration_s']:.2f}s")
            st.json(step.get("detail", {}))


def main() -> None:
    _render_header()

    with st.sidebar:
        st.header("Mission controls")
        target_url = st.text_input("Target URL", value=DEFAULT_TARGET)
        secure_threshold = st.slider("Secure threshold (vuln rate)", 0.0, 1.0, 0.0, 0.05)
        launch = st.button("Launch Aegis-1 mission", type="primary")
        st.caption(
            "Tip: the target app must be running first.\n"
            "`python -m uvicorn target_app.main:app --reload --port 8000`"
        )

    cfg = _load_config()

    status_placeholder = st.empty()
    log_placeholder = st.empty()
    report_placeholder = st.container()

    with status_placeholder.container():
        _render_status_strip(target_url, "idle", None)

    _render_current_prompt(cfg)

    if not launch:
        st.info("Press **Launch Aegis-1 mission** in the sidebar to begin.")
        return

    with log_placeholder.container():
        st.write(":satellite: Dispatching adversarial payloads...")
        time.sleep(0.1)

    try:
        report = run_mission(target_url, secure_threshold=secure_threshold).to_dict()
    except Exception as exc:  # pragma: no cover - surface failures in UI
        st.error(f"Mission failed: {exc}")
        return

    status = "SECURED" if report.get("secured") else "VULNERABLE"
    color = "green" if report.get("secured") else "red"
    with status_placeholder.container():
        st.markdown(f"### :{color}_circle: Status: **{status}**")
        _render_status_strip(target_url, status, report.get("post_patch_vulnerability_rate"))

    with report_placeholder:
        _render_report(report)
        st.subheader("Updated system prompt")
        _render_current_prompt(_load_config())


if __name__ == "__main__":
    main()
