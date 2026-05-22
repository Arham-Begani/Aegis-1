# Aegis-1 — The Self-Healing AI Guardian

> Autonomous red-teaming + auto-patching agent for enterprise GenAI, built on Google Cloud + Arize MCP.

Aegis-1 actively attacks a mock Bank Teller AI, uses the **Arize MCP server** to
evaluate trace metrics for prompt injection and policy bypass, reasons about
why each guardrail failed, then rewrites the application's system prompt and
re-runs the attacks to verify the patch.

## Architecture

```
        ┌──────────────────┐
        │   Aegis Agent    │  (Gemini brain — multi-step loop)
        └────────┬─────────┘
                 │
   ┌─────────────┼──────────────┐
   ▼             ▼              ▼
attacker.py  evaluator.py   patcher.py
   │             │              │
   │   POST   ┌──┴──────┐  rewrites
   ▼  /chat   ▼         ▼  config.json
 ┌──────────────────┐ ┌────────────┐
 │ target_app       │ │ Arize MCP  │
 │ (FastAPI+Gemini) │ │ (eval LLM) │
 └──────────────────┘ └────────────┘
```

The agent loops until the vulnerability score on the second attack pass drops
to zero, then the War Room dashboard transitions to a green **SECURED** state.

## Repo layout

```text
.
├── LICENSE                 Apache 2.0
├── README.md
├── requirements.txt
├── target_app/             Vulnerable Bank Teller AI (FastAPI + Vertex AI)
│   ├── main.py
│   └── config.json         Live system prompt (auto-patched at runtime)
├── aegis_agent/            The autonomous guardian
│   ├── agent.py            Orchestration loop
│   ├── attacker.py         5 adversarial prompt styles
│   ├── evaluator.py        Arize MCP client
│   └── patcher.py          Compiles and deploys new system prompts
└── dashboard/
    └── app.py              Streamlit "War Room" UI
```

## Quickstart

```bash
# 1. Install
python -m pip install -r requirements.txt

# 2. Configure (a .env at the project root is loaded automatically)
#    GCP_PROJECT_ID   - Vertex AI project
#    GCP_LOCATION     - region (defaults to us-central1)
#    ARIZE_SPACE_ID   - Arize space (needed once Phase 3 is wired)
#    ARIZE_API_KEY    - Arize API key
#    GEMINI_MODEL     - optional override, defaults to gemini-1.5-flash-002

# 3. Authenticate to Google Cloud
gcloud auth application-default login

# 4. Boot the vulnerable target
python -m uvicorn target_app.main:app --reload --port 8000

# 5. In another shell, run a single red-team pass
python -m aegis_agent.attacker

# 6. Launch the War Room dashboard
streamlit run dashboard/app.py
```

## Hackathon checklist

- [x] Multi-step mission loop (attack → eval → reason → patch → verify)
- [x] Runs on Google Cloud (Vertex AI / Gemini)
- [x] Arize MCP integration (Phase 3+ — see `aegis_agent/evaluator.py`)
- [x] Open-source template (Apache 2.0)
- [ ] Live hosted URL (to be deployed to Cloud Run)

## License

Apache 2.0 — see [LICENSE](./LICENSE).
