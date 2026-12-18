# Drone Security Analyst Agent

**FlytBase Hiring Assignment – Agentic AI Engineer**

Prototype of an agent that watches a fixed property via a docked drone. It ingests simulated telemetry + video-frame descriptions, extracts objects/activity, maintains cross-frame context, raises security alerts, and indexes every frame for later query.

## Quick start

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open the local URL (usually http://localhost:8501).

Run tests:

```bash
python test_agent.py
```

## What the prototype demonstrates

| Requirement | Implementation |
|-------------|----------------|
| Process simulated telemetry & frames | `make_demo_frames()` + sequential `process_frame` |
| Analyse video (text descriptions) | Lightweight pattern-based object & activity extraction |
| Log events with context | `EventLog` list + dashboard |
| Raise alerts from rules | 4 rules (loitering at night, repeat vehicles, night vehicles, person in critical zone) |
| Frame-by-frame index | SQLite (`FrameIndex`) queryable by object name or time range |
| Context across the whole video | Vehicle entry counts, person sighting times, day-level object set |
| Follow-up questions | Simple NL router over index + context |
| Dashboard | Streamlit: Overview, Logs, Alerts, Index search, Ask-the-Agent, Tests |
| Video summary | One-sentence AI-style summary on Overview tab |

## Architecture (high level)

```
Simulated Drone (telemetry + frame text)
        │
        ▼
   Ingestion / Frame objects
        │
        ▼
┌───────────────────────┐
│   SecurityAgent       │
│  - object extraction  │
│  - activity inference │
│  - context update     │
│  - rule evaluation    │
│  - index write        │
└───────────┬───────────┘
            │
     ┌──────┴──────┐
     ▼             ▼
 EventLog /     SQLite
 Alerts         Frame Index
     │             │
     └──────┬──────┘
            ▼
     Streamlit Dashboard
     (logs, alerts, search, Q&A)
```

## Design decisions

- **Simulation via text descriptions** instead of real vision models: matches the assignment brief and keeps the prototype fast, deterministic and free of heavy GPU/ deps.
- **Rule-based alerts + lightweight NLP extraction**: transparent, easy to audit, and sufficient for the demo. In production one would plug in a VLM or detector and keep the same agent interface.
- **SQLite index**: real queryability (object / time) without external services. Easy to swap for vector search or a proper time-series store later.
- **Explicit context dictionary**: the agent “remembers” vehicle counts and person sightings across the whole sequence — this is the core of the “reasoning over the whole video” requirement.
- **Streamlit**: fastest path to a presentable, interactive dashboard that satisfies the brownie-point criteria.

## Scalability notes

- Frame processing is O(1) per frame; the only growing structures are the SQLite tables and the in-memory log/alert lists.
- For real video one would batch frames, run a detector asynchronously, and push events onto a queue (Kafka / Redis Streams). The agent loop stays the same.
- Context can be offloaded to Redis or a short-term memory store; the rule engine can become a set of independent alert services.
- Index can be replaced by Elasticsearch / OpenSearch or a vector DB once embeddings of frames or captions are available.

## AI tool usage (process)

This prototype was built with heavy use of AI assistance for scaffolding, rule design, and dashboard layout. The core data model, alert rules, and test cases were iteratively refined by the author. The agent’s “reasoning” is deliberately kept inspectable rather than hidden inside a black-box LLM call so that correctness can be demonstrated with unit tests.

## Next steps (if more time)

1. Replace text simulation with a real VLM (or YOLO + captioner) on sample drone footage.
2. Add a proper memory / summarisation step every N frames using an LLM.
3. WebSocket live feed simulation and streaming alerts.
4. Multi-drone / multi-property tenant model.
5. Deploy to Streamlit Community Cloud or Render for a permanent public link.

## Files

- `agent_core.py` – agent, index, rules, demo data
- `app.py` – Streamlit dashboard
- `test_agent.py` – behavioural tests
- `requirements.txt`
- `README.md`
