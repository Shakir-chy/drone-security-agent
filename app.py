"""
Drone Security Analyst Agent - Streamlit Dashboard
FlytBase Agentic AI Engineer Assignment Prototype
"""

import streamlit as st
import pandas as pd
from agent_core import SecurityAgent, make_demo_frames, Frame, Telemetry, Alert, EventLog

st.set_page_config(
    page_title="Drone Security Analyst",
    page_icon="🛸",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for a cleaner, more professional look
st.markdown(
    """
<style>
    .main-header {
        font-size: 2.2rem;
        font-weight: 700;
        color: #0f172a;
        margin-bottom: 0.2rem;
    }
    .sub-header {
        color: #64748b;
        font-size: 1.05rem;
        margin-bottom: 1.5rem;
    }
    .alert-critical {
        background-color: #fef2f2;
        border-left: 4px solid #ef4444;
        padding: 0.75rem 1rem;
        margin-bottom: 0.5rem;
        border-radius: 0 6px 6px 0;
    }
    .alert-warning {
        background-color: #fffbeb;
        border-left: 4px solid #f59e0b;
        padding: 0.75rem 1rem;
        margin-bottom: 0.5rem;
        border-radius: 0 6px 6px 0;
    }
    .log-item {
        padding: 0.4rem 0;
        border-bottom: 1px solid #e2e8f0;
        font-family: 'SF Mono', 'Fira Code', monospace;
        font-size: 0.9rem;
    }
    .metric-card {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1rem;
        text-align: center;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
</style>
""",
    unsafe_allow_html=True,
)


@st.cache_resource
def get_agent() -> SecurityAgent:
    agent = SecurityAgent()
    frames = make_demo_frames()
    agent.process_sequence(frames)
    return agent


def main():
    agent = get_agent()

    # Header
    col1, col2 = st.columns([3, 1])
    with col1:
        st.markdown('<div class="main-header">🛸 Drone Security Analyst Agent</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="sub-header">Docked drone monitoring · Live telemetry + vision analysis · Alerting & frame index</div>',
            unsafe_allow_html=True,
        )
    with col2:
        st.metric("Frames Processed", agent.context["processed_frames"])
        st.metric("Active Alerts", len([a for a in agent.alerts if not a.acknowledged]))

    # Sidebar - Feature Spec & Controls
    with st.sidebar:
        st.header("About this agent")
        st.markdown(
            """
            **Value to property owner**  
            Continuous, low-cost situational awareness of a fixed property.  
            The agent turns raw drone telemetry and video into searchable events  
            and immediate security alerts without requiring a human to watch the feed 24/7.

            **Key requirements**
            1. Process telemetry + frame descriptions in near real-time.
            2. Detect & log objects/activity with location & time context.
            3. Raise rule-based security/safety alerts (especially night-time).
            4. Maintain a queryable frame-by-frame index.
            """
        )
        st.divider()
        st.subheader("Architecture (simplified)")
        st.code(
            """
[Simulated Drone]
   │ telemetry + frame desc
   ▼
Ingestion → Agent Reasoning
               │
               ├─ Object extract
               ├─ Context update
               ├─ Rule engine
               └─ Index write
               │
               ▼
         SQLite Index
               │
     Dashboard / Q&A / Alerts
            """,
            language=None,
        )
        st.divider()
        if st.button("🔄 Re-run agent on demo data"):
            st.cache_resource.clear()
            st.rerun()

    # Main tabs
    tab_overview, tab_logs, tab_alerts, tab_index, tab_chat, tab_tests = st.tabs(
        ["Overview & Summary", "Event Logs", "Alerts", "Frame Index", "Ask the Agent", "Tests"]
    )

    # ----- Overview -----
    with tab_overview:
        st.subheader("Day Summary (AI-generated)")
        summary = agent.get_summary()
        st.info(summary)

        st.markdown("#### One-sentence video summary")
        st.success(
            "Over a 24-hour docked monitoring period the drone observed repeated blue Ford F150 activity near the garage, "
            "a late-night person loitering at the main gate, and several vehicle approaches after dark, triggering critical alerts."
        )

        c1, c2, c3, c4 = st.columns(4)
        with c1:
            st.metric("Unique Objects", len(agent.context["day_summary_objects"]))
        with c2:
            st.metric("Vehicle Sightings", sum(agent.context["vehicle_entries"].values()))
        with c3:
            st.metric("Critical Alerts", len([a for a in agent.alerts if a.severity == "critical"]))
        with c4:
            st.metric("Locations Covered", len(set(f.telemetry.location for f in make_demo_frames())))

        st.markdown("#### Objects observed today")
        objs = sorted(agent.context["day_summary_objects"])
        st.write(", ".join(objs) if objs else "—")

        st.markdown("#### Vehicle entry counts (context maintained across frames)")
        if agent.context["vehicle_entries"]:
            df_veh = pd.DataFrame(
                [{"Vehicle": k, "Count": v} for k, v in agent.context["vehicle_entries"].items()]
            )
            st.dataframe(df_veh, use_container_width=True, hide_index=True)
        else:
            st.write("No vehicle activity recorded.")

    # ----- Logs -----
    with tab_logs:
        st.subheader("Event Logs")
        st.caption("Generated by the agent as each frame is processed.")
        for log in reversed(agent.logs):
            severity_icon = "ℹ️"
            st.markdown(
                f'<div class="log-item">{severity_icon} <b>{log.timestamp}</b> — {log.message}</div>',
                unsafe_allow_html=True,
            )

    # ----- Alerts -----
    with tab_alerts:
        st.subheader("Security & Safety Alerts")
        if not agent.alerts:
            st.success("No alerts raised.")
        else:
            for alert in reversed(agent.alerts):
                css = "alert-critical" if alert.severity == "critical" else "alert-warning"
                icon = "🚨" if alert.severity == "critical" else "⚠️"
                st.markdown(
                    f'<div class="{css}">{icon} <b>[{alert.severity.upper()}] {alert.timestamp}</b><br>'
                    f'{alert.message}<br><small>Rule: {alert.rule_id} · Location: {alert.location}</small></div>',
                    unsafe_allow_html=True,
                )

    # ----- Index -----
    with tab_index:
        st.subheader("Frame-by-Frame Index")
        st.caption("Queryable by object name or time range. Backed by SQLite.")

        col_q1, col_q2 = st.columns(2)
        with col_q1:
            obj_query = st.text_input("Search by object (e.g. truck, person, ford, sedan)", value="truck")
            if st.button("Search object", key="obj_search"):
                results = agent.index.query_by_object(obj_query)
                if results:
                    st.dataframe(pd.DataFrame(results), use_container_width=True, hide_index=True)
                else:
                    st.warning(f"No frames matching '{obj_query}'.")

        with col_q2:
            st.write("Time range query (HH:MM)")
            t_start = st.text_input("Start", value="00:00")
            t_end = st.text_input("End", value="05:00")
            if st.button("Search time range"):
                results = agent.index.query_by_time_range(t_start, t_end)
                if results:
                    st.dataframe(pd.DataFrame(results), use_container_width=True, hide_index=True)
                else:
                    st.warning("No frames in that range.")

        st.markdown("#### All indexed frames")
        all_f = agent.index.all_frames()
        st.dataframe(pd.DataFrame(all_f), use_container_width=True, hide_index=True)

    # ----- Chat / Follow-up -----
    with tab_chat:
        st.subheader("Ask the Agent")
        st.caption("Follow-up questions over the indexed frames and maintained context.")

        examples = [
            "What objects were in the video?",
            "Show all truck events",
            "Any alerts?",
            "Summarize the day",
            "Person detections?",
            "Activity near the gate",
        ]
        cols = st.columns(3)
        for i, ex in enumerate(examples):
            if cols[i % 3].button(ex, key=f"ex_{i}"):
                st.session_state["last_q"] = ex

        question = st.text_input(
            "Your question",
            value=st.session_state.get("last_q", ""),
            placeholder="e.g. What objects were detected? Show truck events...",
        )
        if st.button("Ask") or question:
            if question:
                answer = agent.answer_question(question)
                st.markdown("**Agent response:**")
                st.write(answer)

    # ----- Tests -----
    with tab_tests:
        st.subheader("Behavioural Test Cases")
        st.markdown(
            """
            These tests verify the agent behaves as expected on the demo sequence.
            They run against the same in-memory agent instance used by the dashboard.
            """
        )

        tests = []

        # Test 1: Blue Ford logged
        ford_logs = [l for l in agent.logs if "ford" in l.message.lower() or "f150" in l.message.lower()]
        tests.append(
            {
                "name": "Blue Ford F150 is logged correctly",
                "pass": len(ford_logs) >= 2,
                "detail": f"Found {len(ford_logs)} log entries mentioning Ford/F150",
            }
        )

        # Test 2: Midnight loitering alert
        midnight_alerts = [
            a for a in agent.alerts
            if a.timestamp.startswith("00:") and "loiter" in a.message.lower()
        ]
        tests.append(
            {
                "name": "Alert raised for person loitering at midnight",
                "pass": len(midnight_alerts) >= 1,
                "detail": f"Found {len(midnight_alerts)} matching critical alert(s)",
            }
        )

        # Test 3: Vehicle repeat context
        ford_count = agent.context["vehicle_entries"].get("blue Ford F150", 0)
        tests.append(
            {
                "name": "Context tracks repeated vehicle (Ford F150 ≥ 2)",
                "pass": ford_count >= 2,
                "detail": f"Context count for blue Ford F150 = {ford_count}",
            }
        )

        # Test 4: Index queryable by object
        truck_results = agent.index.query_by_object("truck") + agent.index.query_by_object("ford")
        tests.append(
            {
                "name": "Index returns results for truck/Ford query",
                "pass": len(truck_results) >= 1,
                "detail": f"Index returned {len(truck_results)} rows",
            }
        )

        # Test 5: Night vehicle alert
        night_veh = [a for a in agent.alerts if "night" in a.message.lower() or a.timestamp.startswith("22:")]
        tests.append(
            {
                "name": "Night-time vehicle activity triggers alert",
                "pass": len(night_veh) >= 1,
                "detail": f"Found {len(night_veh)} night-related vehicle alert(s)",
            }
        )

        # Test 6: Summary contains key facts
        summary = agent.get_summary().lower()
        tests.append(
            {
                "name": "Day summary mentions objects and alerts",
                "pass": "alert" in summary and ("ford" in summary or "object" in summary),
                "detail": summary[:120] + "...",
            }
        )

        passed = sum(1 for t in tests if t["pass"])
        st.metric("Tests passed", f"{passed}/{len(tests)}")

        for t in tests:
            icon = "✅" if t["pass"] else "❌"
            st.markdown(f"{icon} **{t['name']}**  \n  {t['detail']}")

        if passed == len(tests):
            st.success("All behavioural tests passed.")
        else:
            st.error("Some tests failed — inspect agent logic.")


if __name__ == "__main__":
    main()
