import os
import streamlit as st
from brain import ask_followup, start_investigation

st.set_page_config(
    page_title="CyberJane | AI Forensic Investigator",
    page_icon="assets/cyberjane_logo.png",
    layout="wide",
)

st.logo("assets/cyberjane_logo.png")

col_logo, col_title = st.columns([0.08, 0.92], vertical_alignment="center")
with col_logo:
    st.image("assets/cyberjane_logo.png", width=65)
with col_title:
    st.title("CyberJane")
    st.caption("Autonomous AI Cyber Detective — Drop any logs, captures, or artifacts to investigate.")

for key, default in [
    ("chat_history", []),
    ("evidence_store", {}),
    ("case_report", ""),
    ("trace_log", []),
    ("followup_messages", []),
]:
    if key not in st.session_state:
        st.session_state[key] = default

with st.sidebar:
    st.header("Settings")
    gemini_key = st.text_input("Gemini API Key (Free)", value=os.getenv("GEMINI_API_KEY", ""), type="password")
    vt_key = st.text_input("VirusTotal API Key (Optional)", value=os.getenv("VIRUSTOTAL_API_KEY", ""), type="password")
    st.divider()
    st.markdown("**Zero-Persistence Client:** API clients are instantiated per request inside a `with` context and closed immediately after each turn.")
    st.markdown("**Prompt-Injection Defense:** Untrusted logs are inspected dynamically via bounded read-only tools.")

uploaded_files = st.file_uploader(
    "Upload Evidence Files (Multiple Allowed)",
    accept_multiple_files=True,
    type=["log", "txt", "csv", "json", "md", "xml", "yml", "yaml"],
)

pasted_evidence = st.text_area(
    "Or Paste Raw Telemetry / Notes Directly (Optional)",
    height=120,
    placeholder="Paste any raw log snippet, Wireshark summary, Volatility output, or phishing header here...",
)

objective = st.text_input(
    "Investigation Objective (Optional)",
    placeholder="Default: Full intrusion reconstruction & MITRE ATT&CK timeline",
)

if st.button("🔍 Launch Investigation", type="primary", use_container_width=True):
    evidence_store = {}
    for f in uploaded_files or []:
        evidence_store[f.name] = f.read().decode("utf-8", errors="ignore")
    if pasted_evidence.strip():
        evidence_store["pasted_telemetry.txt"] = pasted_evidence

    if not gemini_key:
        st.error("Add your free Google AI Studio Gemini API key in the sidebar.")
    elif not evidence_store:
        st.warning("Upload at least one evidence file or paste raw telemetry.")
    else:
        with st.spinner("CyberJane is inspecting artifacts, pivoting across files, and enriching IoCs..."):
            history, report, trace = start_investigation(evidence_store, gemini_key, vt_key, objective)
            st.session_state.evidence_store = evidence_store
            st.session_state.chat_history = history
            st.session_state.case_report = report
            st.session_state.trace_log = trace
            st.session_state.followup_messages = []

if st.session_state.case_report:
    col_main, col_trace = st.columns([2.2, 1])

    with col_main:
        st.subheader("📋 Case Report")
        st.markdown(st.session_state.case_report)
        st.download_button(
            "Download Case Report (.md)",
            data=st.session_state.case_report,
            file_name="CyberJane_Investigation.md",
            mime="text/markdown",
        )

        st.divider()
        st.subheader("💬 Follow-Up Interrogation")
        st.caption("Ask CyberJane to pivot deeper, check specific line numbers, or generate Sigma/Snort detection rules.")

        for msg in st.session_state.followup_messages:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        if user_q := st.chat_input("Ask a follow-up question about this case..."):
            st.session_state.followup_messages.append({"role": "user", "content": user_q})
            with st.chat_message("user"):
                st.markdown(user_q)

            with st.chat_message("assistant"):
                with st.spinner("Investigating follow-up..."):
                    updated_history, reply_text, new_pivots = ask_followup(
                        st.session_state.chat_history,
                        user_q,
                        st.session_state.evidence_store,
                        gemini_key,
                        vt_key,
                    )
                    st.session_state.chat_history = updated_history
                    st.session_state.trace_log.extend(new_pivots)
                    st.markdown(reply_text)
            st.session_state.followup_messages.append({"role": "assistant", "content": reply_text})
            st.rerun()

    with col_trace:
        st.subheader("🧭 Detective's Pivot Log")
        st.caption("Live tool calls executed by CyberJane:")
        for idx, step in enumerate(st.session_state.trace_log, 1):
            st.markdown(f"**{idx}.** {step}")
