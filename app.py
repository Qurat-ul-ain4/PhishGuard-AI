from __future__ import annotations

import streamlit as st

from database import get_history, initialize_db, save_scan, summary
from detector import analyze_url

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide")
initialize_db()
st.title("🛡️ PhishGuard AI")
st.caption("URL phishing risk analysis · Educational Information Security project")

stats = summary()
cols = st.columns(3)
for col, title, value in zip(cols, ("Total scans", "Likely safe", "Potential phishing"),
                             (stats["total"], stats["safe"], stats["phishing"])):
    col.metric(title, value)

st.subheader("Scan a URL")
st.caption("Compare Character n-gram, Random Forest and a rules baseline on the same URL.")
with st.form("scan_form"):
    url = st.text_input("Website URL", placeholder="https://example.com")
    submitted = st.form_submit_button("Analyze URL", type="primary")

if submitted:
    result = analyze_url(url)
    if result["error"]:
        st.session_state.pop("last_result", None)
        st.error(result["error"])
    else:
        save_scan(url, result)
        st.session_state["last_result"] = result

result = st.session_state.get("last_result")
if result and "comparison" in result:
    st.subheader("Method comparison")
    st.code(result["url"], language=None)
    for error in result["errors"]:
        st.warning(error)
    for col, (name, score, verdict) in zip(st.columns(3), result["comparison"]):
        col.metric(name, f"{score:.1f}%")
        col.write(verdict)
    st.caption("The first available method supplies the primary result and history entry. Scores are not averaged.")
    st.divider()
    left, right = st.columns([1, 2])
    with left:
        st.metric("Phishing risk score", f"{result['risk']:.1f}%")
        st.progress(int(result["risk"]))
        if result["label"] == "Phishing":
            st.error("Potential phishing URL")
        elif result["label"] == "Suspicious":
            st.warning("Suspicious URL — check carefully")
        else:
            st.success("No strong phishing signals found")
        st.caption(f"Detection mode: {result['mode']}")
    with right:
        st.markdown("**URL signals (rule checks)**")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.write(f"• {reason}")
        else:
            st.write("No common warning signs found. This does not prove the URL is safe.")

st.divider()
st.subheader("Recent scan history")
history = get_history(10)
if history:
    st.dataframe(history, use_container_width=True, hide_index=True)
else:
    st.info("No scans yet. Your scan history will appear here.")

with st.expander("How to interpret results"):
    st.write("Risk is an estimate, not a guarantee. The baseline checks URL structure and common patterns. "
             "The two trained models use character patterns and numeric URL features respectively. "
             "Scores below 40 are likely safe, 40 to below 70 suspicious, and 70 or above potential phishing.")
