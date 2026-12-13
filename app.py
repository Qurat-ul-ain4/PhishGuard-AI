from __future__ import annotations

import streamlit as st

from detector import analyze_url

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide")
if "scans" not in st.session_state:
    st.session_state.scans = []
st.title("🛡️ PhishGuard AI")
st.caption("URL phishing risk analysis · Educational Information Security project")

scans = st.session_state.scans
stats = {"total": len(scans), "safe": sum(x["Result"] == "Likely safe" for x in scans), "phishing": sum(x["Result"] != "Likely safe" for x in scans)}
cols = st.columns(3)
for col, title, value in zip(cols, ("Total scans", "Likely safe", "Suspicious / phishing"),
                             (stats["total"], stats["safe"], stats["phishing"])):
    col.metric(title, value)

st.subheader("Scan a URL")
with st.form("scan_form"):
    url = st.text_input("Website URL", placeholder="https://example.com")
    submitted = st.form_submit_button("Analyze URL", type="primary")

if submitted:
    result = analyze_url(url)
    if result["error"]:
        st.error(result["error"])
    else:
        scans.insert(0, {"URL": url, "Result": result["label"], "Risk": round(result["risk"], 2), "Mode": result["mode"]})
        st.session_state.scans = scans[:1000]
        st.session_state["last_result"] = result

result = st.session_state.get("last_result")
if result:
    st.divider()
    left, right = st.columns([1, 2])
    with left:
        st.metric("Phishing risk score", f"{result['risk']:.1f} / 100")
        st.progress(int(result["risk"]))
        if result["label"] == "Phishing":
            st.error("Potential phishing URL")
        elif result["label"] == "Suspicious":
            st.warning("Suspicious URL — check carefully")
        else:
            st.success("No strong phishing signals found")
        st.caption(f"Detection mode: {result['mode']}")
    with right:
        st.markdown("**Why this result?**")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.write(f"• {reason}")
        elif result["risk"] < 30:
            st.write("No common URL warning signs were detected, and the model score is low. This is not a guarantee that the URL is safe.")
        else:
            st.write("The model matched URL text patterns learned during training, but no specific rule-based warning sign was detected. Review the URL carefully.")

st.divider()
st.subheader("Recent scan history (this session)")
history = scans[:10]
if history:
    st.dataframe(history, use_container_width=True, hide_index=True)
else:
    st.info("No scans yet. Your scan history will appear here.")

with st.expander("How to interpret results"):
    st.write("The score is an estimate out of 100, not a calibrated probability or a guarantee. "
             "Results can be wrong, especially for new URL patterns. Do not open suspicious links to test them.")
