import streamlit as st
from time import monotonic
from collections import Counter
from detector import analyze_url
from database import record
from extras import pdf, decode

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide")
st.title("PhishGuard AI")
st.caption(
    "URL review  /  v2     •     No pages opened     •     No links stored on disk"
)
s = st.session_state
for k in ("history", "results", "times", "feedback"):
    s.setdefault(k, [])
mode = st.radio("Input", ["Single URL", "Bulk", "QR image"], horizontal=True)
if s.get("lastmode") != mode:
    s.results = []
    s.lastmode = mode
with st.form("scan", clear_on_submit=True):
    if mode == "Single URL":
        raw = st.text_input(
            "Website URL", placeholder="https://www.linkedin.com/in/…", max_chars=8192
        )
    elif mode == "Bulk":
        raw = st.text_area("One address per line · up to 10", max_chars=81930)
    else:
        img = st.file_uploader(
            "One QR code · JPEG or PNG · up to 4 MB", type=["png", "jpg", "jpeg"]
        )
    online = st.checkbox(
        "Share origin only (scheme, host, port) with Google Safe Browsing",
        disabled=mode != "Single URL",
    )
    vt = st.checkbox(
        "Share hostname with VirusTotal for a passive domain report",
        disabled=mode != "Single URL",
    )
    keep = st.checkbox("Keep domain and verdict in this session (last 25)")
    submit = st.form_submit_button("Analyze", type="primary")
if submit:
    s.results = []
    try:
        if mode == "QR image":
            urls = [decode(img.getvalue() if img else None)]
        elif mode == "Bulk":
            urls = [l for l in raw.splitlines() if l.strip()]
        else:
            urls = [raw]
    except Exception:
        urls = []
    now = monotonic()
    s.times = [t for t in s.times if now - t < 60]
    if not 1 <= len(urls) <= 10:
        st.error("Provide 1–10 addresses or one readable QR image.")
    elif len(s.times) + len(urls) > 30:
        st.error("Session limit of 30 addresses per minute. Try later.")
    else:
        s.times.extend([now] * len(urls))
        for url in urls:
            r = analyze_url(
                url, online and mode == "Single URL", vt and mode == "Single URL"
            )
            s.results.append(r)
            if keep and not r["error"]:
                record(s.history, r)
for i, r in enumerate(s.results):
    if r["error"]:
        st.error(f"Input {i+1} · " + r["error"])
        continue
    with st.container(border=True):
        st.caption(f"RESULT {i+1}  /  ADDRESS CHECK")
        st.text(r["host"])
        label = r["label"]
        color = (
            st.success
            if label == "Low risk"
            else st.error if label in ("High risk", "Threat listed") else st.warning
        )
        color(label + " — " + r["action"])
        st.subheader("Why this result?")
        for reason in r["reasons"]:
            st.text("• " + reason)
        st.caption(
            "Reputation · "
            + r["reputation"]
            + "   |   Page content, certificate and final redirects unchecked."
        )
        if r["scores"]:
            st.write("**Hostname model comparison**")
            for col, (k, v) in zip(st.columns(3), r["scores"].items()):
                col.metric(k, f"{v:.1%}")
            if r["score"] is not None:
                st.progress(
                    r["score"], text=f"Combined hostname score · {r['score']:.1%}"
                )
            else:
                st.warning("Legacy comparison only. Ensemble offline.")
            st.caption(
                "The score estimates hostname patterns. Rules can override it. Low risk is never a safety guarantee."
            )
            if r["terms"]:
                st.text(
                    "Strongest n-gram contributions to the linear model (signed log odds) · "
                    + r["terms"]
                )
        else:
            st.warning("Rules only · ML scores unavailable")
        if mode == "Single URL":
            with st.expander("Optional offline page review"):
                st.caption(
                    "Only use public HTML you already have. Never upload private portal pages. This separate review cannot verify the live site."
                )
                html = st.file_uploader(
                    "HTML snapshot · up to 500 KB",
                    type=["html", "htm"],
                    key="snapshot" + str(len(s.times)) + r["host"],
                )
                if html:
                    from evidence import inspect_html

                    try:
                        for note in inspect_html(r["host"], html.getvalue()):
                            st.text(note)
                    except Exception:
                        st.error("Cannot read snapshot. Check size and format.")
        st.download_button(
            "Download PDF review",
            pdf(r),
            f"phishguard-{i+1}.pdf",
            "application/pdf",
            key=f"pdf{i}",
        )
        with st.expander("Disagree with this result?"):
            choice = st.radio(
                "Your assessment",
                ["Expected legitimate", "Expected phishing"],
                key=f"choice{i}",
            )
            if st.button("Add to private review list", key=f"flag{i}"):
                s.feedback = (
                    [dict(domain=r["domain"], result=label, review=choice)] + s.feedback
                )[:25]
                st.success("Added for this session only. No training data changed.")
if s.history:
    st.subheader("Session history")
    st.caption(
        " · ".join(
            f"{k} {v}" for k, v in Counter(x["verdict"] for x in s.history).items()
        )
    )
    st.dataframe(s.history, hide_index=True)
if s.feedback:
    import json

    st.download_button(
        "Export feedback", json.dumps(s.feedback), "feedback.json", "application/json"
    )
if st.button("Clear results, history and feedback"):
    s.history = []
    s.feedback = []
    s.results = []
    st.rerun()
