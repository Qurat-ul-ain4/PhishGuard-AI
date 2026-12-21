import streamlit as st
from time import monotonic
from collections import Counter
from detector import analyze_url, load
from database import record
from extras import pdf, decode
from automatic import review

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide")
from design import header, host_card, services
import os

header()
s = st.session_state
for k in ("history", "results", "times", "feedback"):
    s.setdefault(k, [])
mode = st.radio(
    "Input",
    ["Single URL", "Bulk", "QR image"],
    horizontal=True,
    label_visibility="collapsed",
)
if s.get("lastmode") != mode:
    s.results = []
    s.lastmode = mode


def remember(setting):
    s[setting] = s["widget_" + setting]


def provider(name, key, setting):
    available = bool(os.getenv(key))
    return st.checkbox(
        name,
        value=available and s.get(setting, True),
        disabled=not available,
        key="widget_" + setting,
        on_change=remember,
        args=(setting,),
    )


online = vt = auto = False
if mode == "Single URL":
    st.caption(
        "Analyze requests public HTTPS pages from the destination, including the path. Google and VirusTotal receive no path or query. Turn all three off for local checks. Never paste private links."
    )
    with st.expander("Privacy & optional checks", expanded=True):
        services()
        auto = st.checkbox(
            "Analyze public HTML automatically",
            value=s.get("use_html", True),
            key="widget_use_html",
            on_change=remember,
            args=("use_html",),
        )
        online = provider(
            "Send origin only to Google Safe Browsing",
            "SAFE_BROWSING_KEY",
            "use_google",
        )
        vt = provider("Send hostname only to VirusTotal", "VT_API_KEY", "use_vt")
    st.caption(
        "Selected checks · "
        + (
            ", ".join(
                n
                for n, b in [
                    ("HTML", auto),
                    ("Google Safe Browsing", online),
                    ("VirusTotal", vt),
                ]
                if b
            )
            or "Local only"
        )
    )
else:
    st.caption("Bulk and QR scans use local checks only.")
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
    st.caption("Remove passwords, private tokens and personal details before scanning.")
    keep = st.checkbox("Keep domain and verdict in this session (last 25)")
    submit = st.form_submit_button("Analyze", type="primary", use_container_width=True)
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
            if auto and mode == "Single URL" and not r["error"]:
                with st.spinner("Checking static HTML…"):
                    review(url, r)
            s.results.append(r)
            if keep and not r["error"]:
                record(s.history, r)
for i, r in enumerate(s.results):
    if r["error"]:
        st.error(f"Input {i+1} · " + r["error"])
        continue
    with st.container(border=True):
        host_card(i, r)
        label = r["label"]
        color = (
            st.success
            if label == "Low risk"
            else st.error if label in ("High risk", "Threat listed") else st.warning
        )
        color(label + " — " + r["action"])
        if "combined" in r:
            st.progress(
                r["combined"], text=f"Hostname + HTML score · {r['combined']:.1%}"
            )
            st.caption(
                "An estimate from static HTML and hostname patterns. Reputation and safety rules can override it."
            )
        st.subheader("Why this result?")
        for reason in r["reasons"]:
            st.text("• " + reason)
        st.caption(
            "Reputation · "
            + r["reputation"]
            + "   |   "
            + r.get("html_status", "Automatic HTML scan off.")
        )
        if r["scores"]:
            with st.expander("Compare model scores", expanded=mode == "Single URL"):
                st.write("**Hostname model comparison**")
                for col, (k, v) in zip(st.columns(3), r["scores"].items()):
                    col.metric(k, f"{v:.1%}")
                if r["score"] is not None:
                    st.progress(
                        r["score"], text=f"Hostname ensemble score · {r['score']:.1%}"
                    )
                else:
                    st.warning("Legacy comparison only. Ensemble offline.")
                st.caption(
                    "The score estimates hostname patterns. Rules can override it. Low risk is never a safety guarantee."
                )
                if r["score"] is not None:
                    blend = load()[2]
                    import math

                    def without(weight, score):
                        odds = float(blend.intercept_[0]) + sum(
                            float(w) * v
                            for w, v in zip(blend.coef_[0], r["scores"].values())
                        )
                        return 1 / (
                            1 + math.exp(-(odds + float(weight) * (0.5 - score)))
                        )

                    changes = {
                        name: 100 * (r["score"] - without(w, v))
                        for w, (name, v) in zip(blend.coef_[0], r["scores"].items())
                    }
                    top = max(changes, key=lambda k: abs(changes[k]))
                    direction = "higher" if changes[top] >= 0 else "lower"
                    st.caption(
                        f"{top} had the largest effect. The hostname score is {abs(changes[top]):.1f} percentage points {direction} than if that model alone scored 50%. This explains the score, while the address checks above explain the verdict."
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
                        from page_model import page_result

                        try:
                            st.info(page_result(html.getvalue()))
                        except ValueError:
                            st.caption(
                                "Provide a complete HTML document with html and body tags for page scoring."
                            )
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
if (s.results or s.history or s.feedback) and st.button(
    "Clear results, history and feedback"
):
    s.history = []
    s.feedback = []
    s.results = []
    st.rerun()

if not s.results:
    st.caption("Three hostname models  ·  Domain checks  ·  Downloadable PDF reports")
