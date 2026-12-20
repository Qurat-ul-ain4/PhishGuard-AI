"""Presentation only. User-supplied strings are never inserted into HTML."""

import streamlit as st
import os
import base64
from html import escape


def header():
    shield = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 220" aria-hidden="true" fill="none">
<g stroke="#71f5e2" opacity=".3"><circle cx="160" cy="110" r="106" stroke-dasharray="2 6"/><circle cx="160" cy="110" r="89"/><circle cx="160" cy="110" r="77" stroke-dasharray="25 7"/><path d="M0 74H42L78 110H115M320 60H272L222 110H205M35 170H87L133 124M224 136L252 164H317"/></g>
<g fill="#66e7d9"><circle cx="42" cy="74" r="4"/><circle cx="87" cy="170" r="4"/><circle cx="272" cy="60" r="4"/><circle cx="252" cy="164" r="4"/></g>
<path d="M160 42L216 65V105Q216 148 160 180Q104 148 104 105V65Z" fill="#123d53" stroke="#63f4d6" stroke-width="3"/>
<path d="M160 52L207 71V105Q207 143 160 169Z" fill="#28acaa" opacity=".26"/>
<path d="M136 108L153 125L187 89" stroke="#76ffda" stroke-linecap="round" stroke-linejoin="round" stroke-width="9"/></svg>"""
    st.html("""
<style>
[data-testid="stMainBlockContainer"]{max-width:1040px;padding-top:4.2rem;padding-bottom:3rem}
[data-testid="stForm"],[data-testid="stVerticalBlockBorderWrapper"]{border-radius:20px}
[data-testid="stForm"]{padding:clamp(16px,3vw,30px);box-shadow:0 8px 28px #092b4510;border:1px solid #829caa55}
[data-testid="stFormSubmitButton"] button{background:#08766b;border-color:#08766b;color:white;border-radius:12px;min-height:48px;font-weight:650}
[data-testid="stFormSubmitButton"] button:hover{background:#095b56;color:white}
[data-testid="stMetric"]{border:1px solid #77939c55;padding:14px;border-radius:14px}
[data-testid="stText"]{overflow-wrap:anywhere;white-space:pre-wrap}
.pg-hero{position:relative;display:flex;align-items:center;justify-content:space-between;overflow:hidden;background:radial-gradient(ellipse at 85% 80%,#075568,transparent 58%),linear-gradient(115deg,#0b172f,#0d3047);border-radius:22px;padding:28px 4%;color:white;min-height:180px}
.pg-hero .copy{position:relative;z-index:2}
.pg-hero .brand{font-size:clamp(31px,5vw,48px);font-weight:750;letter-spacing:-1.8px;line-height:1.2;margin:7px 0}
.pg-hero .eyebrow,.pg-host small{font-weight:700;letter-spacing:2px;font-size:11px}
.pg-hero .eyebrow,.pg-hero span{color:#70f1d3}
.pg-hero .sub{font-size:16px;color:#d0e7f3;max-width:460px}
.pg-hero img{position:absolute;width:320px;height:220px;right:1%;top:50%;transform:translateY(-50%)}
.pg-host{line-height:1.3;overflow-wrap:anywhere;padding:4px 0}
.pg-host strong{display:block;font-size:23px;letter-spacing:-.5px;margin-top:6px}
.pg-host small{opacity:.8}
@media(max-width:740px){.pg-hero img{opacity:.18;right:-86px}.pg-hero{padding:24px}.pg-hero .sub{max-width:90%}}
</style>
<div class="pg-hero"><div class="copy"><div class="eyebrow">LINK SECURITY &nbsp; / &nbsp; 2.2</div>
<div class="brand">PhishGuard <span>AI</span></div>
<div class="sub">Check a link before you open it. See the destination host and what deserves a closer look.</div></div>
<img alt="" src="data:image/svg+xml;base64,SHIELD_DATA" /></div>
""".replace("SHIELD_DATA", base64.b64encode(shield.encode()).decode()))


def services():
    status = lambda k: "configured" if os.getenv(k) else "key missing"
    st.caption(
        "Google Safe Browsing · "
        + status("SAFE_BROWSING_KEY")
        + "   |   VirusTotal · "
        + status("VT_API_KEY")
    )


def host_card(i, r):
    st.html(
        f'<div class="pg-host"><small>RESULT {i+1:02d} &nbsp; / &nbsp; DESTINATION HOST</small><strong>{escape(r["host"])}</strong></div>'
    )
