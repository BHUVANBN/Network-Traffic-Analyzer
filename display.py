"""
Sentinel dashboard — styled after GNOME / libadwaita (Ubuntu Yaru).

Colours, fonts and radii come from .streamlit/config.toml, which defines
GNOME-style light and dark palettes with a dull slate-blue accent; Streamlit
follows the OS light/dark setting.
Custom HTML pieces (header bar, boxed lists, status page) use the system's
GNOME symbolic icons via icons.py; native widgets use Material Symbols.
"""
import base64
import datetime
import html
import threading
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

import capture
import geoip
import replay as replay_mod
from alert import detect_alerts
from analyzer import (analyze_packets, get_icmp_breakdown, get_size_distribution,
                      get_tcp_flag_counts, get_time_series)
from dns_tracker import get_top_domains
from exporter import get_csv_bytes
from geoip import get_hostname, get_ip_coords, get_ip_info, is_private
from icons import icon
from notifier import config_complete, reset_notifications, send_email_alert, send_test_email

BASE_DIR = Path(__file__).resolve().parent
LOGO_SVG = BASE_DIR / "assets" / "logo.svg"
LOGO_PNG = BASE_DIR / "assets" / "logo.png"

PROTOCOLS = ["All", "TCP", "UDP", "ICMP", "ARP", "Other"]
LOG_COLUMNS = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
               "size", "tcp_flags", "icmp_type", "info", "payload"]

# Mid-tone dull blues that read well on both light (white) and dark cards, so
# charts never depend on knowing the theme in Python (theme switches are
# applied by the browser instantly).
C_BLUE, C_SLATE, C_TEAL, C_STEEL, C_AMBER = "#6383a8", "#7d8fa3", "#4f9198", "#8aa1bb", "#b88f4d"
DONUT = [C_BLUE, C_STEEL, C_TEAL, C_AMBER, C_SLATE, "#5a6f86"]
# Map colours are translucent so they adapt to the card underneath.
MAP = dict(ocean="rgba(127,145,165,.10)", land="rgba(127,145,165,.38)",
           border="rgba(127,145,165,.75)", marker="#6383a8", outline="rgba(255,255,255,.85)")
SEVERITY = {"High": "err", "Medium": "warn", "Low": "warn"}

# Results from the background email thread (session_state is not thread-safe).
_EMAIL_STATUS = {}

esc = html.escape


# ── Styling ──────────────────────────────────────────────────────────────────
def _css():
    """All colours use CSS light-dark(), resolved by the browser from the
    color-scheme Streamlit sets on the app — so switching theme (or the OS
    switching light/dark) restyles instantly, without a page refresh."""
    st.markdown("""<style>
    @import url('https://fonts.googleapis.com/css2?family=Ubuntu+Sans:wght@400;500;600;700;800&family=Ubuntu+Sans+Mono&display=swap');
    :root{
      --card:light-dark(#ffffff,#363636);
      --card-border:light-dark(#e1e5ea,rgba(255,255,255,.06));
      --shadow:light-dark(0 1px 2px rgba(16,24,40,.05),0 1px 3px rgba(0,0,0,.35));
      --text:light-dark(#2b2f36,#f7f7f7);
      --dim:light-dark(#5f6b7a,rgba(247,247,247,.6));
      --hover:light-dark(rgba(40,60,90,.05),rgba(255,255,255,.05));
      --sep:light-dark(#e9edf1,rgba(255,255,255,.08));
      --accent:light-dark(#3f5f85,#9db8d6);
      --ok:light-dark(#1b7f3b,#57e389);
      --warn:light-dark(#b86e00,#ffa348);
      --err:light-dark(#c7162b,#ed333b);
    }
    [data-testid="stDecoration"]{display:none;}
    header[data-testid="stHeader"]{background:transparent;}
    .block-container{padding-top:2.2rem;max-width:1500px;}
    .ico{vertical-align:-3px;flex:none;}

    /* cards: bordered containers whose key starts with "card" */
    [class*="st-key-card"]{background:var(--card)!important;border:1px solid var(--card-border)!important;
        box-shadow:var(--shadow);}
    [data-testid="stMetric"]{background:var(--card);border-color:var(--card-border)!important;box-shadow:var(--shadow);}
    [data-testid="stMetricLabel"]{color:var(--dim);}

    /* header bar */
    .gn-title{display:flex;align-items:center;gap:12px;}
    .gn-title img{width:38px;height:38px;object-fit:contain;}
    .gn-title h1{font-size:1.35rem;font-weight:800;margin:0;padding:0;line-height:1.15;}
    .gn-title p{margin:0;font-size:.8rem;color:var(--dim);}
    .gn-chips{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;font-size:.82rem;color:var(--dim);
        padding-top:8px;}
    .gn-chips b{color:var(--text);font-weight:600;}
    .gn-chip{display:inline-flex;align-items:center;gap:6px;}

    /* status pill */
    .gn-pill{display:inline-flex;align-items:center;gap:7px;padding:3px 11px;border-radius:999px;
        font-size:.78rem;font-weight:700;}
    .gn-pill .dot{width:7px;height:7px;border-radius:50%;background:currentColor;}
    .gn-pill.live{color:var(--ok);background:color-mix(in srgb,var(--ok) 15%,transparent);}
    .gn-pill.live .dot{box-shadow:0 0 0 3px color-mix(in srgb,var(--ok) 25%,transparent);animation:pulse 2s infinite;}
    .gn-pill.idle{color:var(--dim);background:var(--hover);}
    .gn-pill.error{color:var(--err);background:var(--hover);}
    @keyframes pulse{50%{opacity:.45}}

    /* preferences-group title */
    .gn-group{display:flex;align-items:center;gap:8px;font-weight:700;font-size:.95rem;margin:.35rem 0 .45rem 2px;}
    .gn-group .sub{font-weight:400;color:var(--dim);font-size:.8rem;margin-left:2px;}
    .gn-group .count{margin-left:auto;font-weight:600;font-size:.75rem;color:var(--dim);}

    /* boxed list */
    .gn-list{background:var(--card);border:1px solid var(--card-border);border-radius:12px;
        box-shadow:var(--shadow);overflow:hidden;}
    .gn-row{display:flex;align-items:center;gap:12px;padding:10px 14px;min-height:52px;
        border-bottom:1px solid var(--sep);}
    .gn-row:last-child{border-bottom:none;}
    .gn-row:hover{background:var(--hover);}
    .gn-row .body{flex:1;min-width:0;}
    .gn-row .t{font-size:.88rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
    .gn-row .s{font-size:.78rem;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
    .gn-row .suffix{font-size:.8rem;color:var(--dim);white-space:nowrap;display:flex;align-items:center;gap:6px;}
    .gn-row .lead{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;flex:none;
        background:var(--hover);color:var(--dim);}
    .gn-row .lead.err{color:var(--err);}
    .gn-row .lead.warn{color:var(--warn);}
    .gn-row .lead.ok{color:var(--ok);background:color-mix(in srgb,var(--ok) 14%,transparent);}
    .mono{font-family:'Ubuntu Sans Mono','Ubuntu Mono',monospace;}
    .tag{display:inline-block;padding:1px 8px;border-radius:6px;font-size:.7rem;font-weight:700;
        letter-spacing:.03em;text-transform:uppercase;}
    .tag.err{color:#fff;background:var(--err);}
    .tag.warn{color:#2c2c2c;background:var(--warn);}

    /* status page (empty state) */
    .gn-status{text-align:center;padding:72px 20px 80px;}
    .gn-status .big{color:var(--dim);opacity:.6;margin-bottom:18px;}
    .gn-status h2{font-size:1.6rem;font-weight:800;margin:0 0 6px;}
    .gn-status p{color:var(--dim);margin:0;}

    /* sidebar */
    .gn-side-title{display:flex;align-items:center;gap:10px;margin:-.4rem 0 .6rem;}
    .gn-side-title img{width:28px;height:28px;}
    .gn-side-title span{font-weight:800;font-size:1.1rem;}
    .gn-side-label{display:flex;align-items:center;gap:7px;font-size:.78rem;font-weight:700;color:var(--dim);
        margin:1.1rem 0 .3rem;}
    </style>""", unsafe_allow_html=True)


def _chart_layout(height=260):
    return dict(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                margin=dict(t=8, b=8, l=4, r=4), height=height,
                xaxis_title=None, yaxis_title=None)


def _load_logo():
    try:
        b64 = base64.b64encode(LOGO_SVG.read_bytes()).decode()
        return f'<img src="data:image/svg+xml;base64,{b64}" alt="Sentinel">'
    except OSError:
        return icon("app", 32)


LOGO = _load_logo()


def _group(title, ico, sub="", count=""):
    """libadwaita preferences-group style heading."""
    st.markdown(f'<div class="gn-group">{icon(ico, 16)}<span>{esc(title)}</span>'
                f'{f"<span class=sub>{esc(sub)}</span>" if sub else ""}'
                f'{f"<span class=count>{esc(count)}</span>" if count else ""}</div>',
                unsafe_allow_html=True)


def _row(title, subtitle="", lead="info", lead_cls="", suffix="", mono=False):
    """A boxed-list row: round icon, title + subtitle, suffix. Inputs must be pre-escaped."""
    t_cls = "t mono" if mono else "t"
    sub = f'<div class="s">{subtitle}</div>' if subtitle else ""
    return (f'<div class="gn-row"><div class="lead {lead_cls}">{icon(lead, 16)}</div>'
            f'<div class="body"><div class="{t_cls}">{title}</div>{sub}</div>'
            f'<div class="suffix">{suffix}</div></div>')


def _boxed(rows):
    st.markdown(f'<div class="gn-list">{"".join(rows)}</div>', unsafe_allow_html=True)


# ── Session state ────────────────────────────────────────────────────────────
def _init_session():
    defaults = {
        "session_start":   datetime.datetime.now(),
        "alert_history":   {},      # alert key -> record
        "email_cfg":       {},
        "email_alerts_on": False,
        "email_high_only": True,
        "replay_thread":   None,
        "replay_stop":     None,
        "autostarted":     False,
        "iface":           "any",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _replaying():
    t = st.session_state.replay_thread
    return t is not None and t.is_alive()


def _stop_replay():
    ev = st.session_state.replay_stop
    if ev is not None:
        ev.set()


def _reset_session():
    _stop_replay()
    capture.clear()
    st.session_state.alert_history = {}
    st.session_state.session_start = datetime.datetime.now()
    reset_notifications()


# ── Sidebar (static controls — not re-run by the auto-refresh fragment) ─────
def _side_label(text, ico):
    st.sidebar.markdown(f'<div class="gn-side-label">{icon(ico, 14)}{esc(text)}</div>',
                        unsafe_allow_html=True)


def _sidebar():
    ss = st.session_state
    sb = st.sidebar
    sb.markdown(f'<div class="gn-side-title">{LOGO}<span>Sentinel</span></div>', unsafe_allow_html=True)

    _side_label("Capture", "network")
    ifaces = capture.get_interfaces()
    if ss.iface not in ifaces:
        ss.iface = "any"
    sb.selectbox("Interface", ifaces, key="iface", disabled=capture.is_capturing,
                 help="Network interface to sniff. 'any' uses scapy's default. "
                      "Stop the capture to change it.")
    if capture.capture_error:
        sb.error(capture.capture_error, icon=":material/error:")
    elif capture.is_running() and not capture.is_capturing:
        sb.caption("Stopping capture…")
    refresh = sb.slider("Refresh interval", 1, 10, 2, format="%d s",
                        help="How often the dashboard updates while capturing.")

    _side_label("Analysis", "search")
    proto = sb.segmented_control("Protocol", PROTOCOLS, default="All", required=True,
                                 help="Filters charts and the packet log. Alerts always use all traffic.")
    with sb.expander("Detection sensitivity", icon=":material/tune:"):
        window = st.slider("Detection window", 5, 60, 10, format="%d s")
        ps = st.slider("Port scan — distinct ports", 5, 200, 15,
                       help="Distinct destination ports probed with bare SYNs by one source in the window.")
        fl = st.slider("Flood — packets / second", 50, 5000, 500, step=50,
                       help="Average packet rate from one source over the window.")
        syn = st.slider("SYN flood — bare SYNs", 10, 1000, 50, step=10,
                        help="Bare SYN packets from one source in the window.")

    _side_label("Privacy & notifications", "app")
    geoip.enabled = sb.toggle(":material/public: GeoIP lookups", value=True,
                              help="Sends public IP addresses to ip-api.com to resolve their location.")
    _email_settings(sb)

    _side_label("Tools", "history")
    _replay_settings(sb)
    return dict(proto=proto or "All", window=window, ps=ps, fl=fl, syn=syn, refresh=refresh)


def _email_settings(sb):
    ss = st.session_state
    with sb.expander("Email alerts", icon=":material/mail:"):
        with st.form("email_form", border=False):
            cfg = ss.email_cfg
            host = st.text_input("SMTP host", cfg.get("smtp_host", "smtp.gmail.com"))
            port = st.number_input("SMTP port", 1, 65535, int(cfg.get("smtp_port", 587)),
                                   help="587 = STARTTLS, 465 = SSL")
            user = st.text_input("Username / sender", cfg.get("smtp_user", ""))
            pwd = st.text_input("Password", cfg.get("smtp_pass", ""), type="password",
                                help="For Gmail use an App Password.")
            to = st.text_input("Send alerts to", cfg.get("to_email", ""))
            if st.form_submit_button("Save", icon=":material/save:", width="stretch"):
                ss.email_cfg = dict(smtp_host=host.strip(), smtp_port=int(port),
                                    smtp_user=user.strip(), smtp_pass=pwd, to_email=to.strip())
                st.success("Saved", icon=":material/check_circle:")
        ready = config_complete(ss.email_cfg)
        st.toggle("Email on new alerts", key="email_alerts_on", disabled=not ready)
        st.checkbox("High severity only", key="email_high_only", disabled=not ready)
        if st.button("Send test email", icon=":material/send:", disabled=not ready, width="stretch"):
            with st.spinner("Sending…"):
                ok, info = send_test_email(ss.email_cfg)
            if ok:
                st.success(info, icon=":material/check_circle:")
            else:
                st.error(info, icon=":material/error:")
        if _EMAIL_STATUS:
            ok, info = _EMAIL_STATUS["last"]
            st.caption((":material/check_circle: " if ok else ":material/error: ") + info)


def _replay_settings(sb):
    ss = st.session_state
    with sb.expander("Replay a capture", icon=":material/replay:"):
        up = st.file_uploader("CSV exported by Sentinel", type=["csv"])
        speed = st.select_slider("Speed", [10, 20, 50, 100, 500, 1000], value=50,
                                 format_func=lambda v: f"{v} pkt/s")
        c1, c2 = st.columns(2)
        if c1.button("Play", icon=":material/play_arrow:", disabled=up is None or _replaying(),
                     width="stretch"):
            pkts = replay_mod.load_csv(up)
            if not pkts:
                st.error("No packets found in that file.", icon=":material/error:")
            else:
                ss.replay_stop = threading.Event()
                ss.replay_thread = replay_mod.replay_into(
                    pkts, capture.add_packet, delay=1.0 / speed, stop_event=ss.replay_stop)
                st.rerun()
        if c2.button("Stop", icon=":material/stop:", disabled=not _replaying(), width="stretch"):
            _stop_replay()
            st.rerun()
        if _replaying():
            st.caption("Replay in progress…")


# ── Header bar ───────────────────────────────────────────────────────────────
def _headerbar(cnt):
    ss = st.session_state
    if capture.capture_error:
        pill = '<span class="gn-pill error"><span class="dot"></span>Capture error</span>'
    elif capture.is_capturing:
        pill = (f'<span class="gn-pill live"><span class="dot"></span>Live · '
                f'{esc(capture.current_iface or "any")}</span>')
    elif _replaying():
        pill = '<span class="gn-pill live"><span class="dot"></span>Replaying</span>'
    else:
        pill = '<span class="gn-pill idle"><span class="dot"></span>Paused</span>'

    elapsed = str(datetime.datetime.now() - ss.session_start).split(".")[0]
    buf_pct = int(cnt / capture.MAX_PACKETS * 100)
    n_alerts = len(ss.alert_history)

    left, right = st.columns([3, 2], vertical_alignment="center")
    with left:
        st.markdown(f"""<div class="gn-title">{LOGO}
              <div><h1>Sentinel</h1><p>Network Traffic Analyzer</p></div></div>
            <div class="gn-chips">{pill}
              <span class="gn-chip">{icon('history', 14)}Session <b>{elapsed}</b></span>
              <span class="gn-chip">{icon('list', 14)}Buffer <b>{cnt:,}</b> / {capture.MAX_PACKETS:,} ({buf_pct}%)</span>
              <span class="gn-chip">{icon('warning', 14)}<b>{n_alerts}</b> alert{'s' if n_alerts != 1 else ''}</span>
            </div>""", unsafe_allow_html=True)
    with right:
        bar = st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center")
        with bar:
            if capture.is_capturing:
                if st.button("Stop", icon=":material/pause:", help="Pause packet capture"):
                    capture.stop_capture()
                    st.rerun(scope="app")
            else:
                if st.button("Start", icon=":material/play_arrow:", type="primary",
                             disabled=capture.is_running(), help="Start packet capture"):
                    capture.start_capture_thread(ss.iface)
                    st.rerun(scope="app")
            fname = f"capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            st.download_button("Export", icon=":material/download:",
                               data=lambda: get_csv_bytes(capture.get_packets()) or b"",
                               file_name=fname, mime="text/csv", disabled=cnt == 0,
                               on_click="ignore", help="Download the packet buffer as CSV")
            if st.button("", icon=":material/delete_sweep:", type="tertiary",
                         help="Reset session — clears packets, DNS log and alerts"):
                _reset_session()
                st.rerun(scope="app")
    st.write("")


# ── Alerts ───────────────────────────────────────────────────────────────────
def _record_alerts(alerts):
    ss = st.session_state
    now = datetime.datetime.now().strftime("%H:%M:%S")
    for a in alerts:
        rec = ss.alert_history.get(a["key"])
        if rec is None:
            ss.alert_history[a["key"]] = {"first_seen": now, "last_seen": now,
                                          "type": a["type"], "severity": a["severity"],
                                          "message": a["message"], "hits": 1}
        else:
            rec.update(last_seen=now, message=a["message"], hits=rec["hits"] + 1)

        if (ss.email_alerts_on and config_complete(ss.email_cfg)
                and (a["severity"] == "High" or not ss.email_high_only)):
            send_email_alert(a, ss.email_cfg,
                             on_result=lambda ok, info: _EMAIL_STATUS.update(last=(ok, info)))


def _render_alerts(alerts, window):
    ss = st.session_state
    _group("Threats", "warning", sub=f"last {window}s",
           count=f"{len(alerts)} active" if alerts else "")
    if alerts:
        rows = []
        for a in alerts:
            cls = SEVERITY.get(a.get("severity"), "warn")
            rows.append(_row(esc(a["type"].title()), esc(a["message"]), lead="warning", lead_cls=cls,
                             suffix=f'<span class="tag {cls}">{esc(a["severity"])}</span>'))
        _boxed(rows)
    else:
        _boxed([_row("No active threats", "Traffic looks normal in the detection window",
                     lead="ok", lead_cls="ok")])

    if ss.alert_history:
        with st.expander(f"Alert history · {len(ss.alert_history)}", icon=":material/history:"):
            hist = pd.DataFrame(list(ss.alert_history.values()))[
                ["first_seen", "last_seen", "type", "severity", "hits", "message"]]
            st.dataframe(hist, width="stretch", hide_index=True, column_config={
                "first_seen": "First seen", "last_seen": "Last seen", "type": "Type",
                "severity": "Severity", "hits": st.column_config.NumberColumn("Hits", format="%d"),
                "message": "Latest detail"})


# ── Dashboard body ───────────────────────────────────────────────────────────
def _status_page(title, text, ico="network"):
    st.markdown(f'<div class="gn-status"><div class="big">{icon(ico, 96)}</div>'
                f'<h2>{esc(title)}</h2><p>{esc(text)}</p></div>', unsafe_allow_html=True)


def _bar(x, y, color, height=240, horizontal=False):
    if horizontal:
        fig = px.bar(x=y, y=x, orientation="h", color_discrete_sequence=[color])
        fig.update_yaxes(autorange="reversed", type="category")
    else:
        fig = px.bar(x=x, y=y, color_discrete_sequence=[color])
    fig.update_traces(marker_line_width=0, hovertemplate="%{y}: %{x}<extra></extra>" if horizontal
                      else "%{x}: %{y}<extra></extra>")
    fig.update_layout(**_chart_layout(height), bargap=.35)
    st.plotly_chart(fig, width="stretch")


def _donut(values, names, height=240):
    fig = px.pie(values=values, names=names, hole=.7, color_discrete_sequence=DONUT)
    fig.update_traces(textinfo="none", hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
                      marker=dict(line=dict(width=0)))
    fig.update_layout(**_chart_layout(height), showlegend=True,
                      legend=dict(orientation="v", yanchor="middle", y=.5, x=1.02))
    st.plotly_chart(fig, width="stretch")


def _body(opts):
    packets = capture.get_packets()
    _headerbar(len(packets))

    df, summary, proto_dist = analyze_packets(packets)

    # Alerts always evaluate all traffic, independent of the protocol filter.
    alerts = detect_alerts(df, opts["ps"], opts["fl"], opts["syn"], window=opts["window"])
    _record_alerts(alerts)

    if df.empty:
        if capture.capture_error:
            _status_page("Unable to Capture", capture.capture_error, "error")
        elif capture.is_capturing:
            _status_page("Waiting for Traffic", "The capture engine is running — packets will appear here.")
        else:
            _status_page("Capture Paused", "Press Start, or replay a saved capture from the sidebar.")
        return

    proto = opts["proto"]
    df_view = df[df["protocol"] == proto] if proto != "All" else df
    ts = get_time_series(df_view)

    # ── Overview metrics ──
    m = st.columns(7)
    m[0].metric("Packets", f"{summary['total']:,}", border=True, icon=":material/stacks:")
    m[1].metric("TCP", f"{summary['tcp']:,}", border=True, icon=":material/swap_horiz:")
    m[2].metric("UDP", f"{summary['udp']:,}", border=True, icon=":material/sync_alt:")
    m[3].metric("ICMP", f"{summary['icmp']:,}", border=True, icon=":material/network_ping:")
    m[4].metric("ARP", f"{summary['arp']:,}", border=True, icon=":material/lan:")
    m[5].metric("Data", summary["total_size"], border=True, icon=":material/database:")
    m[6].metric("Avg rate", summary["rate"], border=True, icon=":material/speed:")
    st.write("")

    if df_view.empty:
        st.info(f"No {proto} packets in the buffer yet.", icon=":material/filter_alt:")

    # ── Traffic ──
    t1, t2 = st.columns([2, 1])
    with t1:
        _group("Traffic", "traffic", sub="packets per second · last 2 min")
        with st.container(border=True, key="card_traffic"):
            if not ts.empty:
                fig = px.area(ts, x="time", y="count", color_discrete_sequence=[C_BLUE])
                fig.update_traces(line=dict(width=2), hovertemplate="%{x|%H:%M:%S}: %{y} pkt/s<extra></extra>")
                fig.update_layout(**_chart_layout(250))
                st.plotly_chart(fig, width="stretch")
            else:
                st.caption("No traffic in the last 2 minutes.")
    with t2:
        _group("Protocols", "speed")
        with st.container(border=True, key="card_proto"):
            _donut(list(proto_dist.values()), list(proto_dist.keys()), height=250)

    # ── Top talkers ──
    view_src = df_view["src_ip"].value_counts().head(6)
    view_dst = df_view["dst_ip"].value_counts().head(6)
    a1, a2 = st.columns(2)
    with a1:
        _group("Top sources", "upload")
        with st.container(border=True, key="card_src"):
            if not view_src.empty:
                _bar(list(view_src.index), list(view_src.values), C_BLUE, horizontal=True)
    with a2:
        _group("Top destinations", "download")
        with st.container(border=True, key="card_dst"):
            if not view_dst.empty:
                _bar(list(view_dst.index), list(view_dst.values), C_SLATE, horizontal=True)

    # ── Hosts + Threats ──
    h1, h2 = st.columns(2)
    with h1:
        _group("Hosts", "server", sub="busiest addresses")
        top_ips = list(dict.fromkeys(list(view_src.index) + list(view_dst.index)))[:6]
        rows = []
        for ip in top_ips:
            host = get_hostname(ip)
            local = is_private(ip)
            loc = get_ip_info(ip)
            rows.append(_row(esc(ip), esc(host) if host != ip else ("Local network" if local else "No reverse DNS"),
                             lead="computer" if local else "globe", mono=True,
                             suffix=f'{icon("location", 14)}{esc(loc)}'))
        _boxed(rows)
    with h2:
        _render_alerts(alerts, opts["window"])
    st.write("")

    # ── Packet analysis ──
    sz = get_size_distribution(df_view)
    flags = get_tcp_flag_counts(df_view)
    icmp = get_icmp_breakdown(df_view)
    panels = [p for p in (("Packet sizes", "list", sz), ("TCP flags", "network", flags),
                          ("ICMP types", "info", icmp)) if p[2]]
    if panels:
        cols = st.columns(len(panels))
        for i, (col, (title, ico, data)) in enumerate(zip(cols, panels)):
            with col:
                _group(title, ico)
                with st.container(border=True, key=f"card_an{i}"):
                    if title == "ICMP types":
                        _donut(list(data.values()), list(data.keys()), height=220)
                    else:
                        _bar(list(data.keys()), list(data.values()), (C_BLUE, C_SLATE)[i % 2], height=220)

    # ── DNS ──
    top_domains = get_top_domains(capture.get_dns_queries())
    if top_domains:
        _group("DNS queries", "dns", sub="most requested domains", count=f"{len(top_domains)} shown")
        with st.container(border=True, key="card_dns"):
            d1, d2 = st.columns([2, 3])
            dns_df = pd.DataFrame(list(top_domains.items()), columns=["Domain", "Queries"])
            with d1:
                st.dataframe(dns_df, width="stretch", hide_index=True, height=260, column_config={
                    "Queries": st.column_config.ProgressColumn(
                        "Queries", format="%d", min_value=0, max_value=int(dns_df["Queries"].max()))})
            with d2:
                _bar(list(dns_df["Domain"].head(8)), list(dns_df["Queries"].head(8)), C_TEAL,
                     height=260, horizontal=True)

    # ── World map ──
    if geoip.enabled:
        talkers = pd.concat([df["src_ip"], df["dst_ip"]]).value_counts()
        public = [ip for ip in talkers.index if not is_private(ip)][:20]
        points = []
        for ip in public:
            c_ = get_ip_coords(ip)
            if c_:
                points.append({"ip": ip, "lat": c_[0], "lon": c_[1], "location": get_ip_info(ip),
                               "packets": int(talkers[ip])})
        _group("World map", "globe", sub="public endpoints · size = packets")
        with st.container(border=True, key="card_map"):
            if points:
                map_df = pd.DataFrame(points)
                fig = px.scatter_geo(map_df, lat="lat", lon="lon", size="packets", size_max=26,
                                     hover_name="ip",
                                     hover_data={"location": True, "packets": True, "lat": False, "lon": False})
                fig.update_traces(marker=dict(color=MAP["marker"], opacity=.9, sizemin=6,
                                              line=dict(width=1.5, color=MAP["outline"])))
                fig.update_geos(projection_type="natural earth", showframe=False,
                                bgcolor="rgba(0,0,0,0)",
                                showocean=True, oceancolor=MAP["ocean"],
                                showland=True, landcolor=MAP["land"],
                                showcountries=True, countrycolor=MAP["border"], countrywidth=.6,
                                showcoastlines=True, coastlinecolor=MAP["border"], coastlinewidth=.6,
                                showlakes=False, lataxis_range=[-58, 85])
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", height=440,
                                  margin=dict(t=0, b=0, l=0, r=0), showlegend=False)
                st.plotly_chart(fig, width="stretch")
            else:
                st.caption("Resolving public IP locations…" if public else "No public IPs seen yet.")

    # ── Packet log ──
    _group("Packets", "list", sub=f"latest 50{f' · {proto} only' if proto != 'All' else ''}")
    cols = [c for c in LOG_COLUMNS if c in df_view.columns]
    st.dataframe(df_view[cols].tail(50).iloc[::-1], width="stretch", hide_index=True, column_config={
        "timestamp": "Time", "src_ip": "Source", "src_port": st.column_config.NumberColumn("Port", format="%d"),
        "dst_ip": "Destination", "dst_port": st.column_config.NumberColumn("Port ", format="%d"),
        "protocol": "Proto", "size": st.column_config.NumberColumn("Size", format="%d B"),
        "tcp_flags": "Flags", "icmp_type": "ICMP", "info": "Summary", "payload": "Payload"})


# ── Entry point ──────────────────────────────────────────────────────────────
def show_dashboard():
    st.set_page_config(page_title="Sentinel · Network Traffic Analyzer",
                       page_icon=str(LOGO_PNG) if LOGO_PNG.exists() else ":material/shield:",
                       layout="wide")
    _init_session()

    # Auto-start capture once per browser session (not after the user stops it).
    if not st.session_state.autostarted:
        st.session_state.autostarted = True
        if not capture.is_capturing:
            capture.start_capture_thread(None if st.session_state.iface == "any"
                                         else st.session_state.iface)

    _css()
    opts = _sidebar()

    live = capture.is_capturing or _replaying()

    @st.fragment(run_every=opts["refresh"] if live else None)
    def _live_body():
        _body(opts)
        # When capture stops (or errors) or a replay finishes, refresh the
        # whole page so the sidebar controls and refresh schedule update.
        if live != (capture.is_capturing or _replaying()):
            st.rerun(scope="app")

    _live_body()


if __name__ == "__main__":
    show_dashboard()
