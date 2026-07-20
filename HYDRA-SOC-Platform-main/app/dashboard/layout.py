"""
HYDRA SOC Dashboard — Full Upgrade
===================================
Story cards, insider tab, stacked area timeline, ML badge,
blast radius modal, dismiss taxonomy, suppression panel, shift brief.
"""
import json
import requests
import pandas as pd
from datetime import datetime, timedelta
import dash
from dash import dcc, html, Input, Output, State, callback_context, no_update
import dash_bootstrap_components as dbc
import plotly.graph_objects as go
import plotly.express as px
from loguru import logger
import os

API_BASE = os.getenv("API_URL", "http://127.0.0.1:5000/api")

# ── Design tokens ────────────────────────────────────────────────────────────
C = {
    "bg":       "#0d1117",
    "surface":  "#161b22",
    "card":     "#1c2128",
    "border":   "#30363d",
    "text":     "#e6edf3",
    "subtext":  "#8b949e",
    "accent":   "#58a6ff",
    "green":    "#3fb950",
    "critical": "#f85149",
    "high":     "#d29922",
    "medium":   "#58a6ff",
    "low":      "#3fb950",
    "purple":   "#bc8cff",
    "teal":     "#39d353",
    "pink":     "#ff7b72",
}

SEV_COLOR = {
    "CRITICAL": C["critical"],
    "HIGH":     C["high"],
    "MEDIUM":   C["medium"],
    "LOW":      C["low"],
}

STATUS_COLOR = {
    "NEW":       "#f85149",
    "REVIEWING": "#d29922",
    "RESOLVED":  "#3fb950",
    "DISMISSED": "#8b949e",
    "ESCALATED": "#bc8cff",
}

DISMISS_REASONS = [
    {"label": "🔍 Known scanner",        "value": "known_scanner"},
    {"label": "🧪 Dev/test traffic",     "value": "dev_traffic"},
    {"label": "🔧 Patch window",          "value": "patch_window"},
    {"label": "🏢 Vendor tool",           "value": "vendor_tool"},
    {"label": "⚙️ Misconfigured asset",   "value": "misconfigured_asset"},
    {"label": "📝 Other",                 "value": "other"},
]

# ── App ─────────────────────────────────────────────────────────────────────
app = dash.Dash(
    __name__,
    external_stylesheets=[dbc.themes.DARKLY],
    title="HYDRA SOC",
    suppress_callback_exceptions=True,
)

server = app.server  # expose Flask server for gunicorn


# ── Helpers ──────────────────────────────────────────────────────────────────
def _dark_layout(**kwargs):
    base = {
        "paper_bgcolor": C["bg"],
        "plot_bgcolor":  C["bg"],
        "font":  {"color": C["text"], "family": "Inter, system-ui, sans-serif"},
        "margin": {"l": 40, "r": 20, "t": 40, "b": 40},
        "xaxis": {"gridcolor": C["border"]},
        "yaxis": {"gridcolor": C["border"]},
    }
    base.update(kwargs)
    return base


def _empty_fig(msg="No Data"):
    fig = go.Figure()
    fig.add_annotation(text=msg, x=0.5, y=0.5, showarrow=False,
                        font={"color": C["subtext"], "size": 14})
    fig.update_layout(**_dark_layout(
        xaxis={"showgrid": False, "showticklabels": False},
        yaxis={"showgrid": False, "showticklabels": False}
    ))
    return fig


def _api_get(path, timeout=4):
    try:
        return requests.get(f"{API_BASE}{path}", timeout=timeout).json()
    except Exception:
        return {}


def _api_post(path, payload, timeout=5):
    try:
        return requests.post(f"{API_BASE}{path}", json=payload, timeout=timeout).json()
    except Exception as e:
        return {"error": str(e)}


def _sev_badge(severity):
    color = SEV_COLOR.get(severity, C["medium"])
    return html.Span(
        severity,
        style={
            "background": color + "33",
            "color": color,
            "border": f"1px solid {color}",
            "borderRadius": "4px",
            "padding": "1px 8px",
            "fontSize": "11px",
            "fontWeight": "700",
            "letterSpacing": "0.5px",
        }
    )


def _attack_badge(attack_type):
    return html.Span(
        attack_type,
        style={
            "background": C["accent"] + "22",
            "color": C["accent"],
            "border": f"1px solid {C['accent']}44",
            "borderRadius": "12px",
            "padding": "2px 10px",
            "fontSize": "12px",
            "fontWeight": "600",
        }
    )


def _status_pill(status):
    color = STATUS_COLOR.get(status, C["subtext"])
    return html.Span(
        status,
        style={
            "background": color + "22",
            "color": color,
            "border": f"1px solid {color}44",
            "borderRadius": "12px",
            "padding": "2px 8px",
            "fontSize": "11px",
            "fontWeight": "600",
        }
    )


def _confidence_bar(confidence):
    pct = int((confidence or 0) * 100)
    color = C["critical"] if pct > 90 else C["high"] if pct > 70 else C["medium"]
    return html.Div([
        html.Div(style={
            "width": f"{pct}%",
            "height": "4px",
            "background": f"linear-gradient(90deg, {color}, {color}88)",
            "borderRadius": "2px",
            "transition": "width 0.3s ease",
        }),
    ], style={"background": C["border"], "borderRadius": "2px",
               "width": "120px", "height": "4px"})


def _incident_card(inc, idx):
    """Build a full story card for one incident."""
    inc_id    = inc.get("id", idx)
    severity  = inc.get("severity", "MEDIUM")
    attack    = inc.get("attack_type", "Unknown")
    src_ip    = inc.get("src_ip", "?")
    dst_ip    = inc.get("dst_ip", "?")
    mitre_id  = inc.get("mitre_id","")
    confidence= float(inc.get("confidence", 0))
    narrative = inc.get("narrative") or "Analysis in progress…"
    ts_raw    = inc.get("timestamp", "")
    status    = inc.get("status", "NEW")
    country   = inc.get("country") or ""

    sev_color = SEV_COLOR.get(severity, C["medium"])

    # Truncate narrative to 2 lines
    if len(narrative) > 220:
        narrative = narrative[:220] + "…"

    ts_display = ""
    try:
        dt = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
        ts_display = dt.strftime("%d %b %H:%M")
    except Exception:
        ts_display = str(ts_raw)[:16]

    card = dbc.Card([
        # Severity color bar
        html.Div(style={
            "height": "4px",
            "background": f"linear-gradient(90deg, {sev_color}, {sev_color}55)",
        }),
        dbc.CardBody([
            # Row 1: badges + timestamp
            html.Div([
                html.Div([
                    _sev_badge(severity),
                    html.Span(" ", style={"marginLeft": "6px"}),
                    _attack_badge(attack),
                    html.Span(" ", style={"marginLeft": "6px"}),
                    html.Span(
                        f"MITRE {mitre_id}" if mitre_id else "",
                        style={"color": C["purple"], "fontSize": "11px",
                               "fontFamily": "monospace"}
                    ),
                ], style={"display": "flex", "alignItems": "center", "gap": "4px"}),
                html.Div([
                    _status_pill(status),
                    html.Span(ts_display, style={
                        "color": C["subtext"], "fontSize": "11px", "marginLeft": "8px"
                    }),
                ], style={"display": "flex", "alignItems": "center"}),
            ], style={"display": "flex", "justifyContent": "space-between",
                       "alignItems": "center", "marginBottom": "10px"}),

            # Row 2: src → dst with confidence bar
            html.Div([
                html.Span(src_ip, style={"fontFamily": "monospace",
                                          "fontSize": "13px", "color": C["pink"]}),
                html.Span(" → ", style={"color": C["subtext"]}),
                html.Span(dst_ip, style={"fontFamily": "monospace",
                                          "fontSize": "13px", "color": C["teal"]}),
                html.Span(f"  {country}", style={"color": C["subtext"],
                                                  "fontSize": "11px"}),
                html.Div([
                    _confidence_bar(confidence),
                    html.Span(f"{confidence:.0%}", style={
                        "fontSize": "11px", "color": C["subtext"], "marginLeft": "6px"
                    }),
                ], style={"display": "flex", "alignItems": "center", "marginLeft": "auto"}),
            ], style={"display": "flex", "alignItems": "center", "gap": "4px",
                       "marginBottom": "10px", "flexWrap": "wrap"}),

            # Row 3: narrative
            html.P(narrative, style={
                "color": C["subtext"], "fontSize": "13px",
                "lineHeight": "1.5", "marginBottom": "12px",
                "borderLeft": f"3px solid {sev_color}44",
                "paddingLeft": "10px",
            }),

            # Row 4: action buttons
            html.Div([
                dbc.Button("✓ Acknowledge", id={"type": "ack-btn", "index": inc_id},
                            size="sm", color="secondary", outline=True,
                            className="me-1",
                            style={"fontSize": "12px", "borderColor": C["border"]}),
                dbc.Button("✔ Resolve", id={"type": "resolve-btn", "index": inc_id},
                            size="sm", color="success", outline=True,
                            className="me-1", style={"fontSize": "12px"}),
                dbc.Button("🚫 Block IP", id={"type": "block-btn", "index": inc_id},
                            size="sm", color="danger", outline=True,
                            className="me-1", style={"fontSize": "12px"},
                            **{"data-ip": src_ip}),
                dbc.Button("🗑 Dismiss FP", id={"type": "dismiss-toggle-btn", "index": inc_id},
                            size="sm", color="warning", outline=True,
                            style={"fontSize": "12px"}),
            ], style={"display": "flex", "flexWrap": "wrap", "gap": "4px",
                       "marginBottom": "8px"}),

            # Row 5: dismiss panel (hidden by default)
            dbc.Collapse(
                html.Div([
                    html.Hr(style={"borderColor": C["border"], "margin": "8px 0"}),
                    html.Div([
                        dbc.RadioItems(
                            id={"type": "dismiss-reason", "index": inc_id},
                            options=DISMISS_REASONS,
                            value="other",
                            inline=True,
                            style={"fontSize": "12px"},
                        ),
                    ], style={"marginBottom": "6px"}),
                    html.Div([
                        dbc.Input(
                            id={"type": "dismiss-text", "index": inc_id},
                            placeholder="Optional detail…",
                            size="sm",
                            style={"background": C["surface"],
                                   "color": C["text"],
                                   "borderColor": C["border"],
                                   "marginRight": "8px", "flex": "1"},
                        ),
                        dbc.RadioItems(
                            id={"type": "dismiss-confidence", "index": inc_id},
                            options=[
                                {"label": "Sure FP", "value": "sure_fp"},
                                {"label": "Unsure",  "value": "unsure"},
                            ],
                            value="unsure",
                            inline=True,
                            style={"fontSize": "12px", "marginRight": "8px"},
                        ),
                        dbc.Button(
                            "Submit Dismiss",
                            id={"type": "dismiss-submit", "index": inc_id},
                            size="sm", color="warning",
                            style={"fontSize": "12px"},
                        ),
                    ], style={"display": "flex", "alignItems": "center"}),
                ], style={"padding": "4px 0"}),
                id={"type": "dismiss-collapse", "index": inc_id},
                is_open=False,
            ),

            # Feedback text area
            html.Div(id={"type": "card-feedback", "index": inc_id},
                      style={"fontSize": "12px", "marginTop": "4px"}),
        ]),
    ], style={
        "background": C["card"],
        "border": f"1px solid {C['border']}",
        "borderRadius": "8px",
        "marginBottom": "12px",
        "boxShadow": f"0 1px 4px rgba(0,0,0,0.4)",
        "transition": "box-shadow 0.2s ease",
    })
    return card


# ── Helper: KPI card ─────────────────────────────────────────────────────────
def _kpi_card(label, elem_id, color):
    return dbc.Card(dbc.CardBody([
        html.Div(label, style={"color": C["subtext"], "fontSize": "11px",
                                "textTransform": "uppercase", "letterSpacing": "0.8px"}),
        html.Div(id=elem_id, children="—", style={
            "color": color, "fontSize": "28px", "fontWeight": "800",
            "lineHeight": "1.1", "marginTop": "4px",
        }),
    ]), style={"background": C["card"], "border": f"1px solid {C['border']}",
               "borderRadius": "8px"})


# ── Layout ────────────────────────────────────────────────────────────────────
app.layout = html.Div([
    dcc.Interval(id="refresh", interval=5000, n_intervals=0),
    dcc.Interval(id="brief-refresh", interval=1_800_000, n_intervals=0),  # 30 min
    dcc.Store(id="blast-ip-store", data=None),

    # ── Header ───────────────────────────────────────────────────────────────
    html.Div([
        html.Div([
            html.H3("⚡ HYDRA SOC", style={
                "margin": "0", "color": C["accent"],
                "fontFamily": "Inter, sans-serif", "fontWeight": "800",
                "letterSpacing": "-0.5px",
            }),
            html.Span("Enterprise Security Operations", style={
                "color": C["subtext"], "fontSize": "12px", "marginLeft": "8px"
            }),
        ], style={"display": "flex", "alignItems": "baseline"}),
            html.Div([
                dbc.ButtonGroup([
                    dbc.Button("🔴 LIVE", id="btn-mode-live", color="success", outline=True, size="sm", className="me-1"),
                    dbc.Button("🔥 SIMULATE", id="btn-mode-sim", color="warning", outline=True, size="sm", className="me-1"),
                    dbc.Button("⏸ OFF", id="btn-mode-off", color="secondary", outline=True, size="sm"),
                ], className="me-4"),
                html.Div(id="ml-badge", style={"marginRight": "20px"}),
                html.Div(id="suppression-badge", style={"marginRight": "20px"}),
                html.Div(id="last-updated",
                          style={"color": C["subtext"], "fontSize": "11px"}),
            ], style={"display": "flex", "alignItems": "center"}),
        ], style={
        "padding": "14px 24px",
        "background": C["surface"],
        "borderBottom": f"1px solid {C['border']}",
        "display": "flex", "justifyContent": "space-between", "alignItems": "center",
    }),

    # ── Shift Brief Banner ───────────────────────────────────────────────────
    html.Div([
        dbc.Collapse([
            html.Div(id="shift-brief-text", style={
                "padding": "12px 24px",
                "background": C["surface"],
                "borderBottom": f"1px solid {C['border']}",
                "color": C["subtext"],
                "fontSize": "13px",
                "lineHeight": "1.6",
            }),
        ], id="brief-collapse", is_open=True),
        html.Div([
            dbc.Button(
                "📋 Shift Brief",
                id="brief-toggle-btn",
                size="sm", color="secondary", outline=True,
                style={"fontSize": "11px", "margin": "4px 24px",
                       "borderColor": C["border"]},
            ),
        ]),
    ]),

    # ── Main ─────────────────────────────────────────────────────────────────
    html.Div([
        # KPI Row
        dbc.Row([
            dbc.Col(_kpi_card("Total Alerts (24h)", "total-val",   C["accent"]),   md=2),
            dbc.Col(_kpi_card("Critical",           "crit-val",    C["critical"]), md=2),
            dbc.Col(_kpi_card("High",               "high-val",    C["high"]),     md=2),
            dbc.Col(_kpi_card("Blocked IPs",        "block-val",   C["pink"]),     md=2),
            dbc.Col(_kpi_card("Active Cases",       "active-val",  C["purple"]),   md=2),
            dbc.Col(_kpi_card("Insider Events",     "insider-val", C["teal"]),     md=2),
        ], className="mb-3 g-2"),

        # Charts Row
        dbc.Row([
            dbc.Col([
                html.H6("Attack Timeline (24h)", style={"color": C["subtext"],
                         "fontSize": "12px", "textTransform": "uppercase",
                         "letterSpacing": "1px"}),
                dcc.Graph(id="chart-timeline", style={"height": "260px"}),
            ], md=8),
            dbc.Col([
                html.H6("Threat Origin", style={"color": C["subtext"],
                         "fontSize": "12px", "textTransform": "uppercase",
                         "letterSpacing": "1px"}),
                dcc.Graph(id="chart-map", style={"height": "260px"}),
            ], md=4),
        ], className="mb-3"),

        # Tabs
        dbc.Tabs([
            dbc.Tab(label="🚨 Network Incidents", tab_id="tab-incidents"),
            dbc.Tab(label="👤 Insider Threats",   tab_id="tab-insider"),
            dbc.Tab(label="🛡 Suppression Rules",  tab_id="tab-suppression"),
        ], id="main-tabs", active_tab="tab-incidents",
           style={"borderBottom": f"1px solid {C['border']}", "marginBottom": "16px"}),
        html.Div(id="tab-content"),

    ], style={"padding": "20px", "maxWidth": "1400px", "margin": "0 auto"}),

    # ── Blast Radius Modal ───────────────────────────────────────────────────
    dbc.Modal([
        dbc.ModalHeader(dbc.ModalTitle("💥 Blast Radius Preview"),
                         style={"background": C["card"], "borderBottom": f"1px solid {C['border']}"}),
        dbc.ModalBody(html.Div(id="blast-modal-body"), style={"background": C["card"]}),
        dbc.ModalFooter([
            dbc.Button("✓ Confirm Block", id="blast-confirm-btn", color="danger",
                        style={"marginRight": "8px"}),
            dbc.Button("Cancel",          id="blast-cancel-btn",  color="secondary"),
        ], style={"background": C["card"], "borderTop": f"1px solid {C['border']}"}),
    ], id="blast-modal", is_open=False, centered=True, backdrop="static",
       style={"fontFamily": "Inter, sans-serif"}),

    html.Div(id="block-result", style={"display": "none"}),

], style={"background": C["bg"], "minHeight": "100vh",
           "fontFamily": "Inter, system-ui, sans-serif", "color": C["text"]})




# ── Callbacks ────────────────────────────────────────────────────────────────

@app.callback(
    [Output("btn-mode-live", "outline"),
     Output("btn-mode-sim", "outline"),
     Output("btn-mode-off", "outline")],
    [Input("btn-mode-live", "n_clicks"),
     Input("btn-mode-sim", "n_clicks"),
     Input("btn-mode-off", "n_clicks"),
     Input("refresh", "n_intervals")],
    [State("btn-mode-live", "outline"),
     State("btn-mode-sim", "outline"),
     State("btn-mode-off", "outline")]
)
def handle_mode(n_live, n_sim, n_off, n_ref, live_out, sim_out, off_out):
    ctx = callback_context
    if not ctx.triggered:
        # Initial load or interval refresh: fetch mode from API
        mode_data = _api_get("/system/mode")
        mode = mode_data.get("mode", "OFF")
        return mode != "LIVE", mode != "SIMULATE", mode != "OFF"

    trigger = ctx.triggered[0]["prop_id"]
    if "btn-mode-live" in trigger:
        _api_post("/system/mode", {"mode": "LIVE"})
        return False, True, True
    elif "btn-mode-sim" in trigger:
        _api_post("/system/mode", {"mode": "SIMULATE"})
        return True, False, True
    elif "btn-mode-off" in trigger:
        _api_post("/system/mode", {"mode": "OFF"})
        return True, True, False

    # Interval refresh: just return current state
    return live_out, sim_out, off_out


@app.callback(
    [Output("total-val",       "children"),
     Output("crit-val",        "children"),
     Output("high-val",        "children"),
     Output("block-val",       "children"),
     Output("active-val",      "children"),
     Output("insider-val",     "children"),
     Output("last-updated",    "children"),
     Output("ml-badge",        "children"),
     Output("suppression-badge","children")],
    Input("refresh", "n_intervals"),
)
def update_header(_):
    data    = _api_get("/stats/summary")
    ml_data = _api_get("/ml/info")
    now     = datetime.now().strftime("%H:%M:%S")

    # ML badge
    ml_badge = _build_ml_badge(ml_data)

    # Suppression badge
    sup_count = data.get("suppressed_week", 0)
    sup_badge = html.Span(
        f"🛡 {sup_count} suppressed (7d)",
        style={"color": C["green"], "fontSize": "12px",
               "background": C["green"] + "22",
               "border": f"1px solid {C['green']}44",
               "borderRadius": "12px", "padding": "2px 10px"},
    )

    return (
        str(data.get("total_incidents", "—")),
        str(data.get("critical_incidents", "—")),
        str(data.get("high_incidents", "—")),
        str(data.get("blocked_ips", "—")),
        str(data.get("active_cases", "—")),
        str(data.get("insider_events", "—")),
        f"Updated {now}",
        ml_badge,
        sup_badge,
    )


def _build_ml_badge(ml_data):
    if not ml_data.get("trained"):
        return html.Span("⚠ Model not trained",
                          style={"color": C["high"], "fontSize": "12px"})
    acc    = ml_data.get("accuracy_pct") or f"{ml_data.get('accuracy', 0):.1%}"
    n      = f"{ml_data.get('samples', 0):,}"
    ts_raw = ml_data.get("trained_at", "")
    ts     = ""
    try:
        dt = datetime.fromisoformat(str(ts_raw))
        ts = dt.strftime("%d %b")
    except Exception:
        ts = str(ts_raw)[:10]
    return html.Span(
        f"RF · {acc} · {n} samples · trained {ts}",
        style={
            "color": C["green"], "fontSize": "12px",
            "background": C["green"] + "1a",
            "border": f"1px solid {C['green']}44",
            "borderRadius": "12px", "padding": "2px 12px",
        }
    )


@app.callback(
    Output("chart-timeline", "figure"),
    Input("refresh", "n_intervals"),
)
def update_timeline(_):
    raw = _api_get("/stats/timeline?hours=24")
    if not raw or not isinstance(raw, list):
        return _empty_fig("No timeline data")

    df = pd.DataFrame(raw)
    if df.empty or "hour" not in df.columns:
        return _empty_fig()

    df["hour"] = pd.to_datetime(df["hour"])
    attack_types = sorted(df["attack_type"].unique())

    palette = [C["critical"], C["high"], C["accent"], C["green"],
                C["purple"], C["pink"], C["teal"], "#f0a500"]

    fig = go.Figure()
    for i, at in enumerate(attack_types):
        sub = df[df["attack_type"] == at].sort_values("hour")
        color = palette[i % len(palette)]
        fig.add_trace(go.Scatter(
            x=sub["hour"], y=sub["count"],
            name=at, mode="lines",
            fill="tonexty" if i > 0 else "tozeroy",
            line={"color": color, "width": 1.5},
            fillcolor=color + "44",
            hovertemplate=f"<b>{at}</b><br>%{{y}} events at %{{x}}<extra></extra>",
        ))

    fig.update_layout(**_dark_layout(
        showlegend=True,
        legend={"orientation": "h", "y": -0.15, "font": {"size": 11}},
        hovermode="x unified",
    ))
    return fig


@app.callback(Output("chart-map", "figure"), Input("refresh", "n_intervals"))
def update_map(_):
    data = _api_get("/incidents?limit=100")
    if isinstance(data, dict):
        data = data.get("incidents", [])
    if not data or not isinstance(data, list):
        return _empty_fig()
    df = pd.DataFrame(data)
    if df.empty or "country" not in df.columns:
        return _empty_fig()
    counts = df.groupby("country").size().reset_index(name="count")
    fig = px.choropleth(
        counts, locations="country", color="count",
        locationmode="ISO-3", color_continuous_scale="Reds",
    )
    fig.update_layout(**_dark_layout(
        margin={"l": 0, "r": 0, "t": 0, "b": 0},
        coloraxis_showscale=False,
    ))
    fig.update_geos(bgcolor=C["bg"], landcolor=C["surface"], showframe=False)
    return fig


@app.callback(Output("tab-content", "children"), Input("main-tabs", "active_tab"))
def switch_tab(tab):
    if tab == "tab-insider":
        return _insider_tab_layout()
    elif tab == "tab-suppression":
        return _suppression_tab_layout()
    else:
        return html.Div(id="incidents-container")


@app.callback(Output("incidents-container", "children"), Input("refresh", "n_intervals"))
def update_incidents(_):
    data = _api_get("/incidents?limit=20")
    if isinstance(data, dict):
        data = data.get("incidents", [])
    if not data or not isinstance(data, list):
        return html.Div("No active incidents.",
                         style={"color": C["subtext"], "padding": "20px"})
    return html.Div([_incident_card(inc, idx) for idx, inc in enumerate(data)])


# ── Dismiss toggle ───────────────────────────────────────────────────────────
@app.callback(
    Output({"type": "dismiss-collapse", "index": dash.dependencies.MATCH}, "is_open"),
    Input({"type": "dismiss-toggle-btn", "index": dash.dependencies.MATCH}, "n_clicks"),
    State({"type": "dismiss-collapse", "index": dash.dependencies.MATCH}, "is_open"),
    prevent_initial_call=True,
)
def toggle_dismiss(n, is_open):
    return not is_open if n else is_open


# ── Dismiss submit ───────────────────────────────────────────────────────────
@app.callback(
    Output({"type": "card-feedback", "index": dash.dependencies.MATCH}, "children"),
    Output({"type": "dismiss-collapse", "index": dash.dependencies.MATCH}, "is_open"),
    Input({"type": "dismiss-submit", "index": dash.dependencies.MATCH}, "n_clicks"),
    State({"type": "dismiss-reason",     "index": dash.dependencies.MATCH}, "value"),
    State({"type": "dismiss-text",       "index": dash.dependencies.MATCH}, "value"),
    State({"type": "dismiss-confidence", "index": dash.dependencies.MATCH}, "value"),
    prevent_initial_call=True,
)
def submit_dismiss(n_clicks, reason, free_text, confidence, **kwargs):
    if not n_clicks:
        return no_update, no_update
    ctx = callback_context
    inc_id = ctx.triggered_id["index"]
    result = _api_post("/dismiss", {
        "incident_id":       inc_id,
        "reason_category":   reason or "other",
        "free_text":         free_text or "",
        "confidence_rating": confidence or "unsure",
        "analyst":           "analyst",
    })
    if result.get("success"):
        return (
            html.Span("✓ Dismissed as FP",
                       style={"color": C["green"], "fontSize": "12px"}),
            False,
        )
    return (
        html.Span(f"⚠ Error: {result.get('error','unknown')}",
                   style={"color": C["critical"], "fontSize": "12px"}),
        False,
    )


# ── Status buttons (Acknowledge, Resolve) ────────────────────────────────────
@app.callback(
    Output({"type": "card-feedback", "index": dash.dependencies.MATCH}, "children",
           allow_duplicate=True),
    [Input({"type": "ack-btn",     "index": dash.dependencies.MATCH}, "n_clicks"),
     Input({"type": "resolve-btn", "index": dash.dependencies.MATCH}, "n_clicks")],
    prevent_initial_call=True,
)
def handle_status(n_ack, n_res):
    ctx = callback_context
    if not ctx.triggered:
        return no_update
    btn = ctx.triggered[0]["prop_id"]
    inc_id = ctx.triggered_id["index"]
    if "ack-btn" in btn:
        status = "REVIEWING"
        label  = "Acknowledged"
        color  = C["high"]
    else:
        status = "RESOLVED"
        label  = "Resolved"
        color  = C["green"]
    result = _api_post(f"/incidents/{inc_id}", {"status": status})
    if not result.get("error"):
        return html.Span(f"✓ {label}",
                          style={"color": color, "fontSize": "12px"})
    return html.Span("⚠ Update failed",
                      style={"color": C["critical"], "fontSize": "12px"})


# ── Block IP → blast radius modal ────────────────────────────────────────────
@app.callback(
    Output("blast-modal",    "is_open"),
    Output("blast-modal-body","children"),
    Output("blast-ip-store", "data"),
    Input({"type": "block-btn", "index": dash.dependencies.ALL}, "n_clicks"),
    Input("blast-cancel-btn", "n_clicks"),
    Input("blast-confirm-btn","n_clicks"),
    State("blast-ip-store", "data"),
    prevent_initial_call=True,
)
def handle_blast(block_clicks, cancel, confirm, stored_ip):
    ctx = callback_context
    if not ctx.triggered:
        return False, no_update, no_update

    trigger_id = ctx.triggered[0]["prop_id"]

    if "blast-cancel-btn" in trigger_id or "blast-confirm-btn" in trigger_id:
        if "blast-confirm-btn" in trigger_id and stored_ip:
            _api_post("/block-ip", {"ip": stored_ip, "reason": "Manual block via dashboard"})
        return False, no_update, None

    # A block-btn was clicked
    if not any(c for c in (block_clicks or []) if c):
        return False, no_update, no_update

    inc_id = ctx.triggered_id["index"]
    # Get IP from incidents
    incidents = _api_get("/incidents?limit=200").get("incidents", [])
    src_ip = next((i["src_ip"] for i in incidents if i.get("id") == inc_id), None)
    if not src_ip:
        return False, no_update, no_update

    blast = _api_get(f"/blast-radius?ip={src_ip}")
    body  = _build_blast_body(src_ip, blast)
    return True, body, src_ip


def _build_blast_body(ip, blast):
    if blast.get("error"):
        return html.P(f"Could not retrieve blast radius: {blast['error']}",
                       style={"color": C["critical"]})

    already  = blast.get("is_already_blocked", False)
    n_hosts  = len(blast.get("affected_internal_ips", []))
    n_active = blast.get("active_incident_count", 0)
    n_total  = blast.get("total_incident_count", 0)
    first    = blast.get("first_seen", "Unknown")
    last     = blast.get("last_seen", "Unknown")
    atypes   = ", ".join(blast.get("attack_types", [])) or "Unknown"

    if already:
        return html.Div([
            html.P([html.Strong(ip), " is already blocked."],
                    style={"color": C["high"]}),
        ])

    rows = [
        ("Source IP",          ip),
        ("Internal hosts touched", str(n_hosts)),
        ("Active incidents",   str(n_active)),
        ("Total incidents",    str(n_total)),
        ("Attack types",       atypes),
        ("First seen",         str(first)[:19] if first else "—"),
        ("Last seen",          str(last)[:19]  if last  else "—"),
    ]
    table = dbc.Table([
        html.Tbody([
            html.Tr([
                html.Td(k, style={"color": C["subtext"], "paddingRight": "20px",
                                   "fontSize": "13px"}),
                html.Td(v, style={"color": C["text"], "fontWeight": "600",
                                   "fontSize": "13px"}),
            ])
            for k, v in rows
        ])
    ], bordered=False, striped=False, size="sm",
       style={"background": "transparent", "marginBottom": "0"})

    warn = html.P(
        f"⚠ Blocking {ip} will affect {n_hosts} internal host(s) "
        f"and close {n_active} active incident(s).",
        style={"color": C["high"], "fontSize": "13px", "marginTop": "12px"}
    )
    return html.Div([table, warn])


# ── Insider tab ──────────────────────────────────────────────────────────────
def _insider_tab_layout():
    return html.Div(id="insider-container")


@app.callback(Output("insider-container", "children"),
              Input("refresh", "n_intervals"))
def update_insider(_):
    events = _api_get("/insider-events?limit=20").get("events", [])
    if not events:
        return html.Div("No insider threat events.",
                         style={"color": C["subtext"], "padding": "20px"})
    cards = []
    for ev in events:
        risk  = float(ev.get("risk_score", 0))
        sev   = ev.get("severity", "MEDIUM")
        color = SEV_COLOR.get(sev, C["medium"])
        cards.append(dbc.Card(dbc.CardBody([
            html.Div([
                html.Div([
                    html.Strong(ev.get("username", "?"),
                                style={"color": C["text"]}),
                    html.Span(f" · {ev.get('department','')}",
                               style={"color": C["subtext"], "fontSize": "12px"}),
                ]),
                html.Div([
                    _sev_badge(sev),
                    html.Span(ev.get("event_type",""), style={
                        "color": C["purple"], "fontSize": "12px", "marginLeft": "8px"
                    }),
                ]),
            ], style={"display": "flex", "justifyContent": "space-between",
                       "marginBottom": "8px"}),
            # Risk score bar
            html.Div([
                html.Span("Risk:", style={"color": C["subtext"], "fontSize": "12px",
                                           "marginRight": "8px"}),
                html.Div(style={
                    "width": "160px", "height": "6px",
                    "background": C["border"], "borderRadius": "3px",
                    "overflow": "hidden", "display": "inline-block",
                    "verticalAlign": "middle",
                }, children=[
                    html.Div(style={
                        "width": f"{int(risk*100)}%",
                        "height": "100%",
                        "background": f"linear-gradient(90deg, {color}, {color}88)",
                    })
                ]),
                html.Span(f" {risk:.0%}", style={
                    "color": color, "fontSize": "12px", "fontWeight": "700",
                    "marginLeft": "6px",
                }),
            ], style={"marginBottom": "8px"}),
            # Narrative
            html.P(
                (ev.get("narrative") or "No analysis available.")[:200],
                style={"color": C["subtext"], "fontSize": "12px",
                        "lineHeight": "1.5", "margin": "0"},
            ),
        ]), style={
            "background": C["card"], "border": f"1px solid {C['border']}",
            "borderRadius": "8px", "marginBottom": "10px",
        }))
    return html.Div(cards)


# ── Suppression rules tab ────────────────────────────────────────────────────
def _suppression_tab_layout():
    return html.Div([
        html.H6("Proposed suppression rules — awaiting your approval",
                 style={"color": C["subtext"], "fontSize": "12px",
                         "textTransform": "uppercase", "letterSpacing": "1px",
                         "marginBottom": "12px"}),
        html.Div(id="suppression-rules-container"),
    ])


@app.callback(Output("suppression-rules-container", "children"),
              Input("refresh", "n_intervals"))
def update_suppression_rules(_):
    result = _api_get("/suppression-rules")
    rules  = result.get("rules", [])
    if not rules:
        return html.Div("No pending suppression rules.",
                         style={"color": C["subtext"], "padding": "20px"})
    cards = []
    for rule in rules:
        rid  = rule.get("id")
        try:
            rj = rule.get("rule_json", "{}")
            rd = json.loads(rj) if isinstance(rj, str) else rj
        except Exception:
            rd = {}
        desc     = rd.get("description", "Suppression rule")
        cluster  = rd.get("cluster_size", "?")
        analysts = ", ".join(rd.get("triggered_by", []))
        reason   = rd.get("reason_category", "?")
        ttl_days = rule.get("ttl_days", 7)

        cards.append(dbc.Card(dbc.CardBody([
            html.Div([
                html.Div([
                    html.Strong(f"Rule #{rid}", style={"color": C["accent"]}),
                    html.Span(f" TTL {ttl_days}d",
                               style={"color": C["subtext"], "fontSize": "12px",
                                       "marginLeft": "8px"}),
                ]),
                html.Div([
                    dbc.Button("✓ Approve", color="success", size="sm",
                                id={"type": "approve-rule-btn", "index": rid},
                                className="me-2", style={"fontSize": "12px"}),
                    dbc.Button("✗ Reject",  color="danger",  size="sm",
                                id={"type": "reject-rule-btn", "index": rid},
                                style={"fontSize": "12px"}),
                ]),
            ], style={"display": "flex", "justifyContent": "space-between",
                       "marginBottom": "8px"}),
            html.P(desc, style={"color": C["subtext"], "fontSize": "13px",
                                  "marginBottom": "6px"}),
            html.Div([
                html.Span(f"Reason: {reason}",
                           style={"color": C["purple"], "fontSize": "12px",
                                   "marginRight": "16px"}),
                html.Span(f"Cluster: {cluster} dismissals",
                           style={"color": C["teal"], "fontSize": "12px",
                                   "marginRight": "16px"}),
                html.Span(f"Analysts: {analysts}",
                           style={"color": C["subtext"], "fontSize": "12px"}),
            ]),
            html.Div(id={"type": "rule-feedback", "index": rid},
                      style={"fontSize": "12px", "marginTop": "4px"}),
        ]), style={
            "background": C["card"], "border": f"1px solid {C['border']}",
            "borderRadius": "8px", "marginBottom": "10px",
        }))
    return html.Div(cards)


@app.callback(
    Output({"type": "rule-feedback", "index": dash.dependencies.MATCH}, "children"),
    [Input({"type": "approve-rule-btn", "index": dash.dependencies.MATCH}, "n_clicks"),
     Input({"type": "reject-rule-btn",  "index": dash.dependencies.MATCH}, "n_clicks")],
    prevent_initial_call=True,
)
def handle_rule_action(n_approve, n_reject):
    ctx = callback_context
    if not ctx.triggered:
        return no_update
    trigger = ctx.triggered[0]["prop_id"]
    rule_id = ctx.triggered_id["index"]
    if "approve" in trigger:
        result = _api_post(f"/suppression-rules/{rule_id}/approve", {"analyst": "analyst"})
        if not result.get("error"):
            return html.Span("✓ Rule approved and activated",
                              style={"color": C["green"], "fontSize": "12px"})
    else:
        result = _api_post(f"/suppression-rules/{rule_id}/reject", {})
        if not result.get("error"):
            return html.Span("✗ Rule rejected and removed",
                              style={"color": C["critical"], "fontSize": "12px"})
    return html.Span("⚠ Action failed", style={"color": C["high"], "fontSize": "12px"})


# ── Shift brief ──────────────────────────────────────────────────────────────
@app.callback(
    Output("shift-brief-text", "children"),
    [Input("brief-refresh", "n_intervals"),
     Input("refresh", "n_intervals")],
)
def update_shift_brief(brief_n, refresh_n):
    # Only fetch on first load or brief-refresh trigger
    ctx = callback_context
    if ctx.triggered and "brief-refresh" not in ctx.triggered[0]["prop_id"] and brief_n != 0:
        return no_update
    result = _api_get("/shift-brief")
    brief  = result.get("brief", "Shift brief loading…")
    return html.Div([
        html.Span("📋 Shift Brief · ", style={"color": C["accent"], "fontWeight": "700"}),
        brief,
    ])


@app.callback(
    Output("brief-collapse", "is_open"),
    Input("brief-toggle-btn", "n_clicks"),
    State("brief-collapse",   "is_open"),
    prevent_initial_call=True,
)
def toggle_brief(n, is_open):
    return not is_open if n else is_open
