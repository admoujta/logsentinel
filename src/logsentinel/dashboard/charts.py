"""Plotly receives numeric aggregates, UTC times and allowlisted labels only."""

import plotly.graph_objects as go
import streamlit as st

from logsentinel.dashboard.components import BANDS, COLORS, CYAN, VIOLET


def plot(fig, alt, height=218):
    axis = dict(gridcolor="#24344c", zeroline=False, automargin=True, fixedrange=True)
    fig.update_layout(
        template="none",
        height=height,
        margin=dict(l=6, r=12, b=5, t=12),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="system-ui", color="#b9c9de", size=12),
        xaxis=axis,
        yaxis=axis,
        legend=dict(orientation="h", y=1.15, x=0, font=dict(size=11)),
        hoverlabel=dict(bgcolor="#192942", font_color="#eef6ff"),
    )
    st.plotly_chart(
        fig,
        width="stretch",
        theme=None,
        alt=alt,
        config={"displayModeBar": False, "scrollZoom": False, "showLink": False},
    )


def activity(series, ml=False):
    title = "Anomalies" if ml else "Events"
    color = VIOLET if ml else CYAN
    fig = go.Figure(
        go.Scatter(
            x=series["time"],
            y=series[title],
            name=title,
            mode="lines+markers",
            line=dict(width=2.5, color=color),
            marker_size=4,
            fill="tozeroy",
            fillcolor="rgba(64,197,245,.11)",
        )
    )
    if not ml:
        fig.add_bar(
            x=series["time"],
            y=series["Incidents"],
            name="Incidents · right",
            marker_color="#fb995f",
            opacity=0.8,
            yaxis="y2",
        )
        fig.update_layout(
            yaxis2=dict(
                overlaying="y",
                side="right",
                range=[0, max(4, max(series["Incidents"]) * 2)],
                rangemode="tozero",
                dtick=1 if max(series["Incidents"]) < 6 else None,
                showgrid=False,
                fixedrange=True,
            )
        )
    fig.update_layout(hovermode="x unified", yaxis_rangemode="tozero", bargap=0.65)
    plot(fig, title + " by UTC interval", 235)


def ring(counts, label):
    values = [counts.get(b, counts.get(b.lower(), 0)) for b in BANDS]
    total = sum(values)
    if not total:
        st.caption("No observations.")
        return
    fig = go.Figure(
        go.Pie(
            labels=[b.title() for b in BANDS],
            values=values,
            hole=0.76,
            sort=False,
            marker=dict(colors=COLORS, line=dict(color="#111d31", width=3)),
            textinfo="none",
            hovertemplate="%{label} · %{value}<extra></extra>",
        )
    )
    fig.update_layout(
        annotations=[
            dict(
                text=f"<b>{total:,}</b>",
                x=0.5,
                y=0.5,
                showarrow=False,
                font=dict(size=25, color="#eaf4ff"),
            )
        ]
    )
    plot(fig, label, 235)


def bars(values, title, color=CYAN, height=190):
    fig = go.Figure(
        go.Bar(
            x=list(values),
            y=list(values.values()),
            marker_color=color,
            hovertemplate="%{x} · %{y}<extra></extra>",
        )
    )
    fig.update_layout(bargap=0.36, yaxis_rangemode="tozero")
    plot(fig, title, height)
