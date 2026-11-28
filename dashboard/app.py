from pathlib import Path

import pandas as pd
import plotly.express as px
import pycountry
import streamlit as st

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "processed"
MAX_ROWS = 1000
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

st.set_page_config(page_title="Mini-SIEM", layout="wide")


# ---------- Data ----------
@st.cache_data
def load_data(name: str) -> pd.DataFrame:
    events = pd.read_parquet(DATA_DIR / f"{name}_events.parquet")
    results = pd.read_parquet(DATA_DIR / f"{name}_results.parquet")
    return events.merge(results, on="event_id", how="left", validate="one_to_one")


try:
    fw_all = load_data("fw")
    dns_all = load_data("dns")
except FileNotFoundError as error:
    st.error(f"Missing file: {error.filename}. Run notebooks 02 and 03 first.")
    st.stop()


# ---------- Filters ----------
def contains(series: pd.Series, text: str) -> pd.Series:
    return series.str.contains(text, case=False, regex=False)


st.sidebar.header("Filters")

first_day = min(fw_all.timestamp.min(), dns_all.timestamp.min()).date()
last_day = max(fw_all.timestamp.max(), dns_all.timestamp.max()).date()
dates = st.sidebar.date_input(
    "Date range (UTC)", (first_day, last_day), min_value=first_day, max_value=last_day
)
if len(dates) != 2:
    st.info("Select an end date.")
    st.stop()
start = pd.Timestamp(dates[0])
end = pd.Timestamp(dates[1]) + pd.Timedelta(days=1)

ip_text = st.sidebar.text_input("IP address (full or partial)").strip()
actions = st.sidebar.multiselect("Firewall action", sorted(fw_all.action.unique()))
domain_text = st.sidebar.text_input("DNS name contains").strip()
only_flagged = st.sidebar.checkbox("Only flagged events")
st.sidebar.caption("The logs have no user field, so a user filter isn't available.")
st.sidebar.caption("Action applies to firewall logs. DNS name applies to DNS logs.")

fw = fw_all[(fw_all.timestamp >= start) & (fw_all.timestamp < end)]
dns = dns_all[(dns_all.timestamp >= start) & (dns_all.timestamp < end)]
if ip_text:
    fw = fw[contains(fw.src_ip, ip_text) | contains(fw.dst_ip, ip_text)]
    dns = dns[contains(dns.client_ip, ip_text)]
if actions:
    fw = fw[fw.action.isin(actions)]
if domain_text:
    dns = dns[contains(dns.qname, domain_text)]
if only_flagged:
    fw = fw[fw.anomaly]
    dns = dns[dns.anomaly]


# ---------- Header and KPIs ----------
st.title("Mini-SIEM: Dormitory Network")
st.caption(
    "Scenario 12. Timestamps are UTC. Flagged events are candidates for investigation, "
    "not confirmed attacks. The data doesn't confirm camera activity."
)

kpis = st.columns(5)
kpis[0].metric("Firewall events", f"{len(fw):,}")
kpis[1].metric("DNS queries", f"{len(dns):,}")
kpis[2].metric("DENY rate", f"{fw.action.eq('DENY').mean():.1%}" if len(fw) else "n/a")
kpis[3].metric("Firewall anomalies", f"{int(fw.anomaly.sum()):,}")
kpis[4].metric("Weak DNS outliers", f"{int(dns.anomaly.sum()):,}")

tab_time, tab_top, tab_map, tab_events = st.tabs(
    ["Time series", "Top-N", "Map and heatmap", "Events and anomalies"]
)


# ---------- Panel 1: Time series ----------
with tab_time:
    interval = st.radio("Interval", ["Hourly", "Daily"], horizontal=True, index=1)
    freq = "h" if interval == "Hourly" else "D"

    for title, data in [("Firewall events", fw), ("DNS queries", dns)]:
        if data.empty:
            st.info(f"{title}: no data for these filters.")
            continue
        series = data.resample(freq, on="timestamp").agg({"event_id": "size", "anomaly": "sum"})
        series.columns = ["All events", "Flagged"]
        st.plotly_chart(px.line(series, y="All events", title=title), width="stretch")
        st.plotly_chart(
            px.bar(series, y="Flagged", title=f"{title}: flagged"), width="stretch"
        )

    if not fw.empty:
        traffic = fw.resample(freq, on="timestamp")[["bytes_sent", "bytes_received"]].sum()
        st.plotly_chart(px.line(traffic, title="Firewall bytes"), width="stretch")


# ---------- Panel 2: Top-N ----------
def top_table(data: pd.DataFrame, key: str) -> pd.DataFrame:
    aggregations = {"events": ("event_id", "size"), "flagged": ("anomaly", "sum")}
    if "bytes_sent" in data:
        aggregations["bytes_sent"] = ("bytes_sent", "sum")
    return data.groupby(key).agg(**aggregations).reset_index()


with tab_top:
    left, right = st.columns(2)
    top_n = left.slider("Number of rows", 5, 50, 10)
    sort_by = right.selectbox("Sort by", ["events", "flagged", "bytes_sent"])

    sections = [
        ("Firewall source IPs", fw, "src_ip"),
        ("Firewall destination IPs", fw, "dst_ip"),
        ("Destination ports", fw, "dst_port"),
        ("DNS clients", dns, "client_ip"),
        ("DNS base domains", dns, "domain"),
    ]
    columns = st.columns(2)
    for i, (title, data, key) in enumerate(sections):
        with columns[i % 2]:
            st.subheader(title)
            if data.empty:
                st.info("No data for these filters.")
                continue
            table = top_table(data, key)
            order = sort_by if sort_by in table else "events"
            st.dataframe(
                table.sort_values(order, ascending=False).head(top_n),
                width="stretch", hide_index=True,
            )


# ---------- Panel 3: Map and heatmap ----------
def to_alpha3(code: str):
    country = pycountry.countries.get(alpha_2=code)
    return country.alpha_3 if country else None


with tab_map:
    st.warning(
        "The same destination IP can have different country values in this data, "
        "so the map isn't reliable location evidence."
    )
    if fw.empty:
        st.info("No firewall data for these filters.")
    else:
        metric = st.selectbox("Map value", ["events", "flagged", "bytes_sent"])
        countries = top_table(fw, "dst_country")
        countries["iso3"] = countries.dst_country.map(to_alpha3)
        st.plotly_chart(
            px.choropleth(
                countries.dropna(subset=["iso3"]), locations="iso3", color=metric,
                hover_name="dst_country", title=f"Destination countries: {metric}",
            ),
            width="stretch",
        )

    for title, data in [("Firewall", fw), ("DNS", dns)]:
        if data.empty:
            continue
        heat = pd.crosstab(data.timestamp.dt.day_name(), data.hour).reindex(
            index=DAYS, columns=range(24), fill_value=0
        )
        st.plotly_chart(
            px.imshow(
                heat, aspect="auto", title=f"{title}: events by weekday and UTC hour",
                labels={"x": "UTC hour", "y": "Day", "color": "Events"},
            ),
            width="stretch",
        )


# ---------- Panel 4: Events and anomalies ----------
def show_events(data: pd.DataFrame, columns: list, name: str) -> None:
    st.caption(f"{len(data):,} rows. The table shows up to {MAX_ROWS:,}.")
    view = data[columns]
    st.dataframe(view.head(MAX_ROWS), width="stretch", hide_index=True)
    st.download_button(
        "Download all rows (CSV)", view.to_csv(index=False), f"{name}.csv",
        "text/csv", key=name,
    )


FW_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "action",
    "bytes_sent", "bytes_received", "dst_country", "anomaly", "candidate_level",
]
DNS_COLUMNS = [
    "timestamp", "client_ip", "qname", "qtype", "rcode", "length", "anomaly",
    "candidate_level",
]

with tab_events:
    st.markdown(
        "**anomaly:** flagged by HDBSCAN (firewall: traffic volume features). "
        "**candidate_level:** how many methods flagged the event (0, 1 or 2)."
    )

    st.subheader("Firewall anomalies")
    flagged = fw[fw.anomaly].sort_values("bytes_sent", ascending=False)
    show_events(flagged, FW_COLUMNS, "firewall_anomalies")

    if not flagged.empty:
        st.subheader("Investigate a destination")
        choices = flagged.dst_ip.value_counts()
        destination = st.selectbox(
            "Destination IP (ordered by flagged events)", choices.index,
            format_func=lambda ip: f"{ip} ({choices[ip]} flagged)",
        )
        detail = fw[fw.dst_ip == destination]
        cols = st.columns(4)
        cols[0].metric("Events", f"{len(detail):,}")
        cols[1].metric("Unique sources", f"{detail.src_ip.nunique():,}")
        cols[2].metric("Flagged", f"{int(detail.anomaly.sum()):,}")
        cols[3].metric("Bytes sent", f"{detail.bytes_sent.sum():,}")
        st.plotly_chart(
            px.scatter(
                detail, x="timestamp", y="bytes_sent", color="anomaly",
                hover_data=["src_ip", "dst_port", "action"],
                title=f"{destination}: upload size over time",
            ),
            width="stretch",
        )

    with st.expander("DNS outliers (weak evidence)"):
        show_events(dns[dns.anomaly], DNS_COLUMNS, "dns_outliers")
    with st.expander("Raw firewall events"):
        show_events(fw, FW_COLUMNS, "firewall_events")
    with st.expander("Raw DNS events"):
        show_events(dns, DNS_COLUMNS, "dns_events")
