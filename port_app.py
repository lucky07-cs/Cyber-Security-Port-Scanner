import streamlit as st
import pandas as pd
import socket
from datetime import datetime
from scanner import scan_ports

st.set_page_config(
    page_title="Cyber Security Port Scanner",
    page_icon="🔐",
    layout="wide"
)

# CUSTOM CSS
st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: white;
}

h1, h2, h3 {
    color: #00ff99 !important;
}

div[data-testid="stMetric"] {
    background-color: #172337;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #00ff99;
}

.stButton button {
    background-color: #00cc88 !important;
    color: black !important;
    font-weight: bold !important;
    border-radius: 8px !important;
    width: 100%;
    cursor: pointer !important;
    opacity: 1 !important;
    pointer-events: auto !important;
}

.stButton button:disabled {
    cursor: not-allowed !important;
    opacity: 0.5 !important;
}

/* DOWNLOAD BUTTON DESIGN */

div[data-testid="stDownloadButton"] button {
    background-color: #00cc88 !important;
    color: white !important;
    border: 2px solid #00ff99 !important;
    border-radius: 8px !important;
    padding: 10px 20px !important;
    font-weight: bold !important;
    width: 100% !important;
    opacity: 1 !important;
}

div[data-testid="stDownloadButton"] button p {
    color: white !important;
    font-weight: bold !important;
}

div[data-testid="stDownloadButton"] button:hover {
    background-color: #009966 !important;
    border-color: #00ff99 !important;
}

</style>
""", unsafe_allow_html=True)


# MAIN TITLE

st.title("🔐 CYBER SECURITY PORT SCANNER")

st.caption("Network Security Monitoring | Python + Streamlit")

st.divider()


# SCAN CONFIGURATION

st.subheader("⚙️ Scan Configuration")

col1, col2 = st.columns(2)

with col1:
    target = st.text_input(
        "Target IP Address",
        "127.0.0.1"
    )

with col2:
    st.info("Authorized network scanning only.")


col3, col4 = st.columns(2)

with col3:
    start_port = st.number_input(
        "Starting Port",
        1,
        65535,
        1
    )

with col4:
    end_port = st.number_input(
        "Ending Port",
        1,
        65535,
        1000
    )


# START SCAN

if st.button("🚀 START SECURITY SCAN"):

    if start_port > end_port:
        st.error("Invalid port range!")

    elif end_port - start_port > 4999:
        st.error("Maximum 5000 ports allowed per scan.")

    else:
        try:
            ip = socket.gethostbyname(target)

            with st.spinner("Scanning network ports..."):

                result = scan_ports(
                    ip,
                    int(start_port),
                    int(end_port)
                )

            st.success("Security Scan Completed Successfully!")

            st.divider()

            # SCAN STATISTICS

            st.subheader("📊 Scan Statistics")

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "Total Ports Scanned",
                result["total_scanned"]
            )

            c2.metric(
                "Open Ports Detected",
                len(result["open_ports"])
            )

            c3.metric(
                "Scan Duration",
                f'{result["duration"]} sec'
            )

            st.divider()

            # OPEN PORT DETAILS

            st.subheader("🟢 Open Port Details")

            if result["open_ports"]:

                df = pd.DataFrame(result["open_ports"])

                st.dataframe(
                    df,
                    use_container_width=True,
                    hide_index=True
                )

                # DOWNLOAD SECURITY REPORT

                csv = df.to_csv(index=False).encode("utf-8")

                st.download_button(
                    label="📥 Download Security Report",
                    data=csv,
                    file_name="security_scan_report.csv",
                    mime="text/csv",
                    type="primary",
                    use_container_width=True
                )

            else:
                st.warning("No open ports detected.")

            # SCAN TIME

            st.caption(
                "Scan Time: " +
                datetime.now().strftime("%d-%m-%Y %H:%M:%S")
            )

        except socket.gaierror:
            st.error("Invalid IP address or hostname.")

        except Exception as e:
            st.error(f"Error: {e}")


# FOOTER

st.divider()

st.markdown("""
<center>
<p style='color:#00ff99;'>
CYBER SECURITY PORT SCANNER | Developed with Python
</p>
</center>
""", unsafe_allow_html=True)
