import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

# Title
st.title("Network Traffic Analysis Dashboard")

try:
    # Read CSV
    df = pd.read_csv("reports/results.csv")

    # Show Table
    st.subheader("Captured Packets")
    st.dataframe(df)

    # Count anomalies
    anomaly_count = (df["Anomaly"] == -1).sum()
    normal_count = (df["Anomaly"] == 1).sum()

    st.write("Normal Packets:", normal_count)
    st.write("Anomalies:", anomaly_count)

    # Graph
    fig, ax = plt.subplots()

    df["Anomaly"].value_counts().plot(
        kind="bar",
        ax=ax
    )

    plt.xlabel("Status")
    plt.ylabel("Count")

    st.pyplot(fig)

except:
    st.error("results.csv file not found")