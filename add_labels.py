import pandas as pd

df = pd.read_csv("ddos_sample.csv")

def assign_label(row):
    # Simple heuristic for academic project
    if row["Flow Bytes/s"] > 50000 or row["Total Fwd Packets"] > 1000:
        return "Attack"
    return "Normal"

df["Label"] = df.apply(assign_label, axis=1)

df.to_csv("ddos_sample.csv", index=False)

print("✅ Labeled dataset saved as ddos_sample.csv")
print(df["Label"].value_counts())
