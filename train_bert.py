import pandas as pd
from datasets import Dataset
from transformers import (
    DistilBertTokenizerFast,
    DistilBertForSequenceClassification,
    Trainer,
    TrainingArguments
)
import torch

# ================= LOAD DATA =================
df = pd.read_csv("ddos_sample.csv")

# Convert each row to text
def row_to_text(row):
    return (
        f"Protocol {row['Protocol']} "
        f"FlowDuration {row['Flow Duration']} "
        f"TotalFwdPackets {row['Total Fwd Packets']} "
        f"TotalBwdPackets {row.get('Total Backward Packets',0)} "
        f"PacketsPerSecond {row.get('Flow Packets/s',0)} "
        f"BytesPerSecond {row['Flow Bytes/s']}"
    )

df["text"] = df.apply(row_to_text, axis=1)

# Encode labels (Normal=0, Attack=1)
df["label"] = df["Label"].map({"Normal": 0, "Attack": 1})

# ================= DATASET =================
dataset = Dataset.from_pandas(df[["text", "label"]])
dataset = dataset.train_test_split(test_size=0.2, shuffle=True)

# ================= TOKENIZER =================
tokenizer = DistilBertTokenizerFast.from_pretrained(
    "distilbert-base-uncased"
)

def tokenize(batch):
    return tokenizer(
        batch["text"],
        padding="max_length",
        truncation=True,
        max_length=128
    )

dataset = dataset.map(tokenize, batched=True)
dataset.set_format(
    type="torch",
    columns=["input_ids", "attention_mask", "label"]
)

# ================= MODEL =================
model = DistilBertForSequenceClassification.from_pretrained(
    "distilbert-base-uncased",
    num_labels=2
)

# ================= TRAINING =================
training_args = TrainingArguments(
    output_dir="bert_model",
    num_train_epochs=5,
    per_device_train_batch_size=8,
    per_device_eval_batch_size=8,
    learning_rate=2e-5,
    weight_decay=0.01,
    logging_dir="./logs",
    logging_steps=5,
    save_steps=50,
    report_to="none"
)


trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=dataset["train"],
    eval_dataset=dataset["test"],
    tokenizer=tokenizer
)

trainer.train()

# ================= SAVE MODEL =================
model.save_pretrained("bert_model")
tokenizer.save_pretrained("bert_model")

print("✅ BERT model trained and saved to 'bert_model/'")
