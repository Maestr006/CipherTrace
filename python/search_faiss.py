import json
import faiss
import numpy as np
import sys
import os

from sentence_transformers import SentenceTransformer

# ✅ Always resolve paths relative to THIS file's location
# regardless of where Node.js calls it from
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "..", "data")

query = sys.argv[1]

model = SentenceTransformer(
    "all-MiniLM-L6-v2"
)

index = faiss.read_index(
    os.path.join(DATA_DIR, "semantic_attack_index.faiss")
)

with open(
    os.path.join(DATA_DIR, "semantic_metadata.json"),
    "r",
    encoding="utf-8"
) as f:
    metadata = json.load(f)

with open(
    os.path.join(DATA_DIR, "semantic_documents.json"),
    "r",
    encoding="utf-8"
) as f:
    documents = json.load(f)

query_embedding = model.encode([query])

query_embedding = np.array(
    query_embedding
).astype("float32")

k = 2

distances, indices = index.search(
    query_embedding,
    k
)

results = []

for idx in indices[0]:

    results.append({

        "attack_id":
            metadata[idx]["attack_id"],

        "technique":
            metadata[idx]["technique"],

        "description":
            documents[idx][:700],

        "mitigation":
            "Enable MFA, monitoring, rate limiting, and strong password controls.",

        "severity":
            "Medium"

    })

print(json.dumps(results))