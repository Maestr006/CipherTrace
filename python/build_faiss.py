import json
import faiss
import numpy as np

from sentence_transformers import SentenceTransformer

print("\nLoading embedding model...")

model = SentenceTransformer(
    "all-MiniLM-L6-v2"
)

print("Loading attack chunks...")

with open(
    "../data/attack_chunks.json",
    "r",
    encoding="utf-8"
) as f:

    chunks = json.load(f)

documents = []
metadata = []

print("Processing chunks...")

for chunk in chunks:

    try:

        if isinstance(chunk, str):

            chunk = json.loads(chunk)

        text = chunk.get("description", "")

        if len(text.strip()) < 20:
            continue

        documents.append(text)

        metadata.append({

            "attack_id":
                chunk.get("attack_id", "Unknown"),

            "technique":
                chunk.get("name", "Unknown")

        })

    except Exception:
        continue

print("Generating embeddings...")

embeddings = model.encode(
    documents,
    show_progress_bar=True
)

embeddings = np.array(
    embeddings
).astype("float32")

dimension = embeddings.shape[1]

print("Creating FAISS index...")

index = faiss.IndexFlatL2(dimension)

index.add(embeddings)

print("Saving index...")

faiss.write_index(
    index,
    "../data/semantic_attack_index.faiss"
)

with open(
    "../data/semantic_metadata.json",
    "w",
    encoding="utf-8"
) as f:

    json.dump(metadata, f)

with open(
    "../data/semantic_documents.json",
    "w",
    encoding="utf-8"
) as f:

    json.dump(documents, f)

print("\nFAISS semantic index built successfully.")