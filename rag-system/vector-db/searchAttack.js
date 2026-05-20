const fs = require("fs");
const faiss = require("faiss-node");

async function main() {

  const query = "password stealing attack";

  console.log("Loading embedding model...");

  const { pipeline } = await import("@xenova/transformers");

  const extractor = await pipeline(
    "feature-extraction",
    "Xenova/all-MiniLM-L6-v2"
  );

  console.log("Loading FAISS index...");

  const index = faiss.IndexFlatL2.read(
    "../data/attack_index.faiss"
  );

  const metadata = JSON.parse(
    fs.readFileSync(
      "../data/attack_metadata.json",
      "utf-8"
    )
  );

  console.log("Embedding query...");

  const output = await extractor(query, {
    pooling: "mean",
    normalize: true,
  });

  const queryEmbedding = Array.from(output.data);

  console.log("Searching ATT&CK knowledge...");

  const results = index.search(queryEmbedding, 3);

  console.log("\nTop Matches:\n");

  results.labels.forEach((label, i) => {

    const match = metadata[label];

    console.log(`Result ${i + 1}`);
    console.log("Attack ID:", match.attack_id);
    console.log("Name:", match.name);

    console.log("\n");

  });

}

main().catch(console.error);