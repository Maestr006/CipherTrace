const fs = require("fs");
const faiss = require("faiss-node");

async function main() {

  console.log("Loading local embedding model...");

  const { pipeline } = await import("@xenova/transformers");

  const extractor = await pipeline(
    "feature-extraction",
    "Xenova/all-MiniLM-L6-v2"
  );

  console.log("Loading ATT&CK chunks...");

  const rawData = fs.readFileSync(
    "../data/attack_chunks.json",
    "utf-8"
  );

  const chunks = JSON.parse(rawData);

  console.log("Chunks Loaded:", chunks.length);

  const dimension = 384;

  const index = new faiss.IndexFlatL2(dimension);

  const metadata = [];

  for (let i = 0; i < chunks.length; i++) {

    const chunk = chunks[i];

    console.log(`Embedding chunk ${i + 1}/${chunks.length}`);

    const output = await extractor(chunk.chunk_text, {
      pooling: "mean",
      normalize: true,
    });

    const embedding = Array.from(output.data);

    index.add(embedding);

    metadata.push({
      attack_id: chunk.attack_id,
      name: chunk.name,
      text: chunk.chunk_text
    });
  }

  fs.writeFileSync(
    "../data/attack_metadata.json",
    JSON.stringify(metadata, null, 2)
  );

  index.write("../data/attack_index.faiss");

  console.log("\nEmbeddings stored successfully.");

}

main().catch(console.error);