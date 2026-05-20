const fs = require("fs");

console.log("Generating ATT&CK chunks...");

try {

  const rawData = fs.readFileSync(
    "../data/enterprise-attack-17.1.json",
    "utf-8"
  );

  const attackData = JSON.parse(rawData);

  const techniques = attackData.objects.filter(
    (obj) => obj.type === "attack-pattern"
  );

  const chunks = techniques.map((technique) => {

    return {

      attack_id:
        technique.external_references?.[0]?.external_id || "UNKNOWN",

      name:
        technique.name || "Unknown Technique",

      description:
        technique.description || "No description available",

      chunk_text: `
Technique ID: ${
  technique.external_references?.[0]?.external_id || "UNKNOWN"
}

Technique Name: ${technique.name}

Description:
${technique.description || "No description"}
      `
    };

  });

  console.log("Chunks Generated:", chunks.length);

  fs.writeFileSync(
    "../data/attack_chunks.json",
    JSON.stringify(chunks, null, 2)
  );

  console.log("\nChunks saved to attack_chunks.json");

  console.log("\nExample Chunk:\n");

  console.log(chunks[0]);

} catch (error) {

  console.error(error);

}