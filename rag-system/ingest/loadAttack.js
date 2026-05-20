const fs = require("fs");

console.log("Starting ATT&CK loader...");

try {

  const rawData = fs.readFileSync(
    "../data/enterprise-attack-17.1.json",
    "utf-8"
  );

  const attackData = JSON.parse(rawData);

  console.log("Total Objects:", attackData.objects.length);

  const techniques = attackData.objects.filter(
    (obj) => obj.type === "attack-pattern"
  );

  console.log("Techniques Loaded:", techniques.length);

  console.log("\nFirst Technique Example:\n");

  console.log({
    id: techniques[0].external_references?.[0]?.external_id,
    name: techniques[0].name,
    description: techniques[0].description?.slice(0, 200)
  });

} catch (error) {

  console.error(error);

}