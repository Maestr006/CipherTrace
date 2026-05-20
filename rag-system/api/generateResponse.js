const axios = require("axios");

async function generateResponse(userQuery, retrievedDocs) {

    try {

        /*
        Build clean context
        */

        const context = retrievedDocs
            .map((doc, index) => {

                const description =
                    typeof doc.description === "string"
                        ? doc.description.slice(0, 500)
                        : JSON.stringify(doc.description).slice(0, 500);

                return `
[Document ${index + 1}]

Attack ID:
${doc.attack_id || "Unknown"}

Technique:
${doc.technique || "Unknown"}

Description:
${description}

Mitigation:
${doc.mitigation || "No mitigation available"}

Severity:
${doc.severity || "Medium"}
`;

            })
            .join("\n");

        /*
        Final prompt
        */

        const prompt = `
You are an expert SOC cybersecurity analyst.

Analyze the detected cyber attack.

Detected Attack:
${userQuery}

MITRE ATT&CK Intelligence:
${context}

Generate:

1. Threat Summary
2. Attack Explanation
3. Severity Analysis
4. Recommended Mitigations
5. Incident Response Steps

Keep the response concise and professional.
`;

        /*
        Generate local LLM response
        */

        const response = await axios.post(

            "http://localhost:11434/api/generate",

            {
                model: "mistral",

                prompt: prompt,

                stream: false,

                options: {
                    num_predict: 120,
                    temperature: 0.4
                }
            },

            {
                headers: {
                    "Content-Type": "application/json"
                },

                timeout: 300000
            }

        );

        console.log(
            "\n===== AI SECURITY REPORT =====\n"
        );

        console.log(
            response.data.response
        );

    } catch (error) {

        console.error(
            "Generation Error:",
            error.response?.data || error.message
        );

    }
}

module.exports = generateResponse;