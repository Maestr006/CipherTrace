const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
const axios = require("axios");

const detectAttack =
    require("./runDetectionSearch");

const searchMITRE =
    require("./vectorSearch");

const app = express();

/*
Middleware
*/

app.use(cors());

app.use(bodyParser.json());

/*
Root Route
*/

app.get("/", (req, res) => {

    res.json({

        message:
            "Cybersecurity RAG API Running"

    });

});

/*
Analyze Route
*/

app.post("/analyze", async (req, res) => {

    try {

        console.log("\n========================");
        console.log("LIVE DETECTION ENGINE");
        console.log("========================");

        /*
        REAL ML Detection
        */

        const detectionResult =
            await detectAttack();

        const attackQuery =
            detectionResult.prediction;

        console.log(
            "\nDetected Attack:",
            attackQuery
        );

        /*
        Semantic MITRE Retrieval
        */

        const retrievedDocs =
            await searchMITRE(
                attackQuery
            );

        console.log("\n========================");
        console.log("RETRIEVED MITRE DATA");
        console.log("========================\n");

        console.log(retrievedDocs);

        /*
        Build Context
        */

        const context = retrievedDocs
            .map((doc, index) => {

                const description =
                    typeof doc.description === "string"
                        ? doc.description.slice(0, 500)
                        : JSON.stringify(
                              doc.description
                          ).slice(0, 500);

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
        AI Prompt
        */

        const prompt = `
You are an expert SOC cybersecurity analyst.

Analyze the detected cyber attack.

Detected Attack:
${attackQuery}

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

        console.log("\n========================");
        console.log("GENERATING AI REPORT");
        console.log("========================\n");

        /*
        Local LLM Generation
        */

        const aiResponse =
            await axios.post(

                "http://localhost:11434/api/generate",

                {
                    model: "tinyllama",

                    prompt: prompt,

                    stream: false,

                    options: {

                        num_predict: 120,

                        temperature: 0.4

                    }

                },

                {

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    timeout: 300000

                }

            );

        /*
        Final API Response
        */

        res.json({

            detected_attack:
                attackQuery,

            retrieved_techniques:
                retrievedDocs,

            ai_report:
                aiResponse.data.response

        });

    } catch (error) {

        console.error(
            "API Error:",
            error.message
        );

        res.status(500).json({

            error:
                "Internal Server Error"

        });

    }

});

/*
Start Server
*/

const PORT = 5000;

app.listen(PORT, () => {

    console.log(
        `\nServer running on port ${PORT}`
    );

});