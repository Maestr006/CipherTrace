const detectionEngine =
    require("./runDetectionSearch");

const searchMITRE =
    require("./vectorSearch");

const generateResponse =
    require("./generateResponse");

async function runPipeline() {

    try {

        console.log("\n========================");
        console.log("LIVE DETECTION ENGINE");
        console.log("========================");

        /*
        Get real ML prediction
        */

        const detectedAttack =
            detectionEngine.predictedAttack;

        console.log("\nDetected Attack:");
        console.log(detectedAttack);

        /*
        Semantic retrieval
        */

        const retrievedDocs =
            await searchMITRE(
                detectedAttack
            );

        console.log("\n========================");
        console.log("RETRIEVED MITRE DATA");
        console.log("========================\n");

        console.log(retrievedDocs);

        /*
        AI SOC report
        */

        console.log("\n========================");
        console.log("GENERATING AI REPORT");
        console.log("========================\n");

        await generateResponse(
            detectedAttack,
            retrievedDocs
        );

    } catch (error) {

        console.error(
            "Pipeline Error:",
            error.message
        );

    }
}

runPipeline();