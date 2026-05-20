const fs = require("fs");
const path = require("path");

async function detectAttack() {

    try {

        const predictionPath = path.join(

            __dirname,

            "../../detector/latest_prediction.txt"

        );

        const prediction = fs
            .readFileSync(
                predictionPath,
                "utf8"
            )
            .trim();

        console.log(
            "\nModel Prediction:",
            prediction
        );

        return {

            prediction

        };

    } catch (error) {

        console.error(
            "Detection Engine Error:",
            error.message
        );

        return {

            prediction: "Unknown"

        };

    }

}

module.exports = detectAttack;