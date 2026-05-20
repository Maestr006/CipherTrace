const { exec } = require("child_process");

async function searchMITRE(query) {

    return new Promise((resolve, reject) => {

        exec(

            `python ../../python/search_faiss.py "${query}"`,  // ✅ fixed path

            (error, stdout, stderr) => {

                if (error) {

                    console.error(
                        "Semantic Search Error:",
                        error.message
                    );

                    reject(error);

                    return;
                }

                try {

                    const results =
                        JSON.parse(stdout);

                    resolve(results);

                } catch (err) {

                    console.error(
                        "JSON Parse Error:",
                        err.message
                    );

                    reject(err);

                }

            }

        );

    });

}

module.exports = searchMITRE;