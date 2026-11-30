// default app configuration
const port = process.env.PORT || 4000;
let db = process.env.MONGODB_URI || "mongodb://localhost:27017/nodegoat";

module.exports = {
    port,
    db,
    // RGR fix (CWE-798): secrets come from the environment; the random fallback
    // only keeps local demo runs working and changes on every start
    cookieSecret: process.env.SESSION_SECRET || require("crypto").randomBytes(32).toString("hex"),
    cryptoKey: process.env.CRYPTO_KEY || require("crypto").randomBytes(32),
    cryptoAlgo: "aes256",
    hostName: "localhost",
    environmentalScripts: []
};

