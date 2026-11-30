const path = require("path");

// RGR fix: NODE_ENV is matched against a fixed list before it is used in require()
// (ESLint security/detect-non-literal-require), and the merged config is no longer
// printed to the log because it contains secrets (CWE-532).
const ENVIRONMENTS = ["development", "test", "production"];
const requested = (process.env.NODE_ENV || "development").toLowerCase();
const finalEnv = ENVIRONMENTS.includes(requested) ? requested : "development";

const allConf = require(path.join(__dirname, "env", "all.js"));
const envConf = require(path.join(__dirname, "env", `${finalEnv}.js`)) || {};

const config = { ...allConf, ...envConf };

console.log(`Config loaded for environment: ${finalEnv}`);

module.exports = config;
