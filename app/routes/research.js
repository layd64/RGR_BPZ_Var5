const ResearchDAO = require("../data/research-dao").ResearchDAO;
const needle = require("needle");
// fixed on the server side; the isolated audit stand overrides it with an unreachable internal address
const RESEARCH_BASE_URL = process.env.RESEARCH_BASE_URL || "https://finance.yahoo.com/quote/";
const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
})[c]);
const {
    environmentalScripts
} = require("../../config/config");

function ResearchHandler(db) {
    "use strict";

    const researchDAO = new ResearchDAO(db);

    this.displayResearch = (req, res) => {

        if (req.query.symbol) {
            // RGR fix V7 (CWE-918): the target host is fixed on the server side;
            // the client supplies only a validated ticker symbol, the "url" parameter is ignored
            const symbol = String(req.query.symbol);
            if (!/^[A-Za-z.^-]{1,10}$/.test(symbol)) {
                return res.status(400).send("Invalid stock symbol");
            }
            const url = RESEARCH_BASE_URL + encodeURIComponent(symbol);
            return needle.get(url, (error, newResponse, body) => {
                if (!error && newResponse.statusCode === 200) {
                    res.writeHead(200, {
                        "Content-Type": "text/html"
                    });
                }
                res.write("<h1>The following is the stock information you requested.</h1>\n\n");
                res.write("\n\n");
                if (body) {
                    // the third-party page is shown as text, not injected as HTML
                    res.write(escapeHtml(String(body)));
                }
                return res.end();
            });
        }

        return res.render("research", {
            environmentalScripts
        });
    };

}

module.exports = ResearchHandler;
