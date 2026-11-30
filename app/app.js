"use strict";

const express = require("express");
const favicon = require("serve-favicon");
const bodyParser = require("body-parser");
const session = require("express-session");
const consolidate = require("consolidate");
const swig = require("swig-templates"); // maintained fork of the abandoned "swig" package
const helmet = require("helmet");
const { marked } = require("marked");
const path = require("path");
const routes = require("./routes");
const { cookieSecret } = require("../config/config");

// Builds the Express application for a connected db object.
// Extracted from server.js so that the HTTP layer can be exercised by tests.
const createApp = (db) => {
    const app = express();
    consolidate.requires.swig = swig;

    // RGR fix (security misconfiguration): hide the framework and send security headers
    app.disable("x-powered-by");
    app.use(helmet({
        contentSecurityPolicy: false, // legacy inline scripts in the UI; tracked as residual risk R-07
        hsts: process.env.COOKIE_SECURE === "true"
    }));
    const __root = path.join(__dirname, "..");
    // Adding/ remove HTTP Headers for security
    app.use(favicon(__root + "/app/assets/favicon.ico"));

    // Express middleware to populate "req.body" so we can access POST variables
    app.use(bodyParser.json());
    app.use(bodyParser.urlencoded({
        // Mandatory in Express v4
        extended: false
    }));

    // Enable session management using express middleware
    app.use(session({
        // genid: (req) => {
        //    return genuuid() // use UUIDs for session IDs
        //},
        // RGR fix: secret from the environment, generic cookie name, hardened cookie flags
        secret: cookieSecret,
        name: "sessionId",
        cookie: {
            httpOnly: true,
            sameSite: "lax",
            secure: process.env.COOKIE_SECURE === "true",
            maxAge: 30 * 60 * 1000
        },
        // Both mandatory in Express v4
        saveUninitialized: true,
        resave: true
        /*
        // Fix for A5 - Security MisConfig
        // Use generic cookie name
        key: "sessionId",
        */

        /*
        // Fix for A3 - XSS
        // TODO: Add "maxAge"
        cookie: {
            httpOnly: true
            // Remember to start an HTTPS server to get this working
            // secure: true
        }
        */

    }));

    /*
    // Fix for A8 - CSRF
    // Enable Express csrf protection
    app.use(csrf());
    // Make csrf token available in templates
    app.use((req, res, next) => {
        res.locals.csrftoken = req.csrfToken();
        next();
    });
    */

    // Register templating engine
    app.engine(".html", consolidate.swig);
    app.set("view engine", "html");
    app.set("views", `${__root}/app/views`);
    // Fix for A5 - Security MisConfig
    // TODO: make sure assets are declared before app.use(session())
    app.use(express.static(`${__root}/app/assets`));


    // Initializing marked library
    // Fix for A9 - Insecure Dependencies
    marked.setOptions({
        sanitize: true
    });
    app.locals.marked = marked;

    // Application routes
    routes(app, db);

    // Template system setup
    // RGR fix V5 (CWE-79): context-aware output encoding is on for every template
    swig.setDefaults({
        autoescape: true
    });

    return app;
};

module.exports = { createApp };
