"use strict";

const http = require("http");
const MongoClient = require("mongodb").MongoClient; // Driver for connecting to MongoDB
const { createApp } = require("./app/app");
const { port, db } = require("./config/config"); // Application config properties

MongoClient.connect(db, { useUnifiedTopology: true }, (err, client) => {
    if (err) {
        console.log("Error: DB: connect");
        console.log(err);
        process.exit(1);
    }
    console.log(`Connected to the database`);

    const app = createApp(client.db());

    // Insecure HTTP connection
    http.createServer(app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });
});
