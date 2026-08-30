// Save this as `server.js`
var express = require("express");
var bodyParser = require("body-parser");
var app = express();

// Middleware to parse JSON and form data
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// Your callback endpoint. It can be on any path, like '/webhook' or just '/'
app.post("/", function(req, res) {
  console.log("\n--- Callback Received! ---");
  console.log("Headers:", req.headers);
  console.log("Body:", req.body);
  console.log("-----------------------\n");
  
  // It's crucial to send a response. A 200 OK is standard.
  return res.status(200).send("OK");
});

// Start the server on port 3000
var server = app.listen(3000, function () {
    console.log("Callback listener running on port %s...", server.address().port);
});
