// Fixture: deliberately flawed Node app for cyber-plug tests.
const express = require("express");
const { exec } = require("child_process");
const Anthropic = require("@anthropic-ai/sdk");

const app = express();
const client = new Anthropic();

app.get("/run", (req, res) => {
  exec(`ls ${req.query.dir}`, (err, out) => res.send(out));
});

app.post("/chat", async (req, res) => {
  const reply = await client.messages.create({ model: "claude-opus-5-5", max_tokens: 256, messages: [{ role: "user", content: req.body.message }] });
  document.getElementById("out").innerHTML = reply.content;
  res.json(reply);
});

app.listen(3000);
