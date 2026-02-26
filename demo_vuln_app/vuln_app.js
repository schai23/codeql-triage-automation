// =============================================================================
// INTENTIONALLY VULNERABLE JavaScript/Node.js Application
// =============================================================================
// WARNING: This file contains INTENTIONAL security vulnerabilities for
// demonstration and CodeQL scanning purposes. DO NOT use in production.
// =============================================================================

const http = require("http");
const { exec } = require("child_process");
const fs = require("fs");
const path = require("path");
const url = require("url");

const PORT = 3000;

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const query = parsedUrl.query;

  // -------------------------------------------------------------------------
  // VULNERABILITY 1: Command Injection
  // CWE-78 — User input is passed directly to exec() without sanitization.
  // CodeQL Rule: js/command-line-injection
  // -------------------------------------------------------------------------
  if (parsedUrl.pathname === "/ping") {
    const host = query.host; // Untrusted user input
    exec(`ping -c 1 ${host}`, (error, stdout, stderr) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(stdout || stderr);
    });
    return;
  }

  // -------------------------------------------------------------------------
  // VULNERABILITY 2: Unsafe eval()
  // CWE-95 — User-supplied input is passed directly to eval().
  // CodeQL Rule: js/eval-call
  // -------------------------------------------------------------------------
  if (parsedUrl.pathname === "/calc") {
    const expression = query.expr; // Untrusted user input
    try {
      const result = eval(expression); // Dangerous: arbitrary code execution
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ result }));
    } catch (e) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  // -------------------------------------------------------------------------
  // VULNERABILITY 3: Path Traversal
  // CWE-22 — File path constructed from user input without validation.
  // CodeQL Rule: js/path-injection
  // -------------------------------------------------------------------------
  if (parsedUrl.pathname === "/read-file") {
    const filename = query.filename; // Untrusted user input
    const filePath = path.join("/var/data", filename); // No traversal guard
    fs.readFile(filePath, "utf8", (err, data) => {
      if (err) {
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("File not found");
      } else {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end(data);
      }
    });
    return;
  }

  // Default response
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end("Intentionally Vulnerable Demo App (JS)");
});

server.listen(PORT, () => {
  console.log(`Vulnerable demo server running on port ${PORT}`);
});
