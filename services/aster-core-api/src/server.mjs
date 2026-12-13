import { createServer } from "./app.mjs";
import { parsePort } from "./config.mjs";

const port = parsePort(process.env.PORT);
const host = process.env.HOST ?? "0.0.0.0";

const server = createServer();
server.listen(port, host, () => {
  console.log(`ASTER-CORE API listening on ${host}:${port}`);
});

let shuttingDown = false;

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;

  console.log(`Received ${signal}; closing HTTP server.`);

  const forceCloseTimer = setTimeout(() => {
    console.error("Graceful shutdown timed out; closing remaining connections.");
    server.closeAllConnections();
  }, 10_000);
  forceCloseTimer.unref();

  server.close((error) => {
    clearTimeout(forceCloseTimer);
    if (error) {
      console.error("HTTP server shutdown failed.", error);
      process.exitCode = 1;
    }
  });
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
