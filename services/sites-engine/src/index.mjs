/**
 * CLI entrypoint for QuantSites Engine (default http://127.0.0.1:4334).
 */

import { createSitesEngineServer } from "./server.mjs";

const port = Number.parseInt(process.env.QUANT_SITES_PORT ?? "4334", 10);
const host = process.env.QUANT_SITES_BIND ?? "127.0.0.1";

const { server, close } = createSitesEngineServer();

server.listen(port, host, () => {
  process.stdout.write(
    `${JSON.stringify({
      event: "sites_engine_started",
      url: `http://${host}:${port}`,
      mcp: `http://${host}:${port}/mcp`,
    })}\n`,
  );
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, async () => {
    await close();
    process.exit(0);
  });
}
