// Local sparse-registry mirror for cargo.
//
// Why this exists: on this host the Windows TLS stack (schannel) is broken —
// every libcurl/cargo HTTPS request fails with SEC_E_NO_CREDENTIALS before the
// handshake. Node uses its own OpenSSL, so the mirror speaks plain HTTP to cargo
// on loopback and does the HTTPS itself.
//
//   cargo (http://127.0.0.1:PORT)  ->  this process  ->  https://index.crates.io
//                                                    ->  https://static.crates.io
//
// It is a build-host workaround, not part of the product: it lives in %TEMP%,
// never in the repository.

import http from "node:http";
import fs from "node:fs";

const PORT = Number(process.env.MIRROR_PORT ?? 18931);
const LOG_PATH = process.env.MIRROR_LOG ?? "mirror.log";
const logStream = fs.createWriteStream(LOG_PATH, { flags: "a" });

const INDEX_UPSTREAM = "https://index.crates.io/";
const CRATE_UPSTREAM = "https://static.crates.io/crates/";

function log(line) {
  logStream.write(`${new Date().toISOString()} ${line}\n`);
}

async function upstream(url) {
  return fetch(url, {
    redirect: "follow",
    headers: { "user-agent": "adb-multiplexer-build/0.1 (local cargo mirror)" },
  });
}

// crates.io index lines may carry a per-version `dl`; drop it so every download
// goes through this mirror instead of static.crates.io (which cargo cannot reach
// with a broken schannel).
function rewriteIndex(text, origin) {
  const lines = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const entry = JSON.parse(line);
      delete entry.dl;
      lines.push(JSON.stringify(entry));
    } catch {
      lines.push(line);
    }
  }
  return `${lines.join("\n")}\n`;
}

const server = http.createServer(async (request, response) => {
  const origin = `http://127.0.0.1:${PORT}`;
  const path = decodeURIComponent(new URL(request.url ?? "/", origin).pathname);

  try {
    if (path === "/healthz") {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end("ok");
      return;
    }

    if (path === "/config.json") {
      const body = JSON.stringify({
        dl: `${origin}/api/v1/crates/{crate}/{version}/download`,
        api: `${origin}/api/v1`,
      });
      response.writeHead(200, { "content-type": "application/json" });
      response.end(body);
      return;
    }

    if (path.startsWith("/api/v1/crates/")) {
      const parts = path.split("/").filter(Boolean);
      const crate = parts[3];
      const version = parts[4];
      if (!crate || !version) {
        response.writeHead(400, { "content-type": "text/plain" });
        response.end("bad download path");
        return;
      }
      const url = `${CRATE_UPSTREAM}${crate}/${crate}-${version}.crate`;
      const up = await upstream(url);
      if (!up.ok) {
        log(`crate ${crate}-${version} upstream=${up.status}`);
        response.writeHead(up.status, { "content-type": "text/plain" });
        response.end(`upstream ${up.status}`);
        return;
      }
      const bytes = Buffer.from(await up.arrayBuffer());
      log(`crate ${crate}-${version} ${bytes.length}B`);
      response.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": bytes.length,
      });
      response.end(bytes);
      return;
    }

    const indexPath = path.replace(/^\//, "");
    if (!indexPath || indexPath.includes("..")) {
      response.writeHead(400, { "content-type": "text/plain" });
      response.end("bad index path");
      return;
    }
    const up = await upstream(INDEX_UPSTREAM + indexPath);
    if (!up.ok) {
      log(`index ${indexPath} upstream=${up.status}`);
      response.writeHead(up.status, { "content-type": "text/plain" });
      response.end(`upstream ${up.status}`);
      return;
    }
    const text = await up.text();
    log(`index ${indexPath} ${text.length}B`);
    response.writeHead(200, { "content-type": "text/plain" });
    response.end(rewriteIndex(text, origin));
  } catch (error) {
    log(`ERR ${path} ${error.message}`);
    response.writeHead(502, { "content-type": "text/plain" });
    response.end(`mirror error: ${error.message}`);
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`mirror listening on ${PORT}`);
  log(`listening on ${PORT}`);
});
