'use strict';

/**
 * Loopback ports for tests that start a gateway or need a port nothing listens on. Shared by the
 * gateway, library, sign-in and web-app tests.
 */
const net = require('node:net');

/**
 * A loopback port nothing listens on: one the system gave this test and that it closed again. Only
 * for a port that must refuse connections; a server that must listen uses boundPort().
 */
async function closedPort() {
  const reserve = net.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  return port;
}

/**
 * A loopback port that stays bound until a server serves it: holder listens on port 0, and
 * serveOn(server) hands holder's listening handle to server (server.listen(handle)). Reserving a
 * port, closing it and listening again later let a test file running in parallel take it first
 * (EADDRINUSE under load). close() releases the port when it was never handed over.
 */
async function boundPort() {
  const holder = net.createServer();
  await new Promise(resolve => holder.listen(0, '127.0.0.1', resolve));
  let handedOver = false;
  return {
    port: holder.address().port,
    serveOn: server =>
      new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(holder, () => {
          server.off('error', reject);
          handedOver = true;
          resolve();
        });
      }),
    close: () =>
      handedOver ? Promise.resolve() : new Promise(resolve => holder.close(() => resolve())),
  };
}

module.exports = { closedPort, boundPort };
