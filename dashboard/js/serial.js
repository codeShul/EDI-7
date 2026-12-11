/* WebSerial bridge: reads newline-delimited JSON from a gateway ESP32 over USB
 * (115200 baud) and forwards each packet to POST /api/telemetry, so it goes
 * through the same aggregation / decision-engine / database path as every
 * other data source. The backend's built-in simulator is paused while connected.
 * Requires a Chromium browser (Chrome / Edge) on localhost or https. */
var SerialBridge = (function () {
  "use strict";

  var BAUD = 115200;
  var MAX_QUEUE = 500;

  var port = null, reader = null, writer = null, closedPromise = null;
  var running = false, draining = false, queue = [];
  var callbacks = { onChange: function () {}, onMessage: function () {} };

  function supported() { return "serial" in navigator; }
  function isConnected() { return running; }

  function post(path, body) {
    return fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(function (response) {
      if (!response.ok) throw new Error("Gateway returned HTTP " + response.status);
      return response;
    });
  }

  function drain() {
    if (draining) return Promise.resolve();
    draining = true;
    return (async function () {
      while (queue.length && running) {
        try { await post("/api/telemetry", queue.shift()); } catch (e) { callbacks.onMessage("Telemetry was dropped: " + e.message, "error"); }
      }
      draining = false;
    })();
  }

  function handleLine(line) {
    if (!line || line.charAt(0) !== "{") return;
    try {
      var packet = JSON.parse(line);
      // Every gateway line is a JSON object (RX / TX / TELEMETRY / ALERT, see
      // docs/serial_json_schema.md); the backend decides what to do with each.
      if (packet === null || typeof packet !== "object" || Array.isArray(packet)) return;
      if (queue.length >= MAX_QUEUE) { queue.shift(); callbacks.onMessage("Telemetry queue full; oldest packet dropped.", "error"); }
      queue.push(packet);
      drain();
    } catch (e) { /* partial or non-JSON boot line: ignore */ }
  }

  async function cleanup() {
    running = false;
    queue = [];
    try { if (reader) await reader.cancel(); } catch (e) {}
    try { if (closedPromise) await closedPromise; } catch (e) {}
    try { if (writer) writer.releaseLock(); } catch (e) {}
    try { if (port) await port.close(); } catch (e) {}
    port = reader = writer = closedPromise = null;
    try { await post("/api/simulate/enabled", { enabled: true }); } catch (e) {}
    callbacks.onChange(false);
  }

  async function connect() {
    if (!supported()) {
      callbacks.onMessage("Web Serial is not available in this browser. Use Chrome or Edge.", "error");
      return;
    }
    try {
      port = await navigator.serial.requestPort();
      await port.open({ baudRate: BAUD });
    } catch (e) {
      port = null;
      callbacks.onMessage(e && e.name === "NotFoundError" ? "No serial port selected." : "Could not open the serial port: " + e.message, "error");
      return;
    }

    running = true;
    try { writer = port.writable.getWriter(); } catch (e) { writer = null; }  // for send()
    try { await post("/api/simulate/enabled", { enabled: false }); } catch (e) {
      callbacks.onMessage("Could not pause simulator: " + e.message, "error");
      await cleanup();
      return;
    }
    callbacks.onChange(true);

    var decoder = new TextDecoderStream();
    closedPromise = port.readable.pipeTo(decoder.writable).catch(function () {});
    reader = decoder.readable.getReader();

    var buffer = "";
    try {
      while (running) {
        var chunk = await reader.read();
        if (chunk.done) break;
        buffer += chunk.value;
        var newline;
        while ((newline = buffer.indexOf("\n")) >= 0) {
          handleLine(buffer.slice(0, newline).trim());
          buffer = buffer.slice(newline + 1);
        }
      }
    } catch (e) {
      callbacks.onMessage("Serial read error: " + e.message, "error");
    } finally {
      await cleanup();
    }
  }

  /* Send one command line to the gateway (docs/integration_steps.md, Phase D:
   * e.g. "ISOLATE_NODE_4"). Resolves false when no gateway is connected. */
  async function send(text) {
    if (!running || !writer) return false;
    try {
      await writer.write(new TextEncoder().encode(text + "\n"));
      return true;
    } catch (e) {
      callbacks.onMessage("Could not write to the gateway: " + e.message, "error");
      return false;
    }
  }

  function disconnect() {
    running = false;
    if (reader) reader.cancel().catch(function () {});
  }

  function init(cb) {
    callbacks = cb;
  }

  return { init: init, supported: supported, isConnected: isConnected, connect: connect, disconnect: disconnect, send: send };
})();
