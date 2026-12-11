/* Direct USB-serial control for the attacker ESP32. The gateway's existing
 * Web Serial connection is kept separate so both boards can be open at once. */
var AttackerControl = (function () {
  "use strict";

  var BAUD = 115200;
  var port = null, reader = null, writer = null, closedPromise = null;
  var running = false, buffer = "";
  var callbacks = { onChange: function () {}, onState: function () {}, onMessage: function () {} };

  function supported() { return "serial" in navigator; }
  function isConnected() { return running; }

  function handleLine(line) {
    if (!line || line.charAt(0) !== "{") return;
    try {
      var message = JSON.parse(line);
      if (message && message.type === "ATTACKER_STATE") callbacks.onState(message);
    } catch (e) { /* Ignore boot text and partial/non-JSON lines. */ }
  }

  async function sendLine(line) {
    if (!running || !writer) throw new Error("Connect the attacker USB port first.");
    await writer.write(new TextEncoder().encode(line + "\n"));
  }

  async function start(options) {
    var modes = ["DOS", "REPLAY", "SPOOFING", "ROGUE_NODE"];
    if (modes.indexOf(options.mode) < 0) throw new Error("Choose a supported attack mode.");
    await sendLine([
      "START", options.mode, options.target, options.durationMs,
      options.intervalMs, options.spoofedId
    ].join("|"));
  }

  async function stop() { await sendLine("STOP"); }
  async function requestStatus() { await sendLine("STATUS"); }

  async function cleanup() {
    running = false;
    try { if (reader) await reader.cancel(); } catch (e) {}
    try { if (closedPromise) await closedPromise; } catch (e) {}
    try { if (writer) writer.releaseLock(); } catch (e) {}
    try { if (port) await port.close(); } catch (e) {}
    port = reader = writer = closedPromise = null;
    callbacks.onChange(false);
  }

  async function connect() {
    if (!supported()) {
      callbacks.onMessage("Web Serial is unavailable here; use Chrome or Edge on the dashboard PC.", "error");
      return;
    }
    try {
      port = await navigator.serial.requestPort();
      await port.open({ baudRate: BAUD });
      writer = port.writable.getWriter();
      var decoder = new TextDecoderStream();
      closedPromise = port.readable.pipeTo(decoder.writable).catch(function () {});
      reader = decoder.readable.getReader();
      running = true;
      buffer = "";
      callbacks.onChange(true);
      await requestStatus();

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
      if (running) callbacks.onMessage("Attacker serial error: " + e.message, "error");
      else callbacks.onMessage("Could not open the attacker serial port: " + e.message, "error");
    } finally {
      if (port) await cleanup();
    }
  }

  function disconnect() {
    if (reader) reader.cancel().catch(function () {});
    else if (port) cleanup();
  }

  function init(cb) { callbacks = cb; }

  return {
    init: init,
    supported: supported,
    isConnected: isConnected,
    connect: connect,
    disconnect: disconnect,
    start: start,
    stop: stop,
    requestStatus: requestStatus
  };
})();
