/* SecureMesh AI dashboard: state, REST + WebSocket wiring, node matrix,
 * status bar and demo controls. Visual pieces live in topology.js,
 * packet_inspector.js, logs.js and serial.js. */
(function () {
  "use strict";

  var RATE_WINDOW_MS = 3000;
  var WS_URL = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws";

  var state = { status: null, nodes: [], topology: null, alerts: 0 };
  var perNode = {};            // node id -> { times[], sent, blocked, rssi }
  var peerDrops = {};          // peer id -> { reporter id -> drops reported by that node }
  var recent = [];             // timestamps of delivered packets, for the net-rate stat
  var matrixRows = {};         // node id -> { tr, cells }
  var selectedNode = null;
  var refreshTimer = null;
  var ws = null, wsWasUp = null;

  function $(id) { return document.getElementById(id); }

  async function api(path, options) {
    var res = await fetch(path, options);
    if (res.status === 401 && $("loginPanel").hidden) {
      // A gateway restart can rotate the session token while this tab is open.
      window.location.reload();
      throw new Error("Gateway sign-in required");
    }
    var body = null;
    try { body = await res.json(); } catch (e) { /* empty body */ }
    if (!res.ok) throw new Error((body && body.detail) || res.statusText);
    return body;
  }

  function post(path, body) {
    return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  }

  function statsFor(id) {
    if (!perNode[id]) perNode[id] = { times: [], sent: 0, blocked: 0, rssi: null };
    return perNode[id];
  }

  /* ---------------- rendering ---------------- */
  function setStat(el, dotClass, text) {
    el.textContent = "";
    if (dotClass) {
      var dot = document.createElement("span");
      dot.className = "dot " + dotClass;
      el.appendChild(dot);
    }
    el.appendChild(document.createTextNode(text));
  }

  function renderStatusBar() {
    var s = state.status;
    if (!s) return;

    var isolated = state.topology ? state.topology.isolated : [];
    if (s.network_status === "HEALTHY") {
      setStat($("statNetwork"), "good", "HEALTHY");
    } else if (s.network_status === "WAITING_FOR_GATEWAY") {
      setStat($("statNetwork"), "warn", s.serial_connected ? "Waiting for telemetry" : "Waiting for USB");
    } else {
      setStat($("statNetwork"), "bad", "UNDER ATTACK" +
        (isolated.length ? " — " + isolated.map(function (n) { return "N" + n; }).join(", ") + " isolated" : ""));
    }
    setStat($("statLinks"), null, s.active_links + " / " + s.total_links);

    var cutoff = Date.now() - RATE_WINDOW_MS;
    while (recent.length && recent[0] < cutoff) recent.shift();
    setStat($("statRate"), null, (recent.length / (RATE_WINDOW_MS / 1000)).toFixed(1) + " pkts/s");
    setStat($("statAlerts"), null, String(state.alerts));

    var mode = $("modeBadge");
    var labels = { SIMULATED: "Mode: simulated traffic", EXTERNAL: "Mode: external gateway", SERIAL: "Mode: gateway serial" };
    mode.textContent = labels[s.mode] || "Mode: " + s.mode;
    if (s.serial_port) mode.textContent += " (" + s.serial_port + ")";
    mode.setAttribute("data-state", s.mode === "SIMULATED" || s.serial_connected === false ? "warn" : "good");

    document.querySelectorAll(".sim-attack").forEach(function (btn) {
      btn.disabled = !s.attack_simulation;
      btn.title = s.attack_simulation ? "" : "Attack injection needs the built-in simulator as the data source";
    });
    $("btnReset").disabled = !s.attack_simulation;
  }

  function statusBadgeNode(status) {
    var wrapper = document.createElement("span");
    wrapper.className = "status-cell";
    var dot = document.createElement("span");
    dot.className = "dot " + (status === "ISOLATED" ? "bad" : status === "HEALTHY" ? "good" : "warn");
    wrapper.appendChild(dot);
    wrapper.appendChild(document.createTextNode(status === "HEALTHY" ? "OK" : status));
    return wrapper;
  }

  function ensureMatrixRow(id) {
    if (matrixRows[id]) return matrixRows[id];
    var tr = document.createElement("tr");
    tr.className = "clickable";
    var cells = [];
    for (var i = 0; i < 7; i++) { var td = document.createElement("td"); tr.appendChild(td); cells.push(td); }
    cells[0].textContent = "N" + id;
    tr.addEventListener("click", function () { selectNode(selectedNode === id ? null : id); });
    $("nodeMatrix").querySelector("tbody").appendChild(tr);
    matrixRows[id] = { tr: tr, cells: cells };
    return matrixRows[id];
  }

  function renderMatrix() {
    var cutoff = Date.now() - RATE_WINDOW_MS;
    state.nodes.forEach(function (node) {
      var id = Number(node.node_id);
      var stats = statsFor(id);
      while (stats.times.length && stats.times[0] < cutoff) stats.times.shift();
      var row = ensureMatrixRow(id);

      row.cells[1].textContent = "";
      row.cells[1].appendChild(statusBadgeNode(node.status));
      row.cells[2].textContent = (stats.times.length / (RATE_WINDOW_MS / 1000)).toFixed(1) + "/s";
      row.cells[3].textContent = stats.rssi === null ? "–" : stats.rssi + " dBm";
      var drops = dropsFor(id);
      row.cells[4].textContent = drops === null ? "–" : drops.toLocaleString();
      row.cells[5].textContent = stats.sent.toLocaleString();
      row.cells[6].textContent = stats.blocked.toLocaleString();
      row.tr.classList.toggle("selected", selectedNode === id);
    });
  }

  function renderTargetSelect() {
    var select = $("targetNode");
    var wanted = state.nodes.map(function (n) { return String(n.node_id); });
    var have = Array.prototype.map.call(select.options, function (o) { return o.value; });
    if (wanted.join() === have.join()) return;

    var previous = select.value;
    select.textContent = "";
    wanted.forEach(function (id) {
      var option = document.createElement("option");
      option.value = id;
      option.textContent = "N" + id;
      select.appendChild(option);
    });
    select.value = wanted.indexOf(previous) !== -1 ? previous : (wanted.indexOf("2") !== -1 ? "2" : wanted[0]);
  }

  function selectNode(id) {
    selectedNode = id;
    Topology.select(id);
    if (id !== null) $("targetNode").value = String(id);
    renderMatrix();
  }

  /* ---------------- data ---------------- */
  async function refreshAll() {
    try {
      var results = await Promise.all([
        api("/api/status"), api("/api/nodes"), api("/api/topology"), api("/api/events?limit=200")
      ]);
      state.status = results[0];
      state.nodes = results[1];
      state.topology = results[2];
      state.alerts = results[3].filter(function (e) { return e.event_type === "ATTACK_DETECTED"; }).length;

      Topology.update(state.topology, state.nodes);
      Logs.setEvents(results[3]);
      renderTargetSelect();
      renderMatrix();
      renderStatusBar();
    } catch (e) {
      /* backend unreachable: the WebSocket badge already tells the user */
    }
  }

  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(function () { refreshTimer = null; refreshAll(); }, 150);
  }

  function onTelemetry(t) {
    var src = Number(t.source), dst = Number(t.destination);
    var isTx = t.direction === "TX";
    var kind = "ok";
    // The pulse follows the physical hop: the receiver of an RX line, the
    // next hop of a TX line (falling back to the final destination).
    var to = Number(isTx ? (t.hop || dst) : (t.receiver || dst));

    if (t.packet_status === "BLOCKED") {
      var blocked = statsFor(src);
      blocked.blocked = t.blocked_total || blocked.blocked + 1;
      kind = "blocked";
    } else if (isTx) {
      // TX lines are the sending node's own log (its `source` is the printing
      // node even when relaying), so they do not count as traffic from it.
      // But DO count them for the sending node's frame counter
      var txStats = statsFor(src);
      txStats.sent++;
      txStats.times.push(Date.now());
      if (t.packet_status === "FAIL") kind = "warn";
    } else {
      var stats = statsFor(src);
      var now = Date.now();
      stats.times.push(now);
      recent.push(now);
      stats.sent++;
      if (t.rssi_instant !== null && t.rssi_instant !== undefined) stats.rssi = t.rssi_instant;
      if (t.packet_status === "DUP" || t.packet_status === "GAP") kind = "warn";

      // Also track the receiver node (e.g. N3 Gateway) so it appears in the matrix
      var rcv = Number(t.receiver || dst);
      if (rcv && rcv !== src) {
        var rcvStats = statsFor(rcv);
        rcvStats.times.push(now);
        if (t.rssi_instant !== null && t.rssi_instant !== undefined) rcvStats.rssi = t.rssi_instant;
      }
    }

    PacketInspector.add(t);
    Topology.pulse(src, to, kind);
  }

  function onPeerTelemetry(s) {
    if (!peerDrops[s.peer]) peerDrops[s.peer] = {};
    peerDrops[s.peer][s.reporter] = s.drops;
  }

  function dropsFor(id) {
    var reporters = peerDrops[id];
    if (!reporters) return null;
    return Object.keys(reporters).reduce(function (sum, r) { return sum + reporters[r]; }, 0);
  }

  function connectWebSocket() {
    ws = new WebSocket(WS_URL);

    ws.onopen = function () {
      setWsBadge(true);
      if (wsWasUp === false) Logs.addSystem("WebSocket reconnected");
      wsWasUp = true;
      refreshAll();
    };

    ws.onmessage = function (evt) {
      var msg = JSON.parse(evt.data);
      if (msg.type === "telemetry") {
        onTelemetry(msg.data);
      } else if (msg.type === "peer_telemetry") {
        onPeerTelemetry(msg.data);
      } else if (msg.type === "security_event") {
        if (msg.data.event_type === "SIM_RESET") {
          Object.keys(perNode).forEach(function (id) { perNode[id].blocked = 0; });
        }
        if (msg.data.event_type === "ATTACK_DETECTED") flashAlert();
        scheduleRefresh();
      } else if (msg.type === "topology") {
        scheduleRefresh();
      }
    };

    ws.onclose = function () {
      setWsBadge(false);
      if (wsWasUp !== false) Logs.addSystem("WebSocket disconnected; retrying", "WARN");
      wsWasUp = false;
      setTimeout(connectWebSocket, 2000);
    };
    ws.onerror = function () { ws.close(); };
  }

  var flashTimer = null;
  function flashAlert() {
    var el = $("alertFlash");
    el.classList.add("on");
    clearTimeout(flashTimer);
    flashTimer = setTimeout(function () { el.classList.remove("on"); }, 900);
  }

  function setWsBadge(up) {
    $("wsBadge").setAttribute("data-state", up ? "good" : "bad");
    $("wsText").textContent = up ? "Live stream" : "Disconnected";
  }

  /* ---------------- controls ---------------- */
  function setMessage(text, kind) {
    var el = $("ctrlMsg");
    el.textContent = text;
    el.className = "ctrl-msg" + (kind ? " " + kind : "");
  }

  function setAttackerMessage(text, kind) {
    var el = $("attackerMessage");
    el.textContent = text;
    el.className = "ctrl-msg" + (kind ? " " + kind : "");
  }

  function wireAttackerControls() {
    var connectButton = $("btnAttackerConnect");
    var startButton = $("btnAttackerStart");
    var stopButton = $("btnAttackerStop");
    var connectionBadge = $("attackerConnection");
    var stateLabel = $("attackerState");

    if (!AttackerControl.supported()) {
      connectButton.disabled = true;
      connectButton.title = "Web Serial requires Chrome or Edge";
    }

    AttackerControl.init({
      onChange: function (connected) {
        connectButton.textContent = connected ? "Disconnect attacker USB" : "Connect attacker USB";
        connectButton.classList.toggle("primary", connected);
        connectionBadge.textContent = connected ? "Attacker USB connected" : "Attacker USB disconnected";
        connectionBadge.setAttribute("data-state", connected ? "good" : "warn");
        startButton.disabled = !connected;
        stopButton.disabled = !connected;
        if (!connected) stateLabel.textContent = "Device state unknown; any selected duration still expires on Node 3";
      },
      onState: function (state) {
        if (state.state === "RUNNING") {
          var remaining = Math.max(0, Math.ceil(Number(state.remaining_ms || 0) / 1000));
          stateLabel.textContent = state.mode + " → N" + state.target + " · " + remaining + "s remaining";
          startButton.disabled = true;
          stopButton.disabled = false;
          setAttackerMessage(state.message || "Attack running.", "ok");
        } else if (state.state === "IDLE" || state.state === "READY") {
          stateLabel.textContent = state.state === "READY" ? "Idle — ready for dashboard command" : "Idle";
          startButton.disabled = !AttackerControl.isConnected();
          stopButton.disabled = true;
          setAttackerMessage(state.message || "No attack is running.");
        } else if (state.state === "ERROR") {
          stateLabel.textContent = "Command rejected";
          startButton.disabled = !AttackerControl.isConnected();
          stopButton.disabled = true;
          setAttackerMessage(state.message || "The attacker rejected the command.", "error");
        }
      },
      onMessage: function (message, kind) { setAttackerMessage(message, kind); }
    });

    connectButton.addEventListener("click", function () {
      if (AttackerControl.isConnected()) AttackerControl.disconnect();
      else AttackerControl.connect();
    });

    $("attackerMode").addEventListener("change", function () {
      $("attackerSpoofId").disabled = this.value !== "SPOOFING";
    });
    $("attackerSpoofId").disabled = $("attackerMode").value !== "SPOOFING";

    startButton.addEventListener("click", async function () {
      var durationSeconds = Number($("attackerDuration").value);
      var intervalMs = Number($("attackerInterval").value);
      var target = Number($("attackerTarget").value);
      var spoofedId = Number($("attackerSpoofId").value);
      if (!Number.isInteger(durationSeconds) || durationSeconds < 1 || durationSeconds > 300) {
        setAttackerMessage("Duration must be between 1 and 300 seconds.", "error");
        return;
      }
      if (!Number.isInteger(intervalMs) || intervalMs < 1 || intervalMs > 5000) {
        setAttackerMessage("Packet interval must be between 1 and 5000 ms.", "error");
        return;
      }
      try {
        startButton.disabled = true;
        stopButton.disabled = false;
        setAttackerMessage("Sending attack command to Node 3…");
        await AttackerControl.start({
          mode: $("attackerMode").value,
          target: target,
          durationMs: durationSeconds * 1000,
          intervalMs: intervalMs,
          spoofedId: spoofedId
        });
        setAttackerMessage("Command sent; waiting for Node 3 status…", "ok");
      } catch (err) {
        startButton.disabled = !AttackerControl.isConnected();
        stopButton.disabled = true;
        setAttackerMessage(err.message, "error");
      }
    });

    stopButton.addEventListener("click", async function () {
      try {
        stopButton.disabled = true;
        setAttackerMessage("Stopping Node 3 attack…");
        await AttackerControl.stop();
      } catch (err) {
        stopButton.disabled = !AttackerControl.isConnected();
        setAttackerMessage(err.message, "error");
      }
    });
  }

  async function runAction(request, describe) {
    setMessage("Working…");
    try {
      var result = await request();
      setMessage(describe(result), "ok");
    } catch (err) {
      setMessage(err.message, "error");
    }
    scheduleRefresh();
  }

  function targetNode() { return Number($("targetNode").value); }

  function wireControls() {
    // Demo controls (only wire if present in the HTML)
    if ($("targetNode")) {
      document.querySelectorAll(".sim-attack").forEach(function (btn) {
        btn.addEventListener("click", function () {
          runAction(function () {
            return post("/api/simulate/attack", { attack: btn.getAttribute("data-attack"), node_id: targetNode() });
          }, function (r) { return r.detail; });
        });
      });
      if ($("btnReset")) $("btnReset").addEventListener("click", function () {
        runAction(function () { return post("/api/simulate/reset"); }, function () { return "All attacks stopped, every node restored."; });
      });
      if ($("btnIsolate")) $("btnIsolate").addEventListener("click", function () {
        var id = targetNode();
        runAction(function () { return post("/api/control/isolate", { node_id: id }); },
          function () { return "N" + id + " isolated in the gateway model only."; });
      });
      if ($("btnRestore")) $("btnRestore").addEventListener("click", function () {
        runAction(function () { return post("/api/control/restore", { node_id: targetNode() }); },
          function () { return "N" + targetNode() + " restored in the gateway model only."; });
      });
      $("targetNode").addEventListener("change", function () {
        var id = targetNode();
        selectedNode = id;
        Topology.select(id);
        renderMatrix();
      });
    }

    var serialButton = $("btnSerial");
    if (!SerialBridge.supported()) {
      serialButton.disabled = true;
      serialButton.title = "Web Serial is not available in this browser (use Chrome or Edge)";
    }
    SerialBridge.init({
      onChange: function (connected) {
        serialButton.textContent = connected ? "Disconnect USB" : "Connect USB (WebSerial)";
        Logs.addSystem(connected ? "USB gateway connected; simulator paused" : "USB gateway disconnected; simulator resumed");
        scheduleRefresh();
      },
      onMessage: function (text, kind) { setMessage(text, kind); }
    });
    serialButton.addEventListener("click", function () {
      if (SerialBridge.isConnected()) SerialBridge.disconnect(); else SerialBridge.connect();
    });
    wireAttackerControls();
  }

  /* ---------------- start ---------------- */
  function init() {
    Topology.init($("topology"), function (id) {
      selectedNode = id;
      if (id !== null) $("targetNode").value = String(id);
      renderMatrix();
    });
    PacketInspector.init();
    Logs.init();
    wireControls();
    connectWebSocket();
    refreshAll();

    setInterval(function () { renderMatrix(); renderStatusBar(); }, 500);
    setInterval(refreshAll, 5000);
  }

  async function authenticate() {
    var check = await fetch("/api/status");
    if (check.ok) {
      $("loginPanel").hidden = true;
      $("appRoot").hidden = false;
      init();
      return;
    }
    $("loginPanel").hidden = false;
  }
  $("loginForm").addEventListener("submit", async function (event) {
    event.preventDefault();
    try {
      var result = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: $("loginToken").value }) });
      if (!result.ok) throw new Error("Invalid access token");
      $("loginToken").value = "";
      await authenticate();
    } catch (err) { $("loginError").textContent = err.message; }
  });
  authenticate().catch(function () {
    $("loginPanel").hidden = false;
    $("loginError").textContent = "Gateway unavailable; reload to retry.";
  });
})();
