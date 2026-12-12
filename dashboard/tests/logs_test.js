const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

function element() {
  return {
    children: [], textContent: "", classList: { toggle() {} },
    appendChild(child) { this.children.push(child); },
    addEventListener() {}, setAttribute() {}
  };
}

const elements = {};
const document = {
  getElementById(id) { return elements[id] ||= element(); },
  querySelectorAll() { return []; },
  createElement() { return element(); }
};
const context = { document, Date, JSON, Math, String, Array, Blob, URL };
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(__dirname, "../js/logs.js"), "utf8"), context);
context.Logs.init();

context.Logs.setEvents([{
  timestamp: 1, event_type: "ATTACK_DETECTED", node_id: 2,
  attack_type: "SPOOFING", action: "DETECTED"
}]);
let rows = elements.logBody.children;
assert.strictEqual(rows[rows.length - 1].children[4].textContent, "DETECTED");
assert.strictEqual(elements.cntHealing.textContent, 0);

context.Logs.setEvents([{
  timestamp: 2, event_type: "ATTACK_DETECTED", node_id: 2,
  attack_type: "DOS", action: "ISOLATED"
}]);
assert.strictEqual(elements.cntHealing.textContent, 1);
console.log("Dashboard log action checks passed");
