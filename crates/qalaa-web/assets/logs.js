// Qalaa app logs. Plain script, no library. The page already shows the last lines; this
// adds a "follow" button that appends new lines from a WebSocket. Log text is untrusted:
// it is only ever written with textContent, never as HTML.
(function () {
  "use strict";
  var pre = document.getElementById("logs");
  var button = document.getElementById("logs-follow");
  var wsPath = pre ? pre.getAttribute("data-ws") : null;
  if (!pre || !button || !wsPath) {
    return;
  }

  var MAX_LINES = 5000;
  var ANSI = /\x1b\[[0-9;?]*[ -\/]*[@-~]/g;
  var lines = pre.textContent.split("\n");
  var partial = "";
  var ws = null;
  var dirty = false;

  function schedule() {
    if (dirty) {
      return;
    }
    dirty = true;
    window.requestAnimationFrame(function () {
      dirty = false;
      pre.textContent = lines.join("\n");
      pre.scrollTop = pre.scrollHeight;
    });
  }

  function feed(text) {
    var parts = (partial + text.replace(ANSI, "").replace(/\r/g, "")).split("\n");
    partial = parts.pop();
    for (var i = 0; i < parts.length; i += 1) {
      lines.push(parts[i]);
    }
    if (lines.length > MAX_LINES) {
      lines.splice(0, lines.length - MAX_LINES);
    }
    schedule();
  }

  function stop() {
    if (ws) {
      ws.close();
    }
  }

  function start() {
    var scheme = window.location.protocol === "https:" ? "wss://" : "ws://";
    var csrf = pre.getAttribute("data-csrf") || "";
    // The token goes in the first message, not the URL, so proxy access logs never keep it.
    ws = new window.WebSocket(scheme + window.location.host + wsPath);
    ws.binaryType = "arraybuffer";
    var decoder = new window.TextDecoder("utf-8");
    ws.onopen = function () {
      ws.send(csrf);
      button.textContent = button.getAttribute("data-stop") || "stop";
    };
    ws.onmessage = function (ev) {
      if (typeof ev.data !== "string") {
        feed(decoder.decode(new Uint8Array(ev.data), { stream: true }));
      }
    };
    ws.onclose = function () {
      ws = null;
      button.textContent = button.getAttribute("data-follow") || "follow";
      if (partial) {
        lines.push(partial);
        partial = "";
      }
      lines.push("[" + (pre.getAttribute("data-closed") || "closed") + "]");
      schedule();
    };
  }

  button.addEventListener("click", function () {
    if (ws) {
      stop();
    } else {
      start();
    }
  });
})();
