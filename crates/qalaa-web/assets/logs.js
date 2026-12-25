// Qalaa app logs. Plain script, no library. The page already shows the last lines; this
// adds a "follow" button that appends new lines from a WebSocket. Log text is untrusted:
// it is only ever written with textContent or text nodes, never as HTML.
(function () {
  "use strict";
  var pre = document.getElementById("logs");
  var button = document.getElementById("logs-follow");
  var more = document.getElementById("logs-new");
  var wsPath = pre ? pre.getAttribute("data-ws") : null;
  if (!pre || !button || !wsPath) {
    return;
  }
  // Hidden in the page so that without this script there is no button that does nothing.
  button.hidden = false;

  var MAX_LINES = 5000;
  // Within this many pixels of the end counts as "at the end".
  var NEAR_END = 8;
  var ANSI = /\x1b\[[0-9;?]*[ -\/]*[@-~]/g;
  var lines = pre.textContent.split("\n");
  var added = [];
  var trimmed = false;
  var partial = "";
  var ws = null;
  var dirty = false;

  function atEnd() {
    return pre.scrollHeight - pre.scrollTop - pre.clientHeight <= NEAR_END;
  }

  function showMore(on) {
    if (more) {
      more.hidden = !on;
    }
  }

  function jumpToEnd() {
    pre.scrollTop = pre.scrollHeight;
    showMore(false);
  }

  function schedule() {
    if (dirty) {
      return;
    }
    dirty = true;
    window.requestAnimationFrame(function () {
      dirty = false;
      // Decide before the text changes: a reader who scrolled up stays where they are.
      var follow = atEnd();
      var top = pre.scrollTop;
      if (added.length) {
        pre.appendChild(document.createTextNode("\n" + added.join("\n")));
      }
      // The oldest lines fall off the top: measure them, so a paused reader keeps the same line.
      var removed = 0;
      if (trimmed) {
        var before = pre.scrollHeight;
        pre.textContent = lines.join("\n");
        removed = Math.max(0, before - pre.scrollHeight);
      }
      added = [];
      trimmed = false;
      if (follow) {
        jumpToEnd();
      } else {
        pre.scrollTop = Math.max(0, top - removed);
        showMore(true);
      }
    });
  }

  function push(line) {
    lines.push(line);
    added.push(line);
  }

  function feed(text) {
    var parts = (partial + text.replace(ANSI, "").replace(/\r/g, "")).split("\n");
    partial = parts.pop();
    for (var i = 0; i < parts.length; i += 1) {
      push(parts[i]);
    }
    if (lines.length > MAX_LINES) {
      lines.splice(0, lines.length - MAX_LINES);
      trimmed = true;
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
    // Following starts at the end, so the first new line keeps the view there.
    jumpToEnd();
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
        push(partial);
        partial = "";
      }
      push("[" + (pre.getAttribute("data-closed") || "closed") + "]");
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

  if (more) {
    more.addEventListener("click", function () {
      jumpToEnd();
      pre.focus();
    });
  }

  // Reaching the end again resumes following and hides the button.
  pre.addEventListener("scroll", function () {
    if (atEnd()) {
      showMore(false);
    }
  });
})();
