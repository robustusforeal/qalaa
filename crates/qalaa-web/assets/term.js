// Qalaa container terminal. Plain script, no library: it shows what the shell prints in
// a <pre> and sends the keys you press. It understands the control codes a shell prompt
// needs (carriage return, backspace, erase, cursor moves) and drops colours and the rest.
// It is not a full terminal: programs that redraw the whole screen (vim, top) will not
// look right. Text is always written with textContent, never as HTML.
(function () {
  "use strict";
  var pre = document.getElementById("term");
  if (!pre) {
    return;
  }

  var MAX_LINES = 3000;
  var lines = [""];
  var row = 0;
  var col = 0;
  var mode = 0; // 0 text, 1 after ESC, 2 inside CSI, 3 inside OSC
  var csi = "";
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

  function put(ch) {
    var line = lines[row];
    if (col > line.length) {
      line += new Array(col - line.length + 1).join(" ");
    }
    lines[row] = line.slice(0, col) + ch + line.slice(col + 1);
    col += 1;
  }

  function down() {
    row += 1;
    while (row >= lines.length) {
      lines.push("");
    }
    if (lines.length > MAX_LINES) {
      lines.splice(0, lines.length - MAX_LINES);
      row = lines.length - 1;
    }
  }

  function params() {
    return csi
      .replace(/^[?>]/, "")
      .split(";")
      .map(function (p) {
        return p === "" ? 0 : parseInt(p, 10) || 0;
      });
  }

  function runCsi(final) {
    var p = params();
    var n = p[0] || 1;
    switch (final) {
      case "A":
        row = Math.max(0, row - n);
        break;
      case "B":
        row = Math.min(lines.length - 1, row + n);
        break;
      case "C":
        col += n;
        break;
      case "D":
        col = Math.max(0, col - n);
        break;
      case "G":
        col = Math.max(0, (p[0] || 1) - 1);
        break;
      case "H":
      case "f":
        row = Math.min(lines.length - 1, Math.max(0, (p[0] || 1) - 1));
        col = Math.max(0, (p[1] || 1) - 1);
        break;
      case "J":
        if (p[0] === 2 || p[0] === 3) {
          lines = [""];
          row = 0;
          col = 0;
        }
        break;
      case "K":
        if (p[0] === 1) {
          lines[row] = new Array(col + 1).join(" ") + lines[row].slice(col);
        } else if (p[0] === 2) {
          lines[row] = "";
        } else {
          lines[row] = lines[row].slice(0, col);
        }
        break;
      case "P":
        lines[row] = lines[row].slice(0, col) + lines[row].slice(col + n);
        break;
      default:
        break; // colours, modes, titles: ignored
    }
  }

  function feed(text) {
    for (var i = 0; i < text.length; i += 1) {
      var ch = text.charAt(i);
      var code = text.charCodeAt(i);
      if (mode === 1) {
        if (ch === "[") {
          mode = 2;
          csi = "";
        } else if (ch === "]") {
          mode = 3;
        } else {
          mode = 0;
        }
      } else if (mode === 2) {
        if (code >= 0x40 && code <= 0x7e) {
          runCsi(ch);
          mode = 0;
        } else {
          csi += ch;
        }
      } else if (mode === 3) {
        if (code === 7) {
          mode = 0;
        } else if (code === 0x1b) {
          mode = 1; // the ESC of the string terminator
        }
      } else if (code === 0x1b) {
        mode = 1;
      } else if (ch === "\r") {
        col = 0;
      } else if (ch === "\n") {
        down();
      } else if (code === 8) {
        col = Math.max(0, col - 1);
      } else if (code === 9) {
        col += 8 - (col % 8);
      } else if (code >= 32 && code !== 127) {
        put(ch);
      }
    }
    schedule();
  }

  function note(text) {
    feed("\r\n[" + text + "]\r\n");
  }

  // ---- replay ---------------------------------------------------------------

  function replay(url) {
    window
      .fetch(url, { credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) {
          throw new Error("status " + r.status);
        }
        return r.text();
      })
      .then(function (text) {
        var events = [];
        text
          .split("\n")
          .slice(1)
          .forEach(function (l) {
            if (!l) {
              return;
            }
            try {
              var e = JSON.parse(l);
              if (e[1] === "o") {
                events.push(e);
              }
            } catch (err) {
              // a damaged line is skipped
            }
          });
        var prev = 0;
        (function next(i) {
          if (i >= events.length) {
            note(pre.getAttribute("data-closed") || "end");
            return;
          }
          var gap = Math.min(Math.max((events[i][0] - prev) * 1000, 0), 800);
          prev = events[i][0];
          window.setTimeout(function () {
            feed(events[i][2]);
            next(i + 1);
          }, gap);
        })(0);
      })
      .catch(function () {
        note(pre.getAttribute("data-failed") || "failed");
      });
  }

  // ---- live session ---------------------------------------------------------

  var KEYS = {
    Enter: "\r",
    Backspace: "\x7f",
    Tab: "\t",
    Escape: "\x1b",
    ArrowUp: "\x1b[A",
    ArrowDown: "\x1b[B",
    ArrowRight: "\x1b[C",
    ArrowLeft: "\x1b[D",
    Home: "\x1b[H",
    End: "\x1b[F",
    Delete: "\x1b[3~",
  };

  function live(path, csrf) {
    var scheme = window.location.protocol === "https:" ? "wss://" : "ws://";
    // The token goes in the first message, not the URL, so proxy access logs never keep it.
    var url = scheme + window.location.host + path + "?cols=100&rows=30";
    var ws = new window.WebSocket(url);
    ws.binaryType = "arraybuffer";
    var decoder = new window.TextDecoder("utf-8");
    var encoder = new window.TextEncoder();
    var open = false;
    var input = document.getElementById("term-input");
    var touch = window.matchMedia("(pointer: coarse)").matches;

    function send(text) {
      if (open && ws.readyState === window.WebSocket.OPEN) {
        ws.send(encoder.encode(text));
      }
    }

    ws.onopen = function () {
      ws.send(csrf);
      open = true;
      (touch ? input : pre).focus();
    };
    ws.onmessage = function (ev) {
      if (typeof ev.data === "string") {
        return;
      }
      feed(decoder.decode(new Uint8Array(ev.data), { stream: true }));
    };
    ws.onclose = function () {
      open = false;
      document.getElementById("term-line").hidden = true;
      note(pre.getAttribute("data-closed") || "closed");
    };

    pre.addEventListener("keydown", function (e) {
      if (e.metaKey) {
        return;
      }
      // Tab and Escape belong to the shell, so Ctrl+M is the keyboard way out.
      if (e.ctrlKey && !e.altKey && (e.code === "KeyM" || e.key.toLowerCase() === "m")) {
        e.preventDefault();
        document.getElementById("term-help").focus();
        return;
      }
      var out = null;
      if (e.ctrlKey && !e.altKey && e.key.length === 1) {
        var k = e.key.toLowerCase();
        if (k === "c" && String(window.getSelection()) !== "") {
          return; // let the browser copy the selected text
        }
        if (k >= "a" && k <= "z") {
          out = String.fromCharCode(k.charCodeAt(0) - 96);
        }
      } else if (Object.prototype.hasOwnProperty.call(KEYS, e.key)) {
        out = KEYS[e.key];
      } else if (e.key.length === 1 && !e.ctrlKey) {
        out = e.key;
      }
      if (out !== null) {
        e.preventDefault();
        send(out);
      }
    });
    pre.addEventListener("paste", function (e) {
      var data = e.clipboardData ? e.clipboardData.getData("text") : "";
      if (data) {
        e.preventDefault();
        send(data.replace(/\r?\n/g, "\r"));
      }
    });
    // A <pre> cannot open an on-screen keyboard, so touch devices type into a line below it.
    pre.addEventListener("click", function () {
      (touch ? input : pre).focus();
    });
    var form = document.getElementById("term-line");
    // No name on the input: a submit without this script would put nothing in the URL.
    form.hidden = false;
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      send(input.value + "\r");
      input.value = "";
      input.focus();
    });
  }

  var castUrl = pre.getAttribute("data-cast");
  var wsPath = pre.getAttribute("data-ws");
  if (castUrl) {
    replay(castUrl);
  } else if (wsPath) {
    live(wsPath, pre.getAttribute("data-csrf") || "");
  }
})();
