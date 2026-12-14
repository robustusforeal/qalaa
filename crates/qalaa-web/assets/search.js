// Qalaa quick search. Plain script, no library. The search box is a normal form that works
// without this file; this adds Ctrl+K, a live list and the arrow keys. Results are put on
// the page with textContent only, never as markup.
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    var box = document.getElementById("q-box");
    if (!box) {
      return;
    }
    var list = document.createElement("ul");
    list.id = "q-list";
    list.setAttribute("role", "listbox");
    list.hidden = true;
    box.parentNode.appendChild(list);
    var timer = null;
    var seq = 0;
    var active = -1;

    function rows() {
      return list.querySelectorAll("a");
    }
    function close() {
      list.hidden = true;
      active = -1;
    }
    function mark(i) {
      var r = rows();
      if (!r.length) {
        return;
      }
      active = (i + r.length) % r.length;
      for (var k = 0; k < r.length; k++) {
        r[k].setAttribute("aria-selected", k === active ? "true" : "false");
      }
      r[active].scrollIntoView({ block: "nearest" });
    }
    function safe(href) {
      return typeof href === "string" && href.charAt(0) === "/" && href.charAt(1) !== "/";
    }
    function show(items) {
      list.textContent = "";
      active = -1;
      var group = null;
      for (var i = 0; i < items.length; i++) {
        var it = items[i];
        if (!safe(it.href)) {
          continue;
        }
        if (it.group !== group) {
          group = it.group;
          var h = document.createElement("li");
          h.className = "qh";
          h.setAttribute("role", "presentation");
          h.textContent = group;
          list.appendChild(h);
        }
        var li = document.createElement("li");
        li.setAttribute("role", "presentation");
        var a = document.createElement("a");
        a.setAttribute("role", "option");
        a.href = it.href;
        a.textContent = it.label;
        if (it.detail) {
          var d = document.createElement("span");
          d.className = "muted";
          d.textContent = " " + it.detail;
          a.appendChild(d);
        }
        li.appendChild(a);
        list.appendChild(li);
      }
      list.hidden = list.children.length === 0;
    }
    function fetchNow() {
      var q = box.value.trim();
      if (!q) {
        close();
        return;
      }
      var mine = ++seq;
      fetch("/search.json?q=" + encodeURIComponent(q.slice(0, 64)), {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      })
        .then(function (r) {
          return r.ok ? r.json() : [];
        })
        .then(function (items) {
          if (mine === seq && Array.isArray(items)) {
            show(items);
          }
        })
        .catch(function () {
          // the form still works without the live list
        });
    }

    box.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(fetchNow, 180);
    });
    box.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        mark(active + 1);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        mark(active - 1);
      } else if (e.key === "Enter") {
        var r = rows();
        if (active >= 0 && r[active]) {
          e.preventDefault();
          window.location.href = r[active].getAttribute("href");
        }
      } else if (e.key === "Escape") {
        close();
        box.blur();
      }
    });
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        box.focus();
        box.select();
      }
    });
    document.addEventListener("click", function (e) {
      if (!box.parentNode.contains(e.target)) {
        close();
      }
    });
  });
})();
