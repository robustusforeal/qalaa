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
    // The combobox roles are added here, so the form without this script stays a plain input.
    box.setAttribute("role", "combobox");
    box.setAttribute("aria-controls", "q-list");
    box.setAttribute("aria-expanded", "false");
    box.setAttribute("aria-autocomplete", "list");
    // A polite live region says how many results there are.
    var status = document.createElement("div");
    status.className = "sr";
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    status.setAttribute("aria-atomic", "true");
    box.parentNode.appendChild(status);
    var timer = null;
    var seq = 0;
    var active = -1;

    function rows() {
      return list.querySelectorAll("a");
    }
    function close() {
      // Any answer still in flight is stale once the list is closed.
      seq++;
      list.hidden = true;
      list.textContent = "";
      active = -1;
      box.setAttribute("aria-expanded", "false");
      box.removeAttribute("aria-activedescendant");
      status.textContent = "";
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
      box.setAttribute("aria-activedescendant", r[active].id);
      r[active].scrollIntoView({ block: "nearest" });
    }
    function safe(href) {
      return typeof href === "string" && href.charAt(0) === "/" && href.charAt(1) !== "/";
    }
    // The label as text with the matched part in <mark>, built with DOM calls only.
    function marked(text, q) {
      var span = document.createElement("span");
      span.className = "qn";
      var at = q ? text.toLowerCase().indexOf(q.toLowerCase()) : -1;
      if (at < 0 || text.toLowerCase().length !== text.length) {
        span.textContent = text;
        return span;
      }
      var m = document.createElement("mark");
      m.textContent = text.slice(at, at + q.length);
      span.appendChild(document.createTextNode(text.slice(0, at)));
      span.appendChild(m);
      span.appendChild(document.createTextNode(text.slice(at + q.length)));
      return span;
    }
    function show(items, q) {
      list.textContent = "";
      active = -1;
      box.removeAttribute("aria-activedescendant");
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
        a.id = "q-opt-" + i;
        a.href = it.href;
        a.appendChild(marked(it.label, q));
        if (it.detail) {
          var d = document.createElement("span");
          d.className = "muted qd";
          d.textContent = it.detail;
          a.appendChild(d);
        }
        li.appendChild(a);
        list.appendChild(li);
      }
      if (list.children.length === 0) {
        // The same sentence the results page uses, handed over by the page.
        var e = document.createElement("li");
        e.className = "qe";
        e.setAttribute("role", "presentation");
        e.textContent = box.getAttribute("data-empty") || "";
        list.appendChild(e);
      }
      list.hidden = false;
      box.setAttribute("aria-expanded", "true");
      var n = rows().length;
      var tpl = box.getAttribute(n === 1 ? "data-count-one" : "data-count") || "";
      status.textContent = n ? tpl.replace("{n}", String(n)) : box.getAttribute("data-empty") || "";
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
          return r.ok ? r.json() : null;
        })
        .then(function (items) {
          if (mine !== seq) {
            return;
          }
          // A refused or failed answer says nothing: drop the old rows, do not say "nothing found".
          if (Array.isArray(items)) {
            show(items, q);
          } else {
            close();
          }
        })
        .catch(function () {
          // the form still works without the live list
          if (mine === seq) {
            close();
          }
        });
    }

    box.addEventListener("input", function () {
      clearTimeout(timer);
      seq++;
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
