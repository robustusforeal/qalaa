// Qalaa sidebar. Plain script, no library. The menu works without it; this only adds the
// button that collapses it to icons and remembers the choice in this browser.
(function () {
  "use strict";
  var KEY = "qalaa.side";
  var root = document.documentElement;
  try {
    if (localStorage.getItem(KEY) === "min") {
      root.setAttribute("data-side", "min");
    }
  } catch (e) {
    // storage blocked: the menu simply starts expanded
  }
  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("side-toggle");
    if (!button) {
      return;
    }
    function sync() {
      var min = root.getAttribute("data-side") === "min";
      button.setAttribute("aria-expanded", min ? "false" : "true");
    }
    button.hidden = false;
    sync();
    button.addEventListener("click", function () {
      var min = root.getAttribute("data-side") === "min";
      if (min) {
        root.removeAttribute("data-side");
      } else {
        root.setAttribute("data-side", "min");
      }
      try {
        localStorage.setItem(KEY, min ? "full" : "min");
      } catch (e) {
        // not remembered, still works for this page
      }
      sync();
    });
  });
})();
