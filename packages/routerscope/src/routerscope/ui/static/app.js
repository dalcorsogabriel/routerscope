// routerscope UI: small enhancements. Everything works without this file.
(function () {
  "use strict";

  // "/" focuses the search box (unless typing somewhere else).
  document.addEventListener("keydown", function (event) {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    var target = event.target;
    var tag = target && target.tagName ? target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select" || (target && target.isContentEditable)) {
      return;
    }
    var box = document.getElementById("q");
    if (box) {
      event.preventDefault();
      box.focus();
      box.select();
    }
  });

  // #L12 or #L12-L15 highlights those lines of a snapshot (#L12 also works with CSS alone).
  function highlightRange() {
    var rows = document.querySelectorAll("#code tr.hl");
    for (var i = 0; i < rows.length; i++) {
      rows[i].classList.remove("hl");
    }
    var match = /^#L(\d+)(?:-L?(\d+))?$/.exec(window.location.hash);
    if (!match) {
      return;
    }
    var first = parseInt(match[1], 10);
    var last = match[2] ? parseInt(match[2], 10) : first;
    if (last < first) {
      var swap = first;
      first = last;
      last = swap;
    }
    if (last - first > 5000) {
      return;
    }
    var scrolled = false;
    for (var n = first; n <= last; n++) {
      var row = document.getElementById("L" + n);
      if (row) {
        row.classList.add("hl");
        if (!scrolled) {
          row.scrollIntoView({ block: "center" });
          scrolled = true;
        }
      }
    }
  }
  window.addEventListener("hashchange", highlightRange);
  document.addEventListener("DOMContentLoaded", highlightRange);

  // Shift-click a line number to extend the selection into a range.
  document.addEventListener("click", function (event) {
    var link = event.target && event.target.closest ? event.target.closest("#code td.ln a") : null;
    if (!link || !event.shiftKey) {
      return;
    }
    var start = /^#L(\d+)/.exec(window.location.hash);
    var end = /^#L(\d+)$/.exec(link.getAttribute("href") || "");
    if (start && end) {
      event.preventDefault();
      window.location.hash = "L" + start[1] + "-L" + end[1];
    }
  });
})();
