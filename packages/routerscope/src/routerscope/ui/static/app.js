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

  // Import page: htmx does not swap 4xx/5xx answers by default; the import endpoints answer a
  // refusal (403, 413...) with a small fragment that explains it, so show that.
  document.addEventListener("htmx:beforeSwap", function (event) {
    var info = event.detail && event.detail.pathInfo;
    if (info && /^\/import(\/|$)/.test(info.requestPath || "") && event.detail.xhr.status >= 400) {
      event.detail.shouldSwap = true;
      event.detail.isError = false;
    }
  });
  // A request that never got an answer (connection reset by a refused big upload...).
  document.addEventListener("htmx:sendError", function (event) {
    var info = event.detail && event.detail.pathInfo;
    var out = document.getElementById("import-result");
    if (out && info && /^\/import(\/|$)/.test(info.requestPath || "")) {
      out.textContent = "The upload did not go through (the server closed the connection). " +
        "It may be too large: use fewer or smaller files, or the command line.";
    }
  });

  // Import page: pick files or a folder, or drop them on the zone; both submit the form.
  function collectDropped(transfer) {
    // Folders are walked with the (non-standard but universal) entry API, keeping their paths.
    var entries = [];
    var items = transfer.items || [];
    for (var i = 0; i < items.length; i++) {
      var entry = items[i].webkitGetAsEntry ? items[i].webkitGetAsEntry() : null;
      if (entry) {
        entries.push(entry);
      }
    }
    if (!entries.length) {
      return Promise.resolve(Array.prototype.slice.call(transfer.files || []));
    }
    function readAll(reader) {
      return new Promise(function (resolve, reject) {
        var all = [];
        (function next() {
          reader.readEntries(function (batch) {
            if (!batch.length) {
              resolve(all);
            } else {
              all = all.concat(Array.prototype.slice.call(batch));
              next();
            }
          }, reject);
        })();
      });
    }
    function walk(entry) {
      if (entry.isFile) {
        return new Promise(function (resolve) {
          entry.file(function (file) {
            var path = (entry.fullPath || file.name).replace(/^\/+/, "");
            resolve([path === file.name ? file : new File([file], path, { type: file.type })]);
          }, function () { resolve([]); });
        });
      }
      return readAll(entry.createReader()).then(function (children) {
        return Promise.all(children.map(walk)).then(function (lists) {
          return [].concat.apply([], lists);
        });
      }, function () { return []; });
    }
    return Promise.all(entries.map(walk)).then(function (lists) {
      return [].concat.apply([], lists);
    });
  }

  var form = document.getElementById("files-form");
  var zone = document.getElementById("dropzone");
  if (form && zone) {
    var pickers = form.querySelectorAll('input[type="file"]');
    for (var p = 0; p < pickers.length; p++) {
      pickers[p].addEventListener("change", function () {
        if (this.files && this.files.length) {
          form.requestSubmit();
        }
      });
    }
    zone.addEventListener("dragover", function (event) {
      event.preventDefault();
      zone.classList.add("over");
    });
    zone.addEventListener("dragleave", function () {
      zone.classList.remove("over");
    });
    zone.addEventListener("drop", function (event) {
      event.preventDefault();
      zone.classList.remove("over");
      collectDropped(event.dataTransfer).then(function (files) {
        if (!files.length) {
          return;
        }
        var transfer = new DataTransfer();
        files.forEach(function (file) { transfer.items.add(file); });
        var input = document.getElementById("pick-files");
        input.files = transfer.files;
        form.requestSubmit();
      });
    });
    // so that choosing the same files again works
    form.addEventListener("htmx:afterRequest", function () {
      form.reset();
    });
  }
})();
