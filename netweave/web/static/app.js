// NetWeave dashboard enhancements. Every page also works without this file.
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  // Auto submit the assessment picker.
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
  });

  // Busy state on submit so a slow action is visibly in progress.
  document.querySelectorAll("form").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector("button[type=submit][data-busy]");
      if (button) {
        button.setAttribute("aria-busy", "true");
        button.textContent = button.getAttribute("data-busy");
        setTimeout(function () { button.disabled = true; }, 0);
      }
    });
  });

  // Live job updates.
  var watched = document.querySelectorAll("[data-job]");
  if (!watched.length) { return; }
  var TERMINAL = ["succeeded", "partial", "failed", "cancelled", "interrupted"];

  function poll() {
    var pending = 0;
    var requests = Array.prototype.map.call(watched, function (el) {
      if (el.getAttribute("data-done")) { return Promise.resolve(); }
      pending += 1;
      return fetch("/api/v1/jobs/" + encodeURIComponent(el.getAttribute("data-job")), {
        headers: { "Accept": "application/json" },
        credentials: "same-origin"
      }).then(function (r) { return r.ok ? r.json() : null; }).then(function (job) {
        if (!job) { return; }
        var status = el.querySelector("[data-status]");
        if (status) {
          status.textContent = job.status;
          status.className = "pill status-" + job.status;
        }
        var progress = el.querySelector("[data-progress]");
        if (progress && job.progress) { progress.textContent = job.progress; }
        if (TERMINAL.indexOf(job.status) !== -1) {
          el.setAttribute("data-done", "1");
          window.location.reload();
        }
      }).catch(function () { /* the next poll retries */ });
    });
    Promise.all(requests).then(function () {
      if (pending) { setTimeout(poll, 2000); }
    });
  }
  setTimeout(poll, 1500);
})();
