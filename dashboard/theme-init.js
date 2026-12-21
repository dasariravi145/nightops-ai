/* Synchronous pre-paint theme initialization without inline script (CSP script-src 'self'). */
(function () {
  var pref = "dark";
  try {
    pref = localStorage.getItem("nightops-color-scheme") || "dark";
  } catch (_e) {
    pref = "dark";
  }
  var meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.content = pref === "system" ? "light dark" : pref;
  }
  if (pref === "light" || pref === "dark") {
    document.documentElement.dataset.theme = pref;
  }
})();
