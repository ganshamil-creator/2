// Small, dependency-free escaping helpers shared by the AI Hub frontend.
// Loaded as a plain script before the main bundle, so `window.HubSanitize`
// is available everywhere and the same file can be unit-tested in Node.
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.HubSanitize = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function escHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Same escaping is correct for both element text and quoted attributes.
  var escAttr = escHtml;

  function jsString(value) {
    return JSON.stringify(value === null || value === undefined ? "" : String(value))
      .replace(/</g, "\\u003c")
      .replace(/>/g, "\\u003e")
      .replace(/\u2028/g, "\\u2028")
      .replace(/\u2029/g, "\\u2029");
  }

  function safeImageUrl(url) {
    if (!url || typeof url !== "string") return "";
    var value = url.trim();
    if (/^https?:\/\/[^\s"'<>\\]+$/i.test(value)) return value;
    if (/^data:image\/(?:png|jpe?g|gif|webp|bmp);base64,[A-Za-z0-9+/=\s]+$/i.test(value)) return value;
    return "";
  }

  function safeCssColor(color) {
    if (typeof color === "string") {
      var value = color.trim();
      if (/^#(?:[0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i.test(value)) return value;
    }
    return "#6366f1";
  }

  return {
    escHtml: escHtml,
    escAttr: escAttr,
    jsString: jsString,
    safeImageUrl: safeImageUrl,
    safeCssColor: safeCssColor
  };
});
