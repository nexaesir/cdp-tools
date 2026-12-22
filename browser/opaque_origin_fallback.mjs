
(function opaqueOriginFallback() {
  "use strict";
  var result = {
    origin: null,
    opaque_origin: false,
    error_page: false,
    blank_page: false,
    indexedDB_available: false,
    error: null,
    error_name: null,
    recommendation: null,
    can_dump: false,
    diagnosis_stage: "navigation_diagnosed"
  };
  try {
    if (typeof self !== "undefined" && self.location) {
      result.origin = self.location.origin;
      result.opaque_origin = result.origin === "null" ||
        result.origin === undefined;
      result.error_page = String(self.location.url ||
        self.location.href || "").startsWith("chrome-error://");
      result.blank_page = String(self.location.url ||
        self.location.href || "") === "about:blank";
    }
  } catch (e) {
    result.origin = null;
  }
  try {
    result.indexedDB_available =
      typeof self !== "undefined" &&
      self.indexedDB !== undefined &&
      self.indexedDB !== null;
  } catch (err) {
    result.indexedDB_available = false;
    result.error = String(err && err.message ? err.message : err);
    result.error_name = err && err.name ? err.name : "UnknownError";
  }
  if (result.opaque_origin || result.error_page || result.blank_page) {
    result.recommendation =
      "NAVIGATION_FAILED: target origin unreachable (DNS/TCP/TLS blocked " +
      "by sandbox). Use --host-resolver-rules or --proxy-server to route " +
      "through a resolver/proxy, then re-run. IndexedDB dump skipped to " +
      "avoid SecurityError on opaque origin.";
    result.can_dump = false;
  } else if (!result.indexedDB_available) {
    result.recommendation =
      "INDEXEDDB_UNAVAILABLE: origin is reachable but IndexedDB API is " +
      "not exposed (storage disabled or blocked).";
    result.can_dump = false;
  } else {
    result.recommendation =
      "ORIGIN_REACHABLE: proceed with IndexedDB.dump via worker.";
    result.can_dump = true;
  }
  if (typeof self !== "undefined") {
    self.opaqueOriginFallbackResult = result;
  }
  if (typeof exports !== "undefined") {
    exports.opaqueOriginFallbackResult = result;
    exports.default = result;
  }
})();
