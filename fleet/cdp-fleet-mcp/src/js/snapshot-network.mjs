/**
 * snapshot-network.mjs — Isolated world network request ledger.
 *
 * Numbers network requests sequentially and captures request/response
 * metadata. Response bodies fetched on-demand via Network.getResponseBody.
 * Runs in isolated world to avoid main thread overhead; host manages
 * the ledger state and Redis persistence.
 */

// @ts-check

/**
 * @typedef {Object} NetworkRequestEntry
 * @property {number} number - Sequential request number (1-based)
 * @property {string} requestId - CDP requestId
 * @property {string} method - HTTP method
 * @property {string} url - Request URL
 * @property {Record<string, string>} headers - Request headers
 * @property {string | null} body - Request body (if captured)
 * @property {number | null} status - Response status
 * @property {Record<string, string> | null} responseHeaders - Response headers
 * @property {string | null} responseBody - Response body (on-demand)
 * @property {number} timestamp - requestWillBeSent timestamp
 * @property {string} frameId - Originating frame ID
 * @property {string} resourceType - Resource type
 */

/**
 * @typedef {Object} NetworkLedger
 * @property {NetworkRequestEntry[]} requests
 * @property {number} nextNumber
 * @property {boolean} enabled
 */

// Network ledger state (maintained by host, this script just provides helpers)
const networkLedger = {
  requests: [],
  nextNumber: 1,
  enabled: false,
  /** @type {Map<string, NetworkRequestEntry>} */
  byRequestId: new Map(),
};

/**
 * Initialize the network ledger.
 * Called by host after Network.enable.
 */
function initNetworkLedger() {
  networkLedger.requests = [];
  networkLedger.nextNumber = 1;
  networkLedger.enabled = true;
  networkLedger.byRequestId.clear();
}

/**
 * Handle requestWillBeSent event.
 * @param {Object} event - CDP Network.requestWillBeSent event
 */
function onRequestWillBeSent(event) {
  if (!networkLedger.enabled) return;

  const entry = {
    number: networkLedger.nextNumber++,
    requestId: event.requestId,
    method: event.request?.method ?? 'UNKNOWN',
    url: event.request?.url ?? '',
    headers: event.request?.headers ?? {},
    body: event.request?.postData ?? null,
    status: null,
    responseHeaders: null,
    responseBody: null,
    timestamp: Date.now(), // event.timestamp is in seconds since epoch
    frameId: event.frameId ?? '',
    resourceType: event.type ?? 'unknown',
  };

  networkLedger.requests.push(entry);
  networkLedger.byRequestId.set(event.requestId, entry);
}

/**
 * Handle responseReceived event.
 * @param {Object} event - CDP Network.responseReceived event
 */
function onResponseReceived(event) {
  if (!networkLedger.enabled) return;

  const entry = networkLedger.byRequestId.get(event.requestId);
  if (entry) {
    entry.status = event.response?.status ?? null;
    entry.responseHeaders = event.response?.headers ?? null;
  }
}

/**
 * Get response body for a request (on-demand).
 * This is called by the host via Runtime.evaluate.
 * @param {string} requestId
 * @returns {Promise<string | null>}
 */
async function getResponseBody(requestId) {
  // This would be called via the host's CDP session, not in the isolated world
  // The isolated world just provides the requestId to the host
  return null;
}

/**
 * Get the current ledger state.
 * @returns {NetworkLedger}
 */
function getLedgerState() {
  return {
    requests: networkLedger.requests,
    nextNumber: networkLedger.nextNumber,
    enabled: networkLedger.enabled,
  };
}

/**
 * Stop the network ledger.
 */
function stopNetworkLedger() {
  networkLedger.enabled = false;
}

/**
 * Find a request by number.
 * @param {number} number
 * @returns {NetworkRequestEntry | undefined}
 */
function getRequestByNumber(number) {
  return networkLedger.requests.find(r => r.number === number);
}

/**
 * Find requests by URL pattern.
 * @param {string} pattern - Glob or substring pattern
 * @returns {NetworkRequestEntry[]}
 */
function findRequestsByUrl(pattern) {
  const regex = new RegExp(pattern.replace(/\*/g, '.*').replace(/\?/g, '.'), 'i');
  return networkLedger.requests.filter(r => regex.test(r.url));
}

// Export functions for host to call via Runtime.evaluate
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    initNetworkLedger,
    onRequestWillBeSent,
    onResponseReceived,
    getResponseBody,
    getLedgerState,
    stopNetworkLedger,
    getRequestByNumber,
    findRequestsByUrl,
  };
}