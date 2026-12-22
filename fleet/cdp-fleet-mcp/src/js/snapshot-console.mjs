/**
 * snapshot-console.mjs — Isolated world console message ledger.
 *
 * Captures console messages with level filtering (error, warning, info, debug
 * — each inclusive of more severe levels). Numbered sequentially for
 * correlation. Runs in isolated world to avoid main thread overhead.
 */

// @ts-check

/**
 * @typedef {Object} ConsoleMessageEntry
 * @property {number} number - Sequential message number
 * @property {string} type - Console API type (log, error, warning, info, debug, etc.)
 * @property {'error' | 'warning' | 'info' | 'debug'} level - Normalized level for filtering
 * @property {string} text - Message text
 * @property {{url: string, line: number, column: number} | null} location - Source location
 * @property {number} timestamp - Capture timestamp
 */

/**
 * @typedef {Object} ConsoleLedger
 * @property {ConsoleMessageEntry[]} messages
 * @property {number} nextNumber
 * @property {'error' | 'warning' | 'info' | 'debug'} minLevel - Minimum level to capture (inclusive)
 * @property {boolean} enabled
 */

const levelOrder = { error: 0, warning: 1, info: 2, debug: 3 };

const consoleLedger = {
  messages: [],
  nextNumber: 1,
  minLevel: 'debug',
  enabled: false,
};

/**
 * Initialize the console ledger.
 * @param {'error' | 'warning' | 'info' | 'debug'} minLevel
 */
function initConsoleLedger(minLevel = 'info') {
  consoleLedger.messages = [];
  consoleLedger.nextNumber = 1;
  consoleLedger.minLevel = minLevel;
  consoleLedger.enabled = true;
}

/**
 * Handle Console.messageAdded event.
 * @param {Object} event - CDP Console.messageAdded event
 */
function onMessageAdded(event) {
  if (!consoleLedger.enabled) return;

  const message = event.message;
  if (!message) return;

  const level = /** @type {'error' | 'warning' | 'info' | 'debug'} */ (message.level ?? 'info');
  const levelValue = levelOrder[level] ?? 2;
  const minLevelValue = levelOrder[consoleLedger.minLevel] ?? 2;

  // Inclusive filtering: error < warning < info < debug
  // So if minLevel is 'warning', we capture error and warning
  if (levelValue > minLevelValue) return;

  const entry = {
    number: consoleLedger.nextNumber++,
    type: message.type ?? 'log',
    level,
    text: message.text ?? '',
    location: message.url
      ? { url: message.url, line: message.line ?? 0, column: message.column ?? 0 }
      : null,
    timestamp: Date.now(),
  };

  consoleLedger.messages.push(entry);
}

/**
 * Get the current ledger state.
 * @returns {ConsoleLedger}
 */
function getLedgerState() {
  return {
    messages: consoleLedger.messages,
    nextNumber: consoleLedger.nextNumber,
    minLevel: consoleLedger.minLevel,
    enabled: consoleLedger.enabled,
  };
}

/**
 * Stop the console ledger.
 */
function stopConsoleLedger() {
  consoleLedger.enabled = false;
}

/**
 * Get messages by level.
 * @param {'error' | 'warning' | 'info' | 'debug'} level
 * @returns {ConsoleMessageEntry[]}
 */
function getMessagesByLevel(level) {
  return consoleLedger.messages.filter(m => m.level === level);
}

/**
 * Get messages containing text (case-insensitive).
 * @param {string} text
 * @returns {ConsoleMessageEntry[]}
 */
function findMessagesByText(text) {
  const lower = text.toLowerCase();
  return consoleLedger.messages.filter(m => m.text.toLowerCase().includes(lower));
}

/**
 * Clear the ledger (keep settings).
 */
function clearLedger() {
  consoleLedger.messages = [];
  consoleLedger.nextNumber = 1;
}

// Export for host
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    initConsoleLedger,
    onMessageAdded,
    getLedgerState,
    stopConsoleLedger,
    getMessagesByLevel,
    findMessagesByText,
    clearLedger,
  };
}