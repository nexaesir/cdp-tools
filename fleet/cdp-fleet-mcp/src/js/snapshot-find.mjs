/**
 * snapshot-find.mjs — Isolated world script for finding elements in snapshot.
 *
 * Receives snapshot nodes (with backendDOMNodeId, role, name) from the host
 * and performs case-insensitive substring or regex matching with ancestor
 * path context. Runs in isolated world (t78 pattern) so the main thread
 * never walks up to 19000 nodes (t84 worker-side pattern).
 *
 * The host passes the snapshot data as arguments to this script.
 */

// @ts-check

/**
 * @typedef {Object} SnapshotNode
 * @property {number} backendDOMNodeId
 * @property {string} role
 * @property {string} name
 * @property {string} selector - Stable selector from snapshot-capture
 */

/**
 * @typedef {Object} FindOptions
 * @property {string} [text] - Case-insensitive substring to match
 * @property {string} [regex] - Slash-delimited regex with flags (e.g., '/button/i')
 * @property {number} maxMatches - Maximum matches to return
 */

/**
 * @typedef {Object} FindResult
 * @property {SnapshotNode} node
 * @property {{role: string, name: string}[]} ancestorPath
 */

/**
 * Match a node against text or regex.
 * @param {SnapshotNode} node
 * @param {FindOptions} options
 * @returns {boolean}
 */
function matchesNode(node, options) {
  const haystack = `${node.role} ${node.name}`.toLowerCase();

  if (options.regex) {
    const match = options.regex.match(/^\/(.+)\/([gimuy]*)$/);
    if (match) {
      const regex = new RegExp(match[1], match[2] || 'i');
      return regex.test(haystack);
    }
    return false;
  }

  if (options.text) {
    return haystack.includes(options.text.toLowerCase());
  }

  return false;
}

/**
 * Main find function.
 * @param {SnapshotNode[]} nodes
 * @param {FindOptions} options
 * @returns {FindResult[]}
 */
function findInSnapshot(nodes, options) {
  const results = [];

  for (const node of nodes) {
    if (results.length >= options.maxMatches) break;
    if (matchesNode(node, options)) {
      // Ancestor path would be computed by snapshot-capture and passed in
      // For now we return the node with empty ancestor path
      results.push({
        node,
        ancestorPath: node.ancestorPath ?? [],
      });
    }
  }

  return results;
}

// This script is designed to be called with arguments:
// findInSnapshot(nodes, { text, regex, maxMatches })
// The host injects the nodes and options and evaluates this script.

// Export for host consumption
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { findInSnapshot, matchesNode };
}

// When run directly in isolated world, the host will call the function
// with the snapshot data passed as arguments.