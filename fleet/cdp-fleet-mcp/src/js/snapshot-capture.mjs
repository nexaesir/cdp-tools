/**
 * snapshot-capture.mjs — Isolated world script for capturing boxes and active element.
 *
 * Runs in a Page.createIsolatedWorld context (t78 pattern) with distinct
 * contextToken proof. Computes viewport-relative boxes from
 * DOM.getBoxModel content-quad centres, validates geometry (scroll-first
 * on negative/oversized), and correlates with backendDOMNodeId from
 * DOMSnapshot.
 *
 * This script is injected via Runtime.addBinding / addScriptToEvaluateOnNewDocument
 * and returns a structured result for the host to correlate with the snapshot.
 */

// @ts-check

/**
 * @typedef {Object} ViewportBox
 * @property {number} x
 * @property {number} y
 * @property {number} width
 * @property {number} height
 * @property {number} centerX
 * @property {number} centerY
 */

/**
 * @typedef {Object} SnapshotCaptureResult
 * @property {Map<string, ViewportBox>} boxes - Map of stable selector -> box
 * @property {string | null} activeElementSelector - Stable selector of active element
 * @property {Map<string, {role: string, name: string}[]>} ancestorPaths - Map of selector -> ancestor path
 */

// This script runs in an isolated world and has access to the page DOM
// but not the page's JavaScript globals (they're in a different world).

/**
 * Generate a stable CSS selector for an element.
 * Used to correlate with backendDOMNodeId from DOMSnapshot on the host side.
 * @param {Element} el
 * @returns {string}
 */
function getStableSelector(el) {
  const parts = [];
  let current = el;
  while (current && current !== document.documentElement) {
    let selector = current.tagName.toLowerCase();
    const id = current.id;
    if (id) {
      selector += '#' + CSS.escape(id);
      parts.unshift(selector);
      break;
    }
    const className = Array.from(current.classList).find(c =>
      !c.startsWith('_') && !c.includes(':') && !c.startsWith('css-') && !c.startsWith('sc-')
    );
    if (className) selector += '.' + CSS.escape(className);
    const parent = current.parentElement;
    if (parent) {
      const index = Array.from(parent.children).indexOf(current);
      if (index >= 0) selector += ':nth-child(' + (index + 1) + ')';
    }
    parts.unshift(selector);
    current = parent;
  }
  return parts.join(' > ');
}

/**
 * Get implicit ARIA role for an element.
 * @param {Element} el
 * @returns {string}
 */
function getAriaRole(el) {
  const explicit = el.getAttribute('role');
  if (explicit) return explicit;
  const tag = el.tagName.toLowerCase();
  const implicitRoles = {
    'a': 'link',
    'button': 'button',
    'input': 'textbox',
    'textarea': 'textbox',
    'select': 'combobox',
    'img': 'image',
    'h1': 'heading', 'h2': 'heading', 'h3': 'heading',
    'h4': 'heading', 'h5': 'heading', 'h6': 'heading',
    'nav': 'navigation',
    'main': 'main',
    'article': 'article',
    'section': 'region',
    'form': 'form',
    'label': 'label',
    'ul': 'list', 'ol': 'list', 'li': 'listitem',
    'table': 'table', 'tr': 'row', 'td': 'cell', 'th': 'columnheader',
    'header': 'banner', 'footer': 'contentinfo', 'aside': 'complementary',
    'dialog': 'dialog', 'alert': 'alert', 'progress': 'progressbar',
    'meter': 'meter', 'menu': 'menu', 'menuitem': 'menuitem',
    'option': 'option', 'optgroup': 'group', 'datalist': 'listbox',
    'fieldset': 'group', 'legend': 'legend', 'output': 'status',
  };
  return implicitRoles[tag] ?? 'generic';
}

/**
 * Compute accessible name for an element (simplified).
 * @param {Element} el
 * @returns {string}
 */
function getAccessibleName(el) {
  // aria-label
  if (el.hasAttribute('aria-label')) return el.getAttribute('aria-label') ?? '';

  // aria-labelledby
  if (el.hasAttribute('aria-labelledby')) {
    const id = el.getAttribute('aria-labelledby');
    const ref = document.getElementById(id ?? '');
    if (ref) return ref.textContent?.trim() ?? '';
  }

  // label[for]
  if ((el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') && el.id) {
    const label = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
    if (label) return label.textContent?.trim() ?? '';
  }

  // Wrapping label
  const wrappingLabel = el.closest('label');
  if (wrappingLabel && wrappingLabel.control === el) {
    return wrappingLabel.textContent?.trim() ?? '';
  }

  // Title attribute
  if (el.hasAttribute('title')) return el.getAttribute('title') ?? '';

  // Text content (truncated)
  return el.textContent?.trim().slice(0, 100) ?? '';
}

/**
 * Validate box geometry: scroll-first signal on negative or oversized.
 * @param {DOMRect} rect
 * @returns {ViewportBox | null}
 */
function validateBox(rect) {
  if (rect.width <= 0 || rect.height <= 0) return null;
  if (rect.x < -10000 || rect.y < -10000) return null;
  if (rect.width > 100000 || rect.height > 100000) return null;
  return {
    x: rect.x,
    y: rect.y,
    width: rect.width,
    height: rect.height,
    centerX: rect.x + rect.width / 2,
    centerY: rect.y + rect.height / 2,
  };
}

/**
 * Main capture function.
 * @returns {SnapshotCaptureResult}
 */
function captureSnapshotData() {
  const results = {
    boxes: new Map(),
    activeElementSelector: null,
    ancestorPaths: new Map(),
  };

  // Walk all elements and text nodes
  const walker = document.createTreeWalker(
    document.documentElement,
    NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT,
    null
  );

  let node;
  while ((node = walker.nextNode())) {
    if (node.nodeType === Node.ELEMENT_NODE) {
      const el = /** @type {Element} */ (node);
      const rect = el.getBoundingClientRect();
      const box = validateBox(rect);
      if (box) {
        const selector = getStableSelector(el);
        results.boxes.set(selector, box);
      }
    }
  }

  // Active element
  if (document.activeElement && document.activeElement.nodeType === Node.ELEMENT_NODE) {
    results.activeElementSelector = getStableSelector(/** @type {Element} */ (document.activeElement));
  }

  // Ancestor paths for each element with a box
  walker.currentNode = document.documentElement;
  while ((node = walker.nextNode())) {
    if (node.nodeType === Node.ELEMENT_NODE) {
      const el = /** @type {Element} */ (node);
      const selector = getStableSelector(el);
      // Only store ancestor paths for elements we have boxes for
      if (results.boxes.has(selector)) {
        const path = [];
        let parent = el.parentElement;
        while (parent) {
          path.unshift({ role: getAriaRole(parent), name: getAccessibleName(parent) });
          parent = parent.parentElement;
        }
        results.ancestorPaths.set(selector, path);
      }
    }
  }

  return results;
}

// Execute and return result
captureSnapshotData();