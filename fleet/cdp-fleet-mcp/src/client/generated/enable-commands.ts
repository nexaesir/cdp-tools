/**
 * CDP Protocol Bindings — GENERATED, DO NOT EDIT MANUALLY
 *
 * Generated at: 2026-12-16T08:40:57.890Z
 * Generator: scripts/gen-protocol.cjs
 * Source protocols:
 *   browser_protocol.json (SHA-256: 0cc11564e9257c06613cc082a8ef3d6af41ec90850089c798687ad4a9ddfbd07)
 *   js_protocol.json (SHA-256: 38aac79aa496f028a342f9137af2e4dd83c9b3bd7240f990e29717cf8a4578a7)
 *
 * This file provides typed mappings for all CDP commands and events.
 */


/**
 * ENABLE_COMMANDS — generated from protocol JSON.
 * Only domains that actually have an 'enable' command in the protocol are listed.
 * This makes Storage.enable-class inventions a compile error instead of a runtime surprise.
 */
export const ENABLE_COMMANDS = [
  'Accessibility.enable',
  'Animation.enable',
  'Audits.enable',
  'Autofill.enable',
  'BluetoothEmulation.enable',
  'CSS.enable',
  'Cast.enable',
  'Console.enable',
  'DOM.enable',
  'DOMSnapshot.enable',
  'DOMStorage.enable',
  'Debugger.enable',
  'DeviceAccess.enable',
  'FedCm.enable',
  'Fetch.enable',
  'HeadlessExperimental.enable',
  'HeapProfiler.enable',
  'IndexedDB.enable',
  'Inspector.enable',
  'LayerTree.enable',
  'Log.enable',
  'Media.enable',
  'Network.enable',
  'Overlay.enable',
  'Page.enable',
  'Performance.enable',
  'PerformanceTimeline.enable',
  'Preload.enable',
  'Profiler.enable',
  'Runtime.enable',
  'Security.enable',
  'ServiceWorker.enable',
  'SmartCardEmulation.enable',
  'WebAudio.enable',
  'WebAuthn.enable',
  'WebMCP.enable'
] as const;

export type EnableCommand = (typeof ENABLE_COMMANDS)[number];
