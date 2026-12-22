import { WebSocket } from 'ws';
import fs from 'fs';

const url = process.argv[2] || 'https://cloud.browser-use.com/';
const outFile = process.argv[3] || '/home/felipe_arroyo/cdp_artifacts/bounty_earner_design_20261104/post_login/captured_page.json';
const wsUrl = 'ws://127.0.0.1:9222/devtools/page/56E61F75558606F44CCABDE6ED217D05';

const ws = new WebSocket(wsUrl);
let done = false;

ws.on('open', () => {
  console.log('WebSocket opened, navigating to:', url);
  ws.send(JSON.stringify({id: 1, method: 'Page.navigate', params: {url: url}}));
});

ws.on('message', (data) => {
  const msg = JSON.parse(data);
  if (msg.id === 1) {
    console.log('Navigate result:', msg.error || 'success');
  }
  if (msg.method === 'Page.loadEventFired') {
    console.log('Page load event fired, capturing DOM...');
    ws.send(JSON.stringify({id: 2, method: 'DOMSnapshot.enable', params: {}}));
    ws.send(JSON.stringify({id: 3, method: 'DOMSnapshot.captureSnapshot', params: {computedStyles: [], includeDOMRects: false, includePaintOrder: false, includeBlendedBackgroundColors: false, includeTextColorOpacities: false}}));
  } else if (msg.id === 3 && msg.result) {
    fs.writeFileSync(outFile, JSON.stringify(msg.result, null, 2));
    console.log('Snapshot saved:', msg.result.documents[0].nodes.nodeType.length, 'nodes');
    done = true;
    ws.close();
  } else if (msg.id === 3 && msg.error) {
    console.log('Error:', JSON.stringify(msg.error));
    done = true;
    ws.close();
  }
});

ws.on('close', () => {
  if (!done) console.log('WebSocket closed unexpectedly');
});

ws.on('error', (e) => console.error('WS Error:', e.message));

setTimeout(() => { if (!done) { console.log('timeout'); ws.close(); } }, 20000);
