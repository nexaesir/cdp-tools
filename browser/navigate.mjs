import { WebSocket } from 'ws';

const targetUrl = process.argv[2] || 'https://cloud.browser-use.com/dashboard';
const wsUrl = 'ws://127.0.0.1:9222/devtools/page/56E61F75558606F44CCABDE6ED217D05';

const ws = new WebSocket(wsUrl);
ws.on('open', () => {
  console.log('Navigating to:', targetUrl);
  ws.send(JSON.stringify({id: 1, method: 'Page.navigate', params: {url: targetUrl}}));
});
ws.on('message', (data) => {
  const msg = JSON.parse(data);
  if (msg.id === 1) {
    console.log('Navigate result:', msg.error || 'success');
  }
});
ws.on('error', (e) => console.error('Error:', e.message));
setTimeout(() => { ws.close(); }, 10000);
