import { WebSocket } from 'ws';

const ws = new WebSocket('ws://127.0.0.1:9222/devtools/page/56E61F75558606F44CCABDE6ED217D05');
const requests = [];
const responses = [];

ws.on('open', () => {
  console.log('WebSocket opened, enabling Network domain');
  ws.send(JSON.stringify({id: 1, method: 'Network.enable', params: {}}));
});

ws.on('message', (data) => {
  const msg = JSON.parse(data);
  
  if (msg.id === 1) {
    console.log('Network enabled:', msg.error || 'success');
    // Navigate to dashboard
    ws.send(JSON.stringify({id: 2, method: 'Page.navigate', params: {url: 'https://cloud.browser-use.com/dashboard'}}));
  }
  
  if (msg.id === 2) {
    console.log('Navigate:', msg.error || 'success');
  }
  
  if (msg.method === 'Network.requestWillBeSent') {
    const req = msg.params.request;
    requests.push({
      url: req.url,
      method: req.method,
      headers: req.headers,
      timestamp: msg.params.timestamp
    });
  }
  
  if (msg.method === 'Network.responseReceived') {
    const resp = msg.params.response;
    responses.push({
      url: resp.url,
      status: resp.status,
      mimeType: resp.mimeType,
      timestamp: msg.params.timestamp
    });
  }
});

ws.on('error', (e) => console.error('WS Error:', e.message));

setTimeout(() => {
  console.log('\n=== CAPTURED REQUESTS ===');
  requests.forEach(r => console.log(r.method + ' ' + r.url));
  console.log('\n=== CAPTURED RESPONSES ===');
  responses.forEach(r => console.log(r.status + ' ' + r.mimeType + ' ' + r.url));
  ws.close();
}, 15000);
