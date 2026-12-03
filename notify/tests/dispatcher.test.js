const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { dispatch } = require('../src/dispatcher');

test('dispatch never sends internal credentials to webhook endpoints', async () => {
  let received;
  const server = http.createServer((req, res) => {
    received = req.headers;
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const result = await dispatch({ id: 'w1', url: `http://127.0.0.1:${port}/hook` }, { event: 'x' });
  server.close();

  assert.strictEqual(result.success, true);
  assert.strictEqual(received['x-service-key'], undefined);
  assert.ok(!Object.keys(received).some((h) => /key|authorization/i.test(h)));
});
