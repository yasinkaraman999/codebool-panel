import http from 'node:http';

const server = http.createServer((request, response) => {
  const path = (request.url ?? '/').split('?')[0];
  const ok = ['/', '/health'].includes(path) && ['GET', 'HEAD'].includes(request.method);
  const body = JSON.stringify(ok ? {
    service: 'docker-node-demo',
    status: 'ok',
    runtime: process.version,
    uptimeSeconds: Math.floor(process.uptime()),
    time: new Date().toISOString(),
  } : { error: 'not_found' }) + '\n';
  response.writeHead(ok ? 200 : 404, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  response.end(request.method === 'HEAD' ? undefined : body);
});
server.requestTimeout = 10000;
server.headersTimeout = 10000;
server.listen(3000, '0.0.0.0');
process.on('SIGTERM', () => server.close(() => process.exit(0)));
