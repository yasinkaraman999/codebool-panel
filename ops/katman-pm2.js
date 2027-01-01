'use strict';
/* Runs one site's application under PM2 (docs/node-apps.md).
 *
 * cloudpanel-node writes the unit that starts this file as the site's own user
 * inside a sandbox: katman-pm2.js <config.json> <status.json>. PM2 stays in this
 * process (no background daemon), so systemd sees and stops everything.
 *
 * SIGHUP restarts the application; several copies are replaced one by one.
 */
const fs = require('fs');
const path = require('path');

const [configPath, statusPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
const LOG_LIMIT = 10 * 1024 * 1024;

process.env.PM2_DISCRETE_MODE = 'true';
process.env.PM2_DISABLE_VERSION_CHECK = 'true';
const PM2 = require(path.join(config.tools, 'pm2'));
const pm2 = new PM2.custom({ pm2_home: config.home, daemon_mode: false });
const app = config.app;
let leaving = false;

function fail(error) {
  console.error('katman-pm2:', (error && error.message) || error);
  process.exit(1);
}

function leave() {
  if (leaving) return;
  leaving = true;
  pm2.kill(() => process.exit(0));
  setTimeout(() => process.exit(0), 12000).unref();
}

function report() {
  pm2.list((error, list) => {
    if (error || leaving) return;
    const out = {
      at: Math.floor(Date.now() / 1000),
      processes: list.filter((item) => item.name === app.name).map((item) => ({
        id: item.pm_id, pid: item.pid, state: item.pm2_env.status, restarts: item.pm2_env.restart_time,
        since: Math.floor(item.pm2_env.pm_uptime / 1000), exit: item.pm2_env.exit_code,
        memory: item.monit && item.monit.memory, cpu: item.monit && item.monit.cpu
      }))
    };
    const temp = statusPath + '.new';
    try {
      fs.writeFileSync(temp, JSON.stringify(out), { mode: 0o600 });
      fs.renameSync(temp, statusPath);
    } catch (problem) { console.error('katman-pm2: status:', problem.code); }
  });
}

/* One older file is kept: <name>.1 */
function rotate() {
  let moved = false;
  for (const file of [app.out_file, app.error_file]) {
    try {
      if (fs.statSync(file).size > LOG_LIMIT) { fs.renameSync(file, file + '.1'); moved = true; }
    } catch (problem) { /* not written yet */ }
  }
  if (moved) pm2.reloadLogs(() => {});
}

pm2.connect((error) => {
  if (error) fail(error);
  process.on('SIGTERM', leave);
  process.on('SIGINT', leave);
  process.on('SIGHUP', () => {
    const act = app.exec_mode === 'cluster' ? 'reload' : 'restart';
    pm2[act](app.name, (problem) => { if (problem) console.error('katman-pm2:', problem.message || problem); report(); });
  });
  pm2.start({ apps: [app] }, (problem) => {
    if (problem) fail(Array.isArray(problem) ? problem[0] : problem);
    report();
    setInterval(report, 3000);
    setInterval(rotate, 30000);
  });
});
