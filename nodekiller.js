#!/usr/bin/env node
/*
 * nodekiller: see which Node processes are holding ports, and kill them.
 *
 *   node nodekiller.js                 open the UI (http://127.0.0.1:4999)
 *   node nodekiller.js list            print a table
 *   node nodekiller.js kill 3000 5173  kill whatever Node process holds those ports
 *
 * No dependencies. Windows, macOS and Linux. Set NODEKILLER_PORT to change the UI port.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');

const UI_PORT = Number(process.env.NODEKILLER_PORT) || 4999;
const RUNTIMES = new Set(['node', 'nodejs', 'bun', 'deno']);
const isRuntime = (name) => RUNTIMES.has(name.toLowerCase().replace(/\.exe$/, ''));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(cmd, args, { okCodes = [0] } = {}) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { maxBuffer: 32 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      if (err && !okCodes.includes(err.code)) {
        return reject(new Error(`${cmd} failed: ${(stderr || err.message).trim()}`));
      }
      resolve(stdout);
    });
  });
}

/* Each scanner returns [{ pid, ports: Set, command, cwd, started }] */

async function scanWindows() {
  const script = `
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='node.exe' OR Name='bun.exe' OR Name='deno.exe'" |
      ForEach-Object { @{ pid = $_.ProcessId; command = $_.CommandLine; exe = $_.ExecutablePath;
        started = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') }) } })
    $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
      ForEach-Object { @{ pid = $_.OwningProcess; port = $_.LocalPort } })
    @{ procs = $procs; conns = $conns } | ConvertTo-Json -Depth 4 -Compress`;
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const out = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded]);
  const { procs, conns } = JSON.parse(out.replace(/^\uFEFF/, '')); // PowerShell may emit a BOM
  return procs.map((p) => ({
    pid: p.pid,
    ports: new Set(conns.filter((c) => c.pid === p.pid).map((c) => c.port)),
    command: p.command || p.exe || '',
    cwd: '', // Windows doesn't expose another process's working directory
    started: p.started || null,
  }));
}

async function scanMac() {
  const out = await run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN', '-Fpcn'], { okCodes: [0, 1] });
  const procs = new Map();
  let cur = null;
  for (const line of out.split('\n')) {
    const value = line.slice(1);
    if (line[0] === 'p') cur = { pid: Number(value), ports: new Set(), command: '', cwd: '', started: null };
    else if (line[0] === 'c') { if (isRuntime(value)) procs.set(cur.pid, cur); }
    else if (line[0] === 'n') cur.ports.add(Number(value.split(':').pop()));
  }
  await Promise.all([...procs.values()].map(async (p) => {
    const [ps, cwd] = await Promise.all([
      run('ps', ['-ww', '-o', 'etime=,command=', '-p', String(p.pid)], { okCodes: [0, 1] }),
      run('lsof', ['-a', '-p', String(p.pid), '-d', 'cwd', '-Fn'], { okCodes: [0, 1] }),
    ]);
    const m = ps.trim().match(/^(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)\s+(.*)$/s);
    if (m) {
      const [, d = 0, h = 0, min, s, command] = m;
      p.command = command;
      p.started = new Date(Date.now() - (((+d * 24 + +h) * 60 + +min) * 60 + +s) * 1000).toISOString();
    }
    const n = cwd.split('\n').find((l) => l[0] === 'n');
    if (n) p.cwd = n.slice(1);
  }));
  return [...procs.values()];
}

async function scanLinux() {
  const listening = new Map(); // socket inode -> port
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    for (const line of text.split('\n').slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f[3] === '0A') listening.set(f[9], parseInt(f[1].split(':').pop(), 16));
    }
  }
  const procs = [];
  for (const pid of fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d))) {
    try {
      const exe = fs.readlinkSync(`/proc/${pid}/exe`).replace(/ \(deleted\)$/, '');
      if (!isRuntime(path.basename(exe))) continue;
      const ports = new Set();
      for (const fd of fs.readdirSync(`/proc/${pid}/fd`)) {
        try {
          const m = fs.readlinkSync(`/proc/${pid}/fd/${fd}`).match(/^socket:\[(\d+)\]$/);
          if (m && listening.has(m[1])) ports.add(listening.get(m[1]));
        } catch { /* fd closed while reading */ }
      }
      procs.push({
        pid: Number(pid),
        ports,
        command: fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').join(' ').trim(),
        cwd: fs.readlinkSync(`/proc/${pid}/cwd`),
        started: fs.statSync(`/proc/${pid}`).ctime.toISOString(),
      });
    } catch { /* exited, or belongs to another user */ }
  }
  return procs;
}

/* Best guess at a readable project name: nearest package.json, else folder. */
function describeProject({ cwd, command }) {
  let dir = cwd;
  if (!dir) {
    const paths = command.match(/"[^"]+"|\S+/g) || [];
    const script = paths.slice(1).map((s) => s.replace(/"/g, '')).find((s) => path.isAbsolute(s));
    if (!script) return { name: '', dir: '' };
    dir = path.dirname(script.split(/[\\/]node_modules[\\/]/)[0] + path.sep + 'x');
    if (!/[\\/]node_modules[\\/]/.test(script)) dir = path.dirname(script);
  }
  for (let d = dir; ; d = path.dirname(d)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8'));
      return { name: pkg.name || path.basename(d), dir: d };
    } catch { /* keep walking up */ }
    if (path.dirname(d) === d) break;
  }
  return { name: path.basename(dir), dir };
}

async function scan() {
  const scanner = { win32: scanWindows, darwin: scanMac }[process.platform] || scanLinux;
  return (await scanner())
    .filter((p) => p.ports.size && p.pid !== process.pid)
    .map((p) => {
      const project = describeProject(p);
      return {
        pid: p.pid,
        ports: [...p.ports].sort((a, b) => a - b),
        project: project.name,
        dir: project.dir,
        command: p.command,
        started: p.started,
      };
    })
    .sort((a, b) => a.ports[0] - b.ports[0]);
}

const alive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
};

/* Re-scans first, so a stale or reused PID can never kill something else. */
async function kill(pid, port) {
  const target = (await scan()).find((p) => p.pid === pid && p.ports.includes(port));
  if (!target) throw new Error(`PID ${pid} is no longer a Node process on port ${port}`);
  if (process.platform === 'win32') {
    await run('taskkill', ['/PID', String(pid), '/T', '/F']);
  } else {
    process.kill(pid, 'SIGTERM');
    for (let i = 0; i < 20 && alive(pid); i++) await sleep(100);
    if (alive(pid)) process.kill(pid, 'SIGKILL');
  }
  await sleep(600);
  const back = (await scan()).find((p) => p.ports.includes(port));
  return back ? `Killed ${pid}, but port ${port} was taken again by PID ${back.pid}. A watcher is probably restarting it.`
    : `Killed ${pid}. Port ${port} is free.`;
}

const PAGE = (token) => `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>nodekiller</title>
<style>
:root{color-scheme:light dark;--bg:light-dark(#f6f7f5,#151816);--card:light-dark(#fff,#1e2320);
--line:light-dark(#dfe3dd,#313833);--dim:light-dark(#5d675f,#98a59b);--ok:light-dark(#1d7a3e,#6fd08f);--bad:light-dark(#b3261e,#ff8a80)}
*{box-sizing:border-box}body{margin:0 auto;padding:28px 20px;max-width:960px;background:var(--bg);font:15px/1.45 system-ui,sans-serif}
header{display:flex;gap:12px;align-items:center;margin-bottom:16px}h1{font-size:20px;margin:0}
#filter{margin-left:auto;width:220px;padding:7px 10px;border:1px solid var(--line);border-radius:7px;background:var(--card);font:inherit}
#msg{min-height:22px;margin-bottom:8px;color:var(--dim)}#msg.bad{color:var(--bad)}
.row{display:flex;gap:16px;align-items:center;padding:12px 14px;margin-bottom:8px;background:var(--card);border:1px solid var(--line);border-radius:9px}
.ports{min-width:72px}.ports a{display:block;font:600 17px ui-monospace,Consolas,monospace;color:var(--ok);text-decoration:none}.ports a:hover{text-decoration:underline}
.info{flex:1;min-width:0}.dim{color:var(--dim);font-size:13px}.cmd{font:12px ui-monospace,Consolas,monospace;overflow-wrap:anywhere;color:var(--dim)}
button{padding:7px 14px;border:1px solid var(--bad);border-radius:7px;background:none;color:var(--bad);font:inherit;cursor:pointer}
button:hover{background:var(--bad);color:var(--card)}button:disabled{opacity:.5;cursor:wait}
</style><header><h1>Node processes on ports</h1><input id="filter" placeholder="Filter by port or project" aria-label="Filter"></header>
<div id="msg" role="status"></div><main id="list"></main>
<script>
const H={'x-nodekiller-token':${JSON.stringify(token)},'content-type':'application/json'};
const $=id=>document.getElementById(id);let rows=[],busy=new Set(),last='';
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e};
const say=(t,bad)=>{$('msg').textContent=t;$('msg').className=bad?'bad':''};
const ago=s=>{if(!s)return'';const m=Math.max(0,Math.floor((Date.now()-new Date(s))/6e4));
return m<1?'just started':m<60?'up '+m+'m':m<1440?'up '+Math.floor(m/60)+'h '+m%60+'m':'up '+Math.floor(m/1440)+'d'};
function draw(){const q=$('filter').value.toLowerCase();
const shown=rows.filter(r=>[r.ports.join(' '),r.project,r.dir,r.command,r.pid].join(' ').toLowerCase().includes(q));
$('list').replaceChildren(...shown.map(r=>{const d=el('div','row'),p=el('div','ports'),i=el('div','info');
r.ports.forEach(n=>{const a=el('a','',n);a.href='http://localhost:'+n;a.target='_blank';a.rel='noreferrer';p.append(a)});
i.append(el('strong','',r.project||'Unknown project'),el('div','dim',['PID '+r.pid,ago(r.started),r.dir].filter(Boolean).join('  ·  ')),el('div','cmd',r.command));
const b=el('button','','Kill');b.disabled=busy.has(r.pid);b.onclick=()=>kill(r);d.append(p,i,b);return d}));
if(!shown.length)$('list').append(el('p','dim',rows.length?'Nothing matches that filter.':'No Node processes are listening on a port.'))}
async function api(u,o){const r=await fetch(u,{headers:H,...o}),j=await r.json();if(!r.ok)throw Error(j.error);return j}
async function load(){try{rows=await api('/api/list');const k=JSON.stringify(rows)+Math.floor(Date.now()/6e4);if(k!==last){last=k;draw()}
if($('msg').dataset.load){say('');delete $('msg').dataset.load}}catch(e){say('Could not refresh: '+e.message,1);$('msg').dataset.load=1}}
async function kill(r){busy.add(r.pid);draw();try{say((await api('/api/kill',{method:'POST',body:JSON.stringify({pid:r.pid,port:r.ports[0]})})).message)}
catch(e){say(e.message,1)}busy.delete(r.pid);last='';await load()}
$('filter').oninput=draw;(async function loop(){if(!document.hidden)await load();setTimeout(loop,3000)})();
</script></html>`;

function serve() {
  // Loopback only, plus a per-run token and Host check, so other sites can't trigger kills.
  const token = crypto.randomBytes(24).toString('hex');
  const hosts = new Set([`127.0.0.1:${UI_PORT}`, `localhost:${UI_PORT}`]);
  const server = http.createServer(async (req, res) => {
    const json = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (!hosts.has(req.headers.host)) return json(403, { error: 'Bad host' });
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-frame-options': 'DENY', 'cache-control': 'no-store' });
      return res.end(PAGE(token));
    }
    if (req.headers['x-nodekiller-token'] !== token) return json(403, { error: 'nodekiller was restarted. Reload this page.' });
    try {
      if (req.method === 'GET' && req.url === '/api/list') return json(200, await scan());
      if (req.method === 'POST' && req.url === '/api/kill') {
        let body = '';
        for await (const chunk of req) body += chunk;
        const { pid, port } = JSON.parse(body);
        return json(200, { message: await kill(pid, port) });
      }
      json(404, { error: 'Not found' });
    } catch (e) {
      json(500, { error: e.message });
    }
  });
  server.on('error', (e) => {
    console.error(e.code === 'EADDRINUSE'
      ? `Port ${UI_PORT} is in use. nodekiller may already be running, or set NODEKILLER_PORT.` : e.message);
    process.exit(1);
  });
  server.listen(UI_PORT, '127.0.0.1', () => {
    const url = `http://127.0.0.1:${UI_PORT}`;
    console.log(`nodekiller running at ${url} (Ctrl+C to stop)`);
    const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]]
      : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
    spawn(cmd, args, { stdio: 'ignore', detached: true, windowsHide: true }).on('error', () => {}).unref();
  });
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command) return serve();
  if (command === 'list') {
    const rows = await scan();
    if (!rows.length) return console.log('No Node processes are listening on a port.');
    return console.table(rows.map((r) => ({ ports: r.ports.join(', '), pid: r.pid, project: r.project, command: r.command.slice(0, 70) })));
  }
  if (command === 'kill' && args.length) {
    for (const port of args.map(Number)) {
      const holders = (await scan()).filter((p) => p.ports.includes(port));
      if (!holders.length) { console.log(`No Node process on port ${port}`); process.exitCode = 1; }
      for (const h of holders) console.log(await kill(h.pid, port).catch((e) => e.message));
    }
    return;
  }
  console.log('Usage: node nodekiller.js [list | kill <port> ...]');
  process.exitCode = 1;
}

main().catch((e) => { console.error(e.message); process.exit(1); });
