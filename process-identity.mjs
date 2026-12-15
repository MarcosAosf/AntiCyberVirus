import { execFile } from 'node:child_process';

export async function processStartedAt(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (pid === process.pid) return Date.now() - process.uptime() * 1000;
  if (process.platform !== 'win32') return null;
  const script = `[Diagnostics.Process]::GetProcessById(${pid}).StartTime.ToUniversalTime().ToString('o')`;
  return new Promise(resolve => execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 5000, encoding: 'utf8', maxBuffer: 16384 }, (error, stdout) => {
    const time = error ? NaN : Date.parse(stdout.trim()); resolve(Number.isFinite(time) ? time : null);
  }));
}
