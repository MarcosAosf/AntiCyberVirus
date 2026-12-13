import { mkdir, lstat, chmod } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import path from 'node:path';

export async function privateDirectory(directory) {
  if (!path.isAbsolute(directory)) throw new Error('A pasta privada precisa de um caminho absoluto.');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const info = await lstat(directory);
  if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('A pasta privada não pode ser um link.');
  if (process.platform !== 'win32') { await chmod(directory, 0o700); return directory; }
  const script = String.raw`
[Console]::InputEncoding=[Text.UTF8Encoding]::new()
$ErrorActionPreference='Stop'
$directory=[Console]::In.ReadToEnd()
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
foreach($identity in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl',$inherit,'None','Allow'))
}
[IO.Directory]::SetAccessControl($directory,$acl)
`;
  await new Promise((resolve, reject) => {
    const child = execFile('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 }, (error, _stdout, stderr) => error ? reject(new Error('Não foi possível restringir a pasta privada do serviço. ' + stderr.slice(-1200))) : resolve());
    child.stdin.on('error', () => {}); child.stdin.end(directory);
  });
  return directory;
}
