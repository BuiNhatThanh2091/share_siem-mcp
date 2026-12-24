import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const sessionFile = fileURLToPath(new URL('../data/session.bin', import.meta.url));
export const sites = {
  qr: 'https://qradar-aeon.your-domain.example.com/console/qradar/jsp/QRadar.jsp',
  elk: 'https://bms.your-domain.example.com/s/bms/app/security/alerts'
};
function crypt(input, action) {
  const script = `Add-Type -AssemblyName System.Security
  $bytes=[Convert]::FromBase64String([Console]::In.ReadToEnd())
  $result=[Security.Cryptography.ProtectedData]::${action}($bytes,$null,'CurrentUser')
  [Console]::Write([Convert]::ToBase64String($result))`;
  return Buffer.from(execFileSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],
    { input:Buffer.from(input).toString('base64'), windowsHide:true, encoding:'utf8', timeout:10000 }), 'base64');
}
export const protect = input => crypt(input,'Protect');
export function cookies() {
  try { return JSON.parse(crypt(readFileSync(sessionFile),'Unprotect').toString()); }
  catch { throw Error('LOGIN_REQUIRED: npm run login'); }
}
export const unprotect = input => crypt(input,'Unprotect');
