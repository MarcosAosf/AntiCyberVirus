import { createRequire } from 'node:module';

// Electron downloads its binary lazily. Prepare it once before the test runner
// starts parallel UI workers, so a clean checkout never races two installers.
if (process.platform === 'win32') {
  createRequire(import.meta.url)('electron');
  console.log('Runtime Electron preparado para os testes Windows.');
}
