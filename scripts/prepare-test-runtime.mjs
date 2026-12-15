import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// Electron downloads its binary lazily. Prepare it once before the test runner
// starts parallel UI workers, so a clean checkout never races two installers.
if (process.platform === 'win32') {
  createRequire(import.meta.url)('electron');
  console.log('Runtime Electron preparado para os testes Windows.');
  // Keep the probe binary separate from a worker serving the running application.
  process.env.ANTICYBERVIRUS_NATIVE_OUTPUT = fileURLToPath(new URL('../dist/test-runtime/AntiCyberVirusClamWorker.exe', import.meta.url));
  await import('./build-native.mjs');
}
