import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { runResidentClamAV } from '../scanner.mjs';

const hash = 'a'.repeat(64);
const inventory = count => new Map(Array.from({ length: count }, (_, index) => [path.resolve('fixture-' + index + '.txt'), hash]));
function engine(scan) { return { ensure: async () => {}, scan, status: () => ({ state: 'fixture' }) }; }
const run = (count, scan, options = {}) => runResidentClamAV(inventory(count), path.resolve('runtime', 'clamscan.exe'), { database: path.resolve('database'), fresh: true }, { engine: engine(scan), ...options });

test('ClamAV mantém contagem total além dos 2.000 detalhes retidos', async () => {
  const result = await run(2007, async () => ({ status: 'detection', label: 'Fixture.Label', sha256: hash, bytes: 1 }));
  assert.equal(result.status, 'detection'); assert.equal(result.findings_total, 2007); assert.equal(result.findings.length, 2000); assert.equal(result.verified_findings.length, 2000); assert.equal(result.findings_omitted, 7);
  assert.equal(result.files_processed, 2007); assert.equal(result.files_scanned, 2007); assert.equal(result.files_unprocessed, 0);
});

test('ClamAV separa limites, erros e não processados mesmo quando os avisos são truncados', async () => {
  let index = 0;
  const result = await run(115, async () => {
    const current = index++;
    if (current < 110) return { status: 'partial', label: 'Heuristics.Limits.Exceeded' };
    if (current === 110) return { status: 'scan_error', error: 'fixture sem acesso' };
    if (current === 111) throw Object.assign(new Error('fixture acima do limite'), { code: 'SCAN_LIMIT' });
    if (current === 112) throw Object.assign(new Error('fixture alterada'), { code: 'SCAN_CHANGED' });
    throw new Error('fixture: worker interrompido');
  });
  assert.equal(result.status, 'scan_error'); assert.equal(result.files_processed, 114); assert.equal(result.files_partial, 111); assert.equal(result.files_errors, 3); assert.equal(result.files_unprocessed, 1); assert.equal(result.files_scanned, 0);
  assert.equal(result.coverage_warnings_total, 114); assert.equal(result.coverage_warnings.length, 100); assert.equal(result.coverage_warnings_omitted, 14);
  assert.equal(result.files_requested, result.files_scanned + result.files_partial + result.files_errors + result.files_unprocessed);
});

test('ClamAV preserva cobertura parcial e não conta análise cancelada como concluída', async () => {
  const limited = await run(1, async () => ({ status: 'partial', label: 'Heuristics.Encrypted' })); assert.equal(limited.status, 'partial'); assert.equal(limited.findings_total, 0);
  const controller = new AbortController(); let calls = 0;
  const result = await run(3, async () => { if (calls++) { controller.abort(); throw new DOMException('Fixture cancelada', 'AbortError'); } return { status: 'no_detection' }; }, { signal: controller.signal });
  assert.equal(result.status, 'cancelled'); assert.equal(result.files_scanned, 1); assert.equal(result.files_processed, 1); assert.equal(result.files_unprocessed, 2); assert.equal(result.files_errors, 0);
});
