#!/usr/bin/env node
import { scanTarget, VERSION } from './scanner.mjs';
import { residentEngine } from './resident-engine.mjs';
import { clamAVManager } from './clamav.mjs';

function usage() {
  return `AntiCyberVirus ${VERSION} — scanner local com motor estático próprio\n\nUso:\n  node anticybervirus.mjs <arquivo-ou-pasta> [--defender] [--clamav] [--json]\n\nO motor próprio é executado sempre. Ele calcula SHA-256 e aplica regras estáticas locais sem executar ou alterar arquivos.\n\nOpções:\n  --defender  Solicita verificação personalizada do Microsoft Defender sem remediação.\n  --clamav    Solicita varredura recursiva pelo clamscan instalado.\n  --json      Imprime relatório em JSON.\n  --help      Mostra esta ajuda.\n`;
}

function parseArgs(argv) {
  const options = { defender: false, clamav: false, json: false, help: false, target: null };
  for (const arg of argv) {
    if (arg === '--defender') options.defender = true;
    else if (arg === '--clamav') options.clamav = true;
    else if (arg === '--json') options.json = true;
    else if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg.startsWith('-')) throw new Error(`Opção desconhecida: ${arg}`);
    else if (options.target) throw new Error('Informe apenas um arquivo ou pasta por execução.');
    else options.target = arg;
  }
  return options;
}

function printHuman(report) {
  console.log(`AntiCyberVirus ${report.version} — ${report.own_engine.name} ${report.own_engine.version}`);
  console.log(`Alvo: ${report.target}`);
  console.log(`Arquivos analisados: ${report.files_scanned}`);
  for (const file of report.files) {
    console.log(`\n${file.path}`);
    console.log(`  SHA-256: ${file.sha256} (${file.bytes} bytes)`);
    console.log(`  Motor próprio: ${file.own_engine.verdict} · cobertura ${file.own_engine.engine?.coverage}`);
    for (const finding of (file.own_engine.findings ?? [])) console.log(`  [${finding.severity}] ${finding.title} (${finding.rule_id})`);
  }
  if (report.defender) console.log(`\nMicrosoft Defender: ${report.defender.status}`);
  if (report.clamav) console.log(`ClamAV: ${report.clamav.status}`);
  console.log(`\nResultado: ${report.result}`);
  for (const limit of report.own_engine.limitations) console.log(`Limite do motor: ${limit}`);
  console.log('“Sem detecção” não comprova que o arquivo é seguro.');
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) { console.log(usage()); return 0; }
  if (!options.target) { console.error(usage()); return 2; }
  const report = await scanTarget(options.target, options);
  if (options.json) console.log(JSON.stringify(report, null, 2));
  else printHuman(report);
  return ['detection', 'suspicious'].includes(report.result) ? 1 : report.result === 'partial' ? 2 : 0;
}

main().then(code => { process.exitCode = code; }).catch(error => {
  console.error(`AntiCyberVirus: ${error.message}`);
  process.exitCode = 2;
}).finally(async () => { residentEngine.close(); await clamAVManager.close(); });
