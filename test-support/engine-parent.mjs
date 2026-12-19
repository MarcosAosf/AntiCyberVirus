import { ResidentEngine } from '../resident-engine.mjs';
import { prepareSandboxSession } from '../sandbox-session.mjs';
const { temporary, runtime, database, binary, original } = JSON.parse(process.argv[2]);
const engine = new ResidentEngine({ worker: binary, temporary, verify: async () => ({ state: 'fixture' }), prepareSession: options => prepareSandboxSession({ ...options, runtimeFiles: ['inert.txt'] }) });
void engine.scan(original, { runtime, database }).catch(() => {});
for (let n = 0; !engine.pending; n++) { if (n > 1000) throw new Error('Parser fixture did not receive the scan.'); await new Promise(resolve => setTimeout(resolve, 10)); }
console.log(JSON.stringify({ guardian: engine.child.pid, worker: engine.info.isolation.workerPid, session: engine.child.spawnargs[2] }));
setInterval(() => {}, 1000);
