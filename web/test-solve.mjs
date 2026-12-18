import { webcrypto } from 'node:crypto';
import { solve } from './altcha.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
let input = '';
for await (const chunk of process.stdin) input += chunk;
const solution = await solve(JSON.parse(input));
if (!solution) process.exit(1);
process.stdout.write(JSON.stringify(solution));
