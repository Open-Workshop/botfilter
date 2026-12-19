import { readFileSync } from 'node:fs';
import JavaScriptObfuscator from 'javascript-obfuscator';

const source = readFileSync(0, 'utf8');
const result = JavaScriptObfuscator.obfuscate(source, {
  compact: true,
  identifierNamesGenerator: 'hexadecimal',
  stringArray: true,
  stringArrayThreshold: 0.8,
  renameGlobals: false,
  renameProperties: false,
  target: 'browser',
});
process.stdout.write(result.getObfuscatedCode());
