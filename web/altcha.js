import { solveChallenge } from 'altcha-lib';

// ALTCHA's server-side PBKDF2 adapter uses Node; use Web Crypto in browsers.
async function deriveKey(parameters, salt, password) {
  if (parameters.algorithm !== 'PBKDF2/SHA-256') throw new Error('Неизвестный тип проверки.');
  const key = await crypto.subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: parameters.cost }, key, parameters.keyLength * 8);
  return { parameters: {}, derivedKey: new Uint8Array(bits) };
}

export function solve(challenge) { return solveChallenge({ challenge, deriveKey }); }
