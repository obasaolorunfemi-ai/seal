// Makes a witness key pair:  node witness/keygen.mjs
// Prints the private key (PKCS8, base64url: set it with `wrangler secret put WITNESS_PRIVATE_KEY`) and the public key (raw, base64).
import { b64u } from '../lib/seal.js';
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
console.log('WITNESS_PRIVATE_KEY=' + b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))));
console.log('WITNESS_PUBLIC_KEY=' + btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)))));
