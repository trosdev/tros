// Run once, on a trusted machine. Never print the private key or overwrite it.
const { generateKeyPairSync } = require('node:crypto');
const { writeFileSync } = require('node:fs');
const { homedir } = require('node:os');
const { join } = require('node:path');

const destination = join(homedir(), 'tros-update-private.pk8.b64');
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
const secret = privateKey.export({ format: 'der', type: 'pkcs8' });
writeFileSync(destination, secret.toString('base64'), { flag: 'wx', mode: 0o600 });
console.log('TROS_UPDATE_PUBLIC_KEY=' + raw.toString('base64'));
console.log('Private key saved to ' + destination + '. Keep it outside the repository.');
