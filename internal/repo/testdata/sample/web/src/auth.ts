import crypto from 'node:crypto';
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecdh = crypto.createECDH('prime256v1');
const enc = crypto.publicEncrypt(publicKey, Buffer.from('x'));
jwt.sign(payload, key, { algorithm: 'RS256' });
