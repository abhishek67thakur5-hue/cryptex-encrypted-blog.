const crypto = require('crypto');

const ENC_KEY = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
const URL_SECRET = process.env.URL_SIGNING_SECRET;

if (ENC_KEY.length !== 32) {
  throw new Error('ENCRYPTION_KEY must be a 64-character hex string (32 bytes).');
}

function encryptText(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  let encrypted = cipher.update(plainText, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

function decryptText(cipherPayload) {
  try {
    const [ivHex, authTagHex, encryptedHex] = cipherPayload.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, iv);
    decipher.setAuthTag(authTag);
    let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    return '[Decryption Error: Data Integrity Compromised]';
  }
}

function signResourceLink(resourceUuid, userId) {
  return crypto
    .createHmac('sha256', URL_SECRET)
    .update(`${resourceUuid}:${userId}`)
    .digest('hex');
}

function verifyResourceLink(resourceUuid, userId, signature) {
  if (!signature || typeof signature !== 'string') return false;
  const expected = signResourceLink(resourceUuid, userId);
  const sigBuf = Buffer.from(signature, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

module.exports = {
  encryptText,
  decryptText,
  signResourceLink,
  verifyResourceLink
};
