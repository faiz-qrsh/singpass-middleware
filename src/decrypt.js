// src/decrypt.js
const { compactDecrypt, importPKCS8 } = require('jose');

// Cache the imported CryptoKey so we don't re-parse PEM on every request
let _cachedKey = null;

async function getPrivateKey() {
    if (_cachedKey) return _cachedKey;

    const pem = process.env.ENC_PRIVATE_KEY_PEM;

    if (!pem || !pem.trim()) {
        throw new Error('ENC_PRIVATE_KEY_PEM env var is not set');
    }

    // Normalise: Render sometimes adds escaped newlines — fix them
    const normalised = pem.replace(/\\n/g, '\n').replace(/\r/g, '').trim();

    // Validate it looks like a PEM before handing to jose
    if (!normalised.includes('-----BEGIN') || !normalised.includes('-----END')) {
        throw new Error('ENC_PRIVATE_KEY_PEM does not appear to be a valid PEM string');
    }

    _cachedKey = await importPKCS8(normalised, 'ECDH-ES+A256KW');
    console.log('[BOOT] Encryption private key imported successfully');
    return _cachedKey;
}

// Decrypt a single JWE compact token → returns inner JWS string
async function decryptJwe(jweToken, label) {
    if (!jweToken || typeof jweToken !== 'string') {
        throw new Error(`${label}: token must be a non-empty string`);
    }

    // A JWE compact token always has exactly 5 parts
    const parts = jweToken.split('.');
    if (parts.length !== 5) {
        throw new Error(`${label}: invalid JWE — expected 5 parts, got ${parts.length}`);
    }

    const privateKey = await getPrivateKey();
    const { plaintext } = await compactDecrypt(jweToken, privateKey);
    const innerJws = new TextDecoder().decode(plaintext);

    // Sanity-check: inner JWS must have exactly 3 parts
    if (innerJws.split('.').length !== 3) {
        throw new Error(`${label}: decrypted payload is not a valid JWS`);
    }

    return innerJws;
}

// Warm up the key on module load — surfaces PEM problems at startup, not at first request
getPrivateKey().catch(err => {
    console.error('[FATAL] Failed to import private key on startup:', err.message);
    process.exit(1);
});

module.exports = { decryptJwe };