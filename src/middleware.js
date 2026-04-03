// src/middleware.js
const rateLimit = require('express-rate-limit');

const MIDDLEWARE_SECRET = process.env.MIDDLEWARE_SECRET;

// Called once at startup — crash early if key env vars are missing
function validateEnv() {
    const required = ['MIDDLEWARE_SECRET', 'ENC_PRIVATE_KEY_PEM'];
    const missing = required.filter(k => !process.env[k]?.trim());
    if (missing.length > 0) {
        console.error('[FATAL] Missing required env vars:', missing.join(', '));
        process.exit(1);
    }
    if (MIDDLEWARE_SECRET.length < 32) {
        console.error('[FATAL] MIDDLEWARE_SECRET must be at least 32 characters');
        process.exit(1);
    }
    console.log('[BOOT] Env validation passed');
}

// Blocks requests without the correct shared secret header
function requireSecret(req, res, next) {
    const provided = req.headers['x-middleware-secret'];

    // Constant-time comparison to prevent timing attacks
    if (!provided || !MIDDLEWARE_SECRET) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    // Simple length check first to avoid Buffer comparison on empty string
    if (provided.length !== MIDDLEWARE_SECRET.length) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const a = Buffer.from(provided);
    const b = Buffer.from(MIDDLEWARE_SECRET);
    if (!require('crypto').timingSafeEqual(a, b)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    next();
}

// Rate limiter — max 60 requests per minute per IP
const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests' }
});

module.exports = { validateEnv, requireSecret, limiter };