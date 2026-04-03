// src/server.js
'use strict';

const express = require('express');
const { validateEnv, requireSecret, limiter } = require('./middleware');
const { decryptJwe } = require('./decrypt');

// Validate env vars before anything else
validateEnv();

const app = express();
app.use(express.json({ limit: '64kb' })); // JWEs are large but 64kb is enough
app.disable('x-powered-by');

// Health check — no auth needed, used by Render to confirm the server is up
app.get('/health', (req, res) => {
    res.json({ ok: true, ts: Date.now() });
});

// All other routes require the shared secret + rate limiting
app.use(limiter);
app.use(requireSecret);

// POST /decrypt
// Body: { idTokenJwe: string, userInfoJwe?: string }
// Response: { idTokenJws: string, userInfoJws?: string }
app.post('/decrypt', async (req, res) => {
    const { idTokenJwe, userInfoJwe } = req.body ?? {};

    // idTokenJwe is mandatory
    if (!idTokenJwe || typeof idTokenJwe !== 'string' || !idTokenJwe.trim()) {
        return res.status(400).json({ error: 'idTokenJwe is required and must be a string' });
    }

    try {
        const idTokenJws = await decryptJwe(idTokenJwe.trim(), 'id_token');

        let userInfoJws = null;
        if (userInfoJwe && typeof userInfoJwe === 'string' && userInfoJwe.trim()) {
            userInfoJws = await decryptJwe(userInfoJwe.trim(), 'userinfo');
        }

        return res.json({
            idTokenJws,
            ...(userInfoJws && { userInfoJws })
        });

    } catch (err) {
        // Log full error server-side but NEVER send internals to the caller
        console.error('[/decrypt] Error:', err.message);

        // Distinguish input errors from crypto failures
        if (err.message.includes('invalid JWE') || err.message.includes('must be a non-empty')) {
            return res.status(400).json({ error: 'Invalid token format' });
        }

        return res.status(500).json({ error: 'Decryption failed' });
    }
});

// 404 fallback
app.use((req, res) => {
    res.status(404).json({ error: 'Not found' });
});

// Uncaught error handler — last resort, prevents raw stack traces leaking
app.use((err, req, res, next) => {
    console.error('[UNHANDLED]', err.message);
    res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`[BOOT] Singpass middleware listening on port ${PORT}`);
});