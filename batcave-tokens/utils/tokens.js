// Création et suppression des deux jetons (accessToken et refreshToken).
// Ces fonctions sont utilisées par routes/auth.js et routes/twofa.js.

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { db } = require('../config/db');

const ACCESS_TOKEN_TTL = 15 * 60 * 1000;            // TP4 : 15 minutes (15 secondes au TP3)
const REFRESH_TOKEN_TTL = 7 * 24 * 60 * 60 * 1000;  // 7 jours

// TP4, challenge 2 : ce que chaque rôle a le droit de faire
const SCOPES = {
    ADMIN: ['computers:admin', 'batmobile:control', 'armory:weapons'],
    USER: ['computers:read', 'batmobile:status']
};

const cookieOptions = {
    httpOnly: true,     // le JS du navigateur ne peut pas lire les jetons (anti-XSS)
    sameSite: 'strict', // cookies non envoyés depuis un autre site (anti-CSRF)
    // En HTTPS (production), cookies envoyés uniquement sur une connexion chiffrée.
    // Désactivé en local car http://localhost n'est pas en HTTPS.
    secure: process.env.NODE_ENV === 'production'
};

// Le refreshToken n'est envoyé qu'aux routes /api/auth (refresh, logout...) :
// il ne voyage pas avec chaque appel d'API, ce qui limite son exposition.
const refreshCookieOptions = { ...cookieOptions, path: '/api/auth' };

function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function sendAccessToken(res, user) {
    const token = jwt.sign(
        { id: user.id, username: user.username, role: user.role, scopes: SCOPES[user.role] },
        process.env.JWT_SECRET,
        { algorithm: 'HS256', expiresIn: ACCESS_TOKEN_TTL / 1000 }
    );

    // Même durée que le JWT : le cookie disparaît des DevTools quand le jeton expire
    res.cookie('token', token, { ...cookieOptions, maxAge: ACCESS_TOKEN_TTL });
}

// refreshToken opaque : une simple chaîne aléatoire, qui ne contient aucune
// information et n'a de valeur que tant qu'elle existe en base.
function sendRefreshToken(res, userId, familyId) {
    const refreshToken = crypto.randomBytes(64).toString('hex');

    db.prepare(`
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
        VALUES (?, ?, ?, ?)
    `).run(userId, familyId, hashToken(refreshToken), Date.now() + REFRESH_TOKEN_TTL);

    res.cookie('refreshToken', refreshToken, { ...refreshCookieOptions, maxAge: REFRESH_TOKEN_TTL });
}

// Les options (dont path) doivent être les mêmes qu'à la création,
// sinon le navigateur considère qu'il s'agit d'un autre cookie.
function clearAuthCookies(res) {
    res.clearCookie('token', cookieOptions);
    res.clearCookie('refreshToken', refreshCookieOptions);
}

module.exports = { hashToken, sendAccessToken, sendRefreshToken, clearAuthCookies };
