// Routeur d'authentification, monté sur '/api/auth' dans server.js.

const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { db } = require('../config/db');
const { checkJWT } = require('../middlewares/checkJWT');

const router = express.Router();

const ACCESS_TOKEN_TTL = 15 * 1000;                 // 15 secondes, pour voir l'expiration en direct
const REFRESH_TOKEN_TTL = 7 * 24 * 60 * 60 * 1000;  // 7 jours
const CODE_2FA_TTL = 5 * 60 * 1000;                 // 5 minutes
const CODE_2FA_MAX_ATTEMPTS = 3;

// ANSSI : 12 caractères minimum, avec au moins 1 minuscule, 1 majuscule,
// 1 chiffre et 1 caractère spécial (tout ce qui n'est ni lettre ni chiffre).
const STRONG_PASSWORD = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/;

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

function sendAccessToken(res, user, is2FAVerified) {
    const token = jwt.sign(
        { id: user.id, username: user.username, role: user.role, is2FAVerified },
        process.env.JWT_SECRET,
        { algorithm: 'HS256', expiresIn: ACCESS_TOKEN_TTL / 1000 }
    );

    // Même durée que le JWT : le cookie disparaît des DevTools quand le jeton expire
    res.cookie('token', token, { ...cookieOptions, maxAge: ACCESS_TOKEN_TTL });
}

// refreshToken opaque : une simple chaîne aléatoire, qui ne contient aucune
// information et n'a de valeur que tant qu'elle existe en base.
function sendRefreshToken(res, userId, familyId, is2FAVerified) {
    const refreshToken = crypto.randomBytes(64).toString('hex');

    db.prepare(`
        INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at, is_2fa_verified)
        VALUES (?, ?, ?, ?, ?)
    `).run(userId, familyId, hashToken(refreshToken), Date.now() + REFRESH_TOKEN_TTL, is2FAVerified ? 1 : 0);

    res.cookie('refreshToken', refreshToken, { ...refreshCookieOptions, maxAge: REFRESH_TOKEN_TTL });
}

// Les options (dont path) doivent être les mêmes qu'à la création,
// sinon le navigateur considère qu'il s'agit d'un autre cookie.
function clearAuthCookies(res) {
    res.clearCookie('token', cookieOptions);
    res.clearCookie('refreshToken', refreshCookieOptions);
}

// Challenge 2 : on simule l'envoi par Alfred en affichant le code dans la console du serveur
function sendAlfredCode(user) {
    const code = crypto.randomInt(0, 1000000).toString().padStart(6, '0');

    db.prepare(`
        INSERT OR REPLACE INTO codes_2fa (user_id, code, expires_at, attempts)
        VALUES (?, ?, ?, 0)
    `).run(user.id, code, Date.now() + CODE_2FA_TTL);

    console.log(`[Alfred] Code de validation pour ${user.username} : ${code} (valable 5 minutes)`);
}

// 1. Connexion : vérifie le mot de passe puis dépose les deux cookies
router.post('/login', async (req, res) => {
    const { username, password } = req.body || {};

    if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ message: 'Nom d\'utilisateur et mot de passe requis' });
    }

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    // bcrypt.compare rehache le mot de passe saisi et le compare au hash stocké
    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ message: 'Identifiants invalides' });
    }

    // Ménage : les jetons expirés ne servent plus, même pour détecter un vol
    db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?').run(Date.now());

    // Challenge 2 : le premier JWT n'ouvre pas les commandes de la Batmobile
    sendAccessToken(res, user, false);
    sendRefreshToken(res, user.id, crypto.randomUUID(), false);
    sendAlfredCode(user);

    res.json({ message: 'Connexion réussie' });
});

// 2. Rafraîchissement : échange un refreshToken valide contre un nouvel accessToken
router.post('/refresh', (req, res) => {
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ message: 'refreshToken manquant' });
    }

    const row = db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?').get(hashToken(refreshToken));

    // Absent de la base : supprimé lors d'une déconnexion, ou jamais émis par nous
    if (!row) {
        clearAuthCookies(res);
        return res.status(401).json({ message: 'refreshToken inconnu ou révoqué' });
    }

    if (row.expires_at < Date.now()) {
        db.prepare('DELETE FROM refresh_tokens WHERE id = ?').run(row.id);
        clearAuthCookies(res);
        return res.status(401).json({ message: 'refreshToken expiré' });
    }

    // Challenge 1 : un jeton déjà échangé ne devrait plus jamais revenir.
    // S'il revient, deux personnes en possèdent une copie (la victime et un espion
    // du Pingouin) et on ne sait pas laquelle est légitime : on révoque tout.
    if (row.used) {
        db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(row.user_id);
        console.warn(`ALERTE : refreshToken réutilisé pour l'utilisateur ${row.user_id}, tous ses appareils sont déconnectés`);
        clearAuthCookies(res);
        return res.status(401).json({ message: 'refreshToken déjà utilisé : toutes les sessions sont révoquées' });
    }

    // Relu en base pour que le nouveau JWT reflète un éventuel changement de rôle
    const user = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(row.user_id);
    const is2FAVerified = row.is_2fa_verified === 1;

    // Challenge 1 : rotation. L'ancien jeton est marqué comme utilisé plutôt que
    // supprimé, pour pouvoir reconnaître une tentative de réutilisation.
    db.prepare('UPDATE refresh_tokens SET used = 1 WHERE id = ?').run(row.id);
    sendRefreshToken(res, user.id, row.family_id, is2FAVerified);
    sendAccessToken(res, user, is2FAVerified);

    res.json({ message: 'accessToken renouvelé' });
});

// 3. Déconnexion : pas de checkJWT, l'accessToken a pu expirer entre-temps.
// Le DELETE en base révoque immédiatement ce refreshToken : même copié depuis un
// Bat-phone volé, il ne permet plus d'obtenir de jeton. L'accessToken déjà émis
// reste valable au pire 15 secondes, d'où sa durée de vie très courte.
router.post('/logout', (req, res) => {
    const refreshToken = req.cookies.refreshToken;
    const row = refreshToken
        ? db.prepare('SELECT family_id FROM refresh_tokens WHERE token_hash = ?').get(hashToken(refreshToken))
        : undefined;

    // On supprime aussi les anciens jetons de cette connexion, gardés par la
    // rotation pour détecter un vol : une fois déconnecté, ils ne servent plus.
    // Les autres appareils de l'utilisateur ne sont pas touchés.
    if (row) {
        db.prepare('DELETE FROM refresh_tokens WHERE family_id = ?').run(row.family_id);
    }

    clearAuthCookies(res);
    res.json({ message: 'Déconnexion réussie' });
});

// 4. Changement de mot de passe, réservé à un utilisateur connecté
router.post('/change-password', checkJWT, async (req, res) => {
    const { oldPassword, newPassword } = req.body || {};

    if (typeof oldPassword !== 'string' || typeof newPassword !== 'string') {
        return res.status(400).json({ message: 'Ancien et nouveau mot de passe requis' });
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);

    // 403 et non 401 : l'utilisateur est bien authentifié, sinon le frontend
    // croirait à un jeton expiré et lancerait un /refresh pour rien.
    if (!user || !(await bcrypt.compare(oldPassword, user.password))) {
        return res.status(403).json({ message: 'Ancien mot de passe incorrect' });
    }

    // Validation côté serveur : un contrôle dans le navigateur se contourne avec curl
    if (!STRONG_PASSWORD.test(newPassword)) {
        return res.status(400).json({
            message: 'Le mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial'
        });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hash, user.id);

    // Si l'ancien mot de passe avait fuité, les autres appareils connectés
    // sont peut-être ceux de l'attaquant : on ne garde que la session actuelle.
    const currentToken = req.cookies.refreshToken;
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ? AND token_hash != ?')
      .run(user.id, currentToken ? hashToken(currentToken) : '');

    res.json({ message: 'Mot de passe modifié' });
});

// 5. Challenge 2 : saisie du code d'Alfred pour obtenir un JWT avec is2FAVerified: true
router.post('/verify-2fa', checkJWT, (req, res) => {
    const { code } = req.body || {};
    const pending = db.prepare('SELECT * FROM codes_2fa WHERE user_id = ?').get(req.user.id);

    if (!pending || pending.expires_at < Date.now()) {
        return res.status(403).json({ message: 'Aucun code valide : reconnectez-vous pour en recevoir un nouveau' });
    }

    if (String(code) !== pending.code) {
        // Limite les essais : sans elle, on pourrait tester les 1 000 000 codes possibles
        if (pending.attempts + 1 >= CODE_2FA_MAX_ATTEMPTS) {
            db.prepare('DELETE FROM codes_2fa WHERE user_id = ?').run(req.user.id);
            return res.status(403).json({ message: 'Trop d\'essais : code annulé, reconnectez-vous' });
        }

        db.prepare('UPDATE codes_2fa SET attempts = attempts + 1 WHERE user_id = ?').run(req.user.id);
        return res.status(403).json({ message: 'Code incorrect' });
    }

    // Code à usage unique
    db.prepare('DELETE FROM codes_2fa WHERE user_id = ?').run(req.user.id);

    // L'état est mémorisé sur le refreshToken de cet appareil, pour que
    // les accessTokens émis par /refresh gardent is2FAVerified: true.
    const refreshToken = req.cookies.refreshToken;
    if (refreshToken) {
        db.prepare('UPDATE refresh_tokens SET is_2fa_verified = 1 WHERE token_hash = ?').run(hashToken(refreshToken));
    }

    sendAccessToken(res, req.user, true);
    res.json({ message: 'Double validation réussie' });
});

module.exports = router;
