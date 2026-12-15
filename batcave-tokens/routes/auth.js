// Routeur d'authentification, monté sur '/api/auth' dans server.js.

const express = require('express');
const bcrypt = require('bcrypt');
const { db } = require('../config/db');
const { checkJWT } = require('../middlewares/checkJWT');
const { hashToken, sendAccessToken, sendRefreshToken, clearAuthCookies } = require('../utils/tokens');

const router = express.Router();

const LOGIN_2FA_TTL = 5 * 60 * 1000; // 5 minutes pour saisir le code TOTP après le mot de passe

// ANSSI : 12 caractères minimum, avec au moins 1 minuscule, 1 majuscule,
// 1 chiffre et 1 caractère spécial (tout ce qui n'est ni lettre ni chiffre).
const STRONG_PASSWORD = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/;

// 1. Connexion, premier verrou : vérifie le mot de passe mais ne donne aucun jeton.
// Les cookies sont déposés par /api/verify-2fa, une fois le code TOTP validé.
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

    // TP4 : la 2FA est obligatoire, aucun jeton n'est distribué sans elle
    if (user.two_factor_enabled === 0) {
        return res.status(403).json({
            code: '2FA_SETUP_REQUIRED',
            message: 'Accès refusé : vous devez activer la double authentification'
        });
    }

    // On retient que le mot de passe est bon, /api/verify-2fa le vérifiera
    db.prepare(`
        INSERT OR REPLACE INTO login_2fa (user_id, expires_at, attempts)
        VALUES (?, ?, 0)
    `).run(user.id, Date.now() + LOGIN_2FA_TTL);

    res.json({
        requires2FA: true,
        message: 'Étape 1 validée. Veuillez fournir votre code TOTP.',
        username: user.username
    });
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

    // Challenge 1 : rotation. L'ancien jeton est marqué comme utilisé plutôt que
    // supprimé, pour pouvoir reconnaître une tentative de réutilisation.
    db.prepare('UPDATE refresh_tokens SET used = 1 WHERE id = ?').run(row.id);
    sendRefreshToken(res, user.id, row.family_id);
    sendAccessToken(res, user);

    res.json({ message: 'accessToken renouvelé' });
});

// 3. Déconnexion : pas de checkJWT, l'accessToken a pu expirer entre-temps.
// Le DELETE en base révoque immédiatement ce refreshToken : même copié depuis un
// Bat-phone volé, il ne permet plus d'obtenir de jeton. L'accessToken déjà émis
// reste valable au pire 15 minutes, d'où sa durée de vie courte.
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

module.exports = router;
