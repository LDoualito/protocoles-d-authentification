// Routeur de la double authentification (TP4), monté sur '/api' dans server.js.

const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const qrcode = require('qrcode');
const { authenticator } = require('@otplib/preset-v11');
const { db } = require('../config/db');
const { sendAccessToken, sendRefreshToken } = require('../utils/tokens');

const router = express.Router();

const MAX_ATTEMPTS = 3;

// 1. Initialisation : génère le secret et le QR code à scanner.
// /login refuse un compte sans 2FA, donc l'utilisateur n'a pas encore de jeton ici :
// on lui redemande son premier facteur (le mot de passe).
router.post('/setup-2fa', async (req, res) => {
    const { username, password } = req.body || {};

    if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ message: 'Nom d\'utilisateur et mot de passe requis' });
    }

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ message: 'Identifiants invalides' });
    }

    // Sans ce contrôle, un pirate qui connaît le mot de passe pourrait
    // remplacer le secret par le sien et contourner la 2FA.
    if (user.two_factor_enabled === 1) {
        return res.status(409).json({ message: 'La 2FA est déjà activée sur ce compte' });
    }

    const secret = authenticator.generateSecret();

    // otpauth://totp/Batcave:batman?secret=...&issuer=Batcave
    const otpauth = authenticator.keyuri(user.username, 'Batcave', secret);

    // Secret en attente : two_factor_enabled reste à 0 tant qu'il n'est pas confirmé
    db.prepare('UPDATE users SET two_factor_secret = ? WHERE id = ?').run(secret, user.id);

    const qrCode = await qrcode.toDataURL(otpauth);
    res.json({ qrCode, secret });
});

// 2. Confirmation : le premier code prouve que le téléphone est bien synchronisé
router.post('/confirm-2fa', (req, res) => {
    const { username, code } = req.body || {};

    if (typeof username !== 'string' || typeof code !== 'string') {
        return res.status(400).json({ message: 'Nom d\'utilisateur et code requis' });
    }

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    // Déjà activée : sinon on pourrait tester des codes ici sans limite d'essais
    if (user && user.two_factor_enabled === 1) {
        return res.status(409).json({ message: 'La 2FA est déjà activée sur ce compte' });
    }

    if (!user || !user.two_factor_secret || !authenticator.check(code, user.two_factor_secret)) {
        return res.status(401).json({ message: 'Code incorrect ou expiré, activation annulée' });
    }

    db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id);
    res.json({ message: 'La 2FA est activée, vous pouvez vous connecter' });
});

// 3. Second verrou : vérifie le code TOTP puis dépose enfin les deux cookies
router.post('/verify-2fa', (req, res) => {
    const { username, code } = req.body || {};

    if (typeof username !== 'string' || typeof code !== 'string') {
        return res.status(400).json({ message: 'Nom d\'utilisateur et code requis' });
    }

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    const pending = user
        ? db.prepare('SELECT * FROM login_2fa WHERE user_id = ?').get(user.id)
        : undefined;

    // Pas de ligne : le mot de passe n'a pas été validé par /login juste avant.
    // Sans ce contrôle, le code à 6 chiffres suffirait pour se connecter.
    if (!pending || pending.expires_at < Date.now()) {
        return res.status(401).json({ message: 'Saisissez d\'abord votre mot de passe' });
    }

    if (!authenticator.check(code, user.two_factor_secret)) {
        // Limite les essais : sans elle, on pourrait tester les 1 000 000 codes possibles
        if (pending.attempts + 1 >= MAX_ATTEMPTS) {
            db.prepare('DELETE FROM login_2fa WHERE user_id = ?').run(user.id);
            return res.status(401).json({ message: 'Trop d\'essais : reconnectez-vous' });
        }

        db.prepare('UPDATE login_2fa SET attempts = attempts + 1 WHERE user_id = ?').run(user.id);
        return res.status(401).json({ message: 'Code incorrect ou expiré' });
    }

    db.prepare('DELETE FROM login_2fa WHERE user_id = ?').run(user.id);

    // Ménage : les jetons expirés ne servent plus, même pour détecter un vol
    db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?').run(Date.now());

    sendAccessToken(res, user);
    sendRefreshToken(res, user.id, crypto.randomUUID());

    res.json({ message: 'Connexion réussie' });
});

module.exports = router;
