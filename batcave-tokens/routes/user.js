// Routeur des données protégées, monté sur '/api/user' dans server.js.

const express = require('express');
const { checkJWT, require2FA } = require('../middlewares/checkJWT');

const router = express.Router();

// Profil de l'utilisateur, lu directement dans le JWT vérifié par checkJWT.
// Challenge 3 : fonctionne aussi avec l'en-tête Authorization: Bearer (Bat-armure).
router.get('/me', checkJWT, (req, res) => {
    const { id, username, role, is2FAVerified, exp } = req.user;

    // exp est en secondes dans un JWT, le frontend l'affiche en heure locale
    res.json({ id, username, role, is2FAVerified, expiresAt: exp * 1000 });
});

// Challenge 2 : commandes critiques, accessibles seulement après le code d'Alfred
router.get('/secret-batmobile', checkJWT, require2FA, (req, res) => {
    res.json({
        message: 'Commandes de la Batmobile déverrouillées',
        commandes: ['Mode furtif', 'Bouclier blindé', 'Éjection du siège passager']
    });
});

module.exports = router;
