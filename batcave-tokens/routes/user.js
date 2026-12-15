// Routeur des données protégées, monté sur '/api/user' dans server.js.

const express = require('express');
const { checkJWT } = require('../middlewares/checkJWT');
const { checkScope } = require('../middlewares/checkScope');

const router = express.Router();

// Profil de l'utilisateur, lu directement dans le JWT vérifié par checkJWT.
// TP3, challenge 3 : fonctionne aussi avec l'en-tête Authorization: Bearer (Bat-armure).
router.get('/me', checkJWT, (req, res) => {
    const { id, username, role, scopes, exp } = req.user;

    // exp est en secondes dans un JWT, le frontend l'affiche en heure locale
    res.json({ id, username, role, scopes, expiresAt: exp * 1000 });
});

// TP4, challenge 2 : chaque route demande un droit précis
router.get('/secret-batmobile', checkJWT, checkScope('batmobile:control'), (req, res) => {
    res.json({
        message: 'Commandes de la Batmobile déverrouillées',
        contenu: ['Mode furtif', 'Bouclier blindé', 'Éjection du siège passager']
    });
});

router.get('/armory', checkJWT, checkScope('armory:weapons'), (req, res) => {
    res.json({
        message: 'Armurerie ouverte',
        contenu: ['Batarang', 'Grappin', 'Spray anti-requins']
    });
});

module.exports = router;
