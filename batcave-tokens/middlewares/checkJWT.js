const jwt = require('jsonwebtoken');

// Challenge 3 : la Bat-armure ne gère pas les cookies, elle envoie le jeton
// dans l'en-tête "Authorization: Bearer <JWT>". Le navigateur, lui, utilise le cookie token.
function getAccessToken(req) {
    const header = req.headers.authorization;

    if (header && header.startsWith('Bearer ')) {
        return header.slice('Bearer '.length);
    }

    return req.cookies.token;
}

// Aucune requête en base ici : la signature du JWT suffit à prouver
// l'identité, c'est tout l'intérêt du modèle stateless.
function checkJWT(req, res, next) {
    const token = getAccessToken(req);

    // Le cookie token a la même durée de vie que le JWT : une fois expiré,
    // le navigateur ne l'envoie plus et on tombe dans ce cas.
    if (!token) {
        return res.status(401).json({ message: 'accessToken manquant ou expiré' });
    }

    try {
        // algorithms est imposé pour refuser un jeton signé avec un autre algorithme (ex. "none")
        req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    } catch (err) {
        return res.status(401).json({ message: 'accessToken invalide ou expiré' });
    }

    next();
}

// Challenge 2 : un JWT valide ne suffit pas, il faut aussi avoir saisi le code d'Alfred.
// On répond 403 et non 401 : le jeton est bon, inutile que le frontend tente un /refresh.
function require2FA(req, res, next) {
    if (req.user.is2FAVerified !== true) {
        return res.status(403).json({
            code: '2FA_REQUIRED',
            message: "Double validation requise : saisissez le code envoyé par Alfred"
        });
    }

    next();
}

module.exports = { checkJWT, require2FA };
