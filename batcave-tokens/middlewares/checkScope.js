// TP4, challenge 2 : vérifie que le JWT contient le droit demandé.
// À placer après checkJWT, qui remplit req.user.
// On répond 403 et non 401 : le jeton est bon, inutile que le frontend tente un /refresh.
function checkScope(requiredScope) {
    return (req, res, next) => {
        if (!req.user.scopes.includes(requiredScope)) {
            return res.status(403).json({ message: `Accès refusé : droit ${requiredScope} requis` });
        }

        next();
    };
}

module.exports = { checkScope };
