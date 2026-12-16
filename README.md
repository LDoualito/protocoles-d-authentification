# Protocoles d'authentification

Node.js 22.14 ou plus récent est nécessaire pour `better-sqlite3`.
Si `npm install` échoue sous Windows avec une erreur Visual Studio, utiliser
`npm install --ignore-scripts` : les versions déjà compilées sont dans les paquets.

## TP1 - `batcave-security` : authentification HTTP Basic

Les identifiants sont envoyés à chaque requête dans l'en-tête `Authorization`.

```bash
cd batcave-security
npm install
npm start          # http://localhost:3005
```

Un nouvel inscrit a le rôle `USER`. Pour accéder aux routes protégées, s'inscrire sur
`/register.html` puis donner le rôle `ADMIN` au compte :
```bash
node make-admin.js batman
```

| Route | Description |
|---|---|
| `POST /register` | Inscription, mot de passe haché avec bcrypt (409 si le pseudo existe) |
| `GET /bat-computer` | Page protégée (réservée aux ADMIN) |
| `GET /api/secrets` | Liste des gadgets en JSON |
| `GET /api/me` | Identité de l'utilisateur authentifié |
| `POST /api/reports` | Enregistre une note de mission liée à l'utilisateur |
| `GET /logout` | Force le navigateur à oublier les identifiants |

Bonus : rôle `ADMIN` (403 sinon), table `logs`, blocage 30 s après 3 échecs.

Test en ligne de commande :
```bash
curl -u "batman:gotham123" http://localhost:3005/api/secrets
```

## TP2 - `batcave-sessions` : sessions et cookies

Le serveur délivre un badge éphémère (cookie `bat_identity`) au lieu de redemander
les identifiants à chaque requête.

```bash
cd batcave-sessions
npm install
cp .env.example .env    # puis générer une vraie clé (commande indiquée dans le fichier)
npm run seed            # crée batman (ADMIN) et robin (USER)
npm start               # http://localhost:3006
```

Comptes de test : `batman` / `gotham123` (ADMIN) et `robin` / `nightwing2024`.

| Route | Description |
|---|---|
| `GET /auth/login` | Formulaire de connexion |
| `POST /auth/login` | Vérifie le mot de passe et régénère la session |
| `GET /bat-computer` | Page protégée par le middleware `isAuthenticated` |
| `GET /auth/logout` | Détruit la session et efface le cookie |
| `GET /admin/audit` | Journal des connexions (ADMIN uniquement) |

Bonus : sessions stockées dans SQLite (elles survivent à un redémarrage),
contrôle de l'empreinte IP + navigateur, table `connexions_audit`.

### Arborescence du TP2

```
batcave-sessions/
├── server.js              point d'entrée, aucune route
├── seed.js                crée les comptes de test
├── .env                   PORT et SESSION_SECRET (non versionné)
├── db/database.js         connexion SQLite et tables
├── middlewares/authCheck.js
├── routes/auth.js         /auth/login, /auth/logout
├── routes/batcave.js      /bat-computer, /admin/audit
└── views/login.html
```

## TP3 - `batcave-tokens` : JWT accessToken / refreshToken

Version du TP3 visible sur la branche `tp3` : le TP4 modifie ce même dossier.

Le serveur ne garde plus aucune session en mémoire : l'identité voyage dans un JWT
court (`token`, 15 s), renouvelé en arrière-plan grâce à un `refreshToken` opaque
(7 jours) stocké dans SQLite.

```bash
cd batcave-tokens
npm install
cp .env.example .env    # puis générer une vraie clé (commande indiquée dans le fichier)
npm run seed            # crée batman (ADMIN) et robin (USER)
npm start               # http://localhost:3007
```

Comptes de test : `batman` / `gotham123` (ADMIN) et `robin` / `nightwing2024`.

Schéma du flux (étape 1) : [`schema-flux-jwt.png`](schema-flux-jwt.png)

![Cycle de vie accessToken / refreshToken](schema-flux-jwt.png)

| Route | Description |
|---|---|
| `POST /api/auth/login` | Vérifie le mot de passe, dépose les cookies `token` et `refreshToken` |
| `POST /api/auth/refresh` | Échange un refreshToken valide contre un nouveau couple de jetons |
| `POST /api/auth/logout` | Supprime le refreshToken en base puis efface les cookies |
| `POST /api/auth/change-password` | Ancien mot de passe vérifié, nouveau validé selon l'ANSSI (protégée) |
| `POST /api/auth/verify-2fa` | Valide le code d'Alfred et émet un JWT `is2FAVerified: true` (protégée) |
| `GET /api/user/me` | Profil lu dans le JWT (cookie ou `Authorization: Bearer`) |
| `GET /api/user/secret-batmobile` | Réservée aux JWT `is2FAVerified: true` |

Côté navigateur, `public/dashboard.js` passe tous ses appels par `apiFetch()` :
sur un 401, la requête est mise en pause, `POST /api/auth/refresh` est appelé
en arrière-plan, puis la requête est rejouée. Si le rafraîchissement échoue,
retour à `login.html`.

Challenges :
1. **Rotation** : chaque `/refresh` marque l'ancien jeton `used` et en émet un nouveau.
   Un jeton déjà utilisé qui revient signale un vol : tous les refreshTokens de
   l'utilisateur sont supprimés.
2. **Double validation** : le code d'Alfred s'affiche dans la console du serveur à
   chaque connexion (6 chiffres, 5 minutes, 3 essais).
3. **Bat-armure** : `checkJWT()` accepte aussi l'en-tête `Authorization: Bearer`.
   Le jeton ne vit que 15 s, on l'enchaîne donc directement après le login :
   ```bash
   curl -s -c jar.txt -H 'Content-Type: application/json' \
        -d '{"username":"batman","password":"gotham123"}' http://localhost:3007/api/auth/login
   TOKEN=$(awk '$6=="token"{print $7}' jar.txt)
   curl -H "Authorization: Bearer $TOKEN" http://localhost:3007/api/user/me
   ```

### Arborescence du TP3

```
batcave-tokens/
├── server.js              point d'entrée, aucune route
├── seed.js                crée les comptes de test
├── .env                   PORT et JWT_SECRET (non versionné)
├── config/db.js           tables users, refresh_tokens, codes_2fa
├── middlewares/checkJWT.js
├── routes/auth.js         /api/auth/login, refresh, logout, change-password, verify-2fa
├── routes/user.js         /api/user/me, /api/user/secret-batmobile
└── public/                login.html/.js, dashboard.html/.js
```

## TP4 - `batcave-tokens` : helmet et double authentification (2FA)

Le mot de passe ne suffit plus : il faut aussi un code TOTP à 6 chiffres, généré par
une application comme Google Authenticator.

```bash
cd batcave-tokens
npm install
cp .env.example .env    # si ce n'est pas déjà fait, puis générer une vraie clé
rm -f database.db       # la base du TP3 n'a pas les nouvelles colonnes
npm run seed
npm start               # http://localhost:3007
```

| Route | Description |
|---|---|
| `POST /api/setup-2fa` | Vérifie le mot de passe, génère le secret et renvoie le QR code |
| `POST /api/confirm-2fa` | Vérifie le premier code et passe `two_factor_enabled` à 1 |
| `POST /api/auth/login` | 401 si mauvais mot de passe, 403 si 2FA non activée, sinon `requires2FA: true` |
| `POST /api/verify-2fa` | Vérifie le code TOTP et dépose les cookies `token` et `refreshToken` |
| `GET /api/user/secret-batmobile` | Demande le scope `batmobile:control` |
| `GET /api/user/armory` | Demande le scope `armory:weapons` |

- **Helmet** ajoute les en-têtes de sécurité (CSP, nosniff, X-Frame-Options...).
- **accessToken** : 15 minutes au lieu de 15 secondes.
- **`/api/setup-2fa`** redemande le mot de passe : `/login` refuse un compte sans 2FA,
  l'utilisateur n'a donc pas encore de jeton à ce moment-là.
- **Table `login_2fa`** : retient que le mot de passe vient d'être validé (5 minutes, 3 essais).
  Sans elle, le code à 6 chiffres suffirait pour se connecter.

Challenges :
1. **Vol de jetons** : déjà en place depuis le TP3 (colonne `used`).
2. **Scopes** : le JWT contient les droits de l'utilisateur, vérifiés par `checkScope()`.
   Batman peut tout faire, Robin reçoit un 403 sur la Batmobile et l'armurerie.

## TP5 - `batcave-oauth` : OAuth 2.0 et OpenID Connect

Plus aucun mot de passe dans l'application : l'identité est déléguée à Google, GitHub
et Facebook. Flux *Authorization Code* + PKCE codé sans librairie d'authentification
(Express, `fetch` et `crypto`).

```bash
cd batcave-oauth
npm install
cp .env.example .env    # puis générer SESSION_SECRET et compléter les client ID / secrets
npm start               # http://localhost:3000
```

### Créer les applications chez les fournisseurs

| Fournisseur | Console | URI de redirection |
|---|---|---|
| Google | [Google Cloud Console](https://console.cloud.google.com) | `http://localhost:3000/api/auth/callback/google` |
| GitHub | [Developer Settings > OAuth Apps](https://github.com/settings/developers) | `http://localhost:3000/api/auth/callback/github` |
| Facebook | [Meta for Developers](https://developers.facebook.com/apps) | `http://localhost:3000/api/auth/callback/facebook` |

Un fournisseur sans identifiants dans le `.env` affiche « pas encore configuré », les
autres fonctionnent quand même. Pour Google, ajouter son adresse dans les utilisateurs de test.

| | Google | GitHub | Facebook |
|---|---|---|---|
| Protocole | OIDC | OAuth 2.0 | OIDC + API Graph |
| Scopes | `openid profile email` | `read:user user:email` | `openid public_profile email` |
| Profil lu dans | le jeton d'identité | `/user` et `/user/emails` | `/me?fields=id,name,email` |

| Route | Description |
|---|---|
| `GET /api/auth/login/:provider` | Crée `state`, `nonce` et PKCE, puis redirige vers le fournisseur |
| `GET /api/auth/callback/:provider` | Vérifie le `state`, échange le code, enregistre l'utilisateur |
| `GET /api/auth/dashboard` | Page protégée |
| `GET /api/auth/logout` | Détruit la session |
| `GET /missions` | Bonus : missions lues sur le port 5000 |

- **Base de données** : la clé primaire de `users` est `(provider, id)`, comme le `ON CONFLICT`.
  L'email n'est pas `UNIQUE` : on peut avoir la même adresse chez Google et chez GitHub.
- **`state`** : enregistré en base et dans la session du navigateur, valable 10 minutes, utilisé une fois.
- **Annulation** : `?error=access_denied` redirige vers `error.html`.
- **Limites de l'IA** (étape 2) : en commentaire dans `config/providers.js`.

### Bonus : Bat-Auth, notre propre fournisseur d'identité

| Dossier | Port | Rôle |
|---|---|---|
| `batcave-oauth` | 3000 | Application cliente |
| `batcave-auth-server` | 4000 | Serveur d'autorisation : `GET /authorize`, `POST /token` |
| `batcave-resource-server` | 5000 | Serveur de ressources : `GET /api/missions` |

Préparer les deux serveurs (une seule fois), puis compléter les `.env` :
```bash
cd batcave-auth-server && npm install && cp .env.example .env && npm run seed
cd ../batcave-resource-server && npm install && cp .env.example .env
```

Ensuite, `npm start` dans chacun des trois dossiers, un terminal par serveur.

Deux secrets sont partagés entre les `.env` :
- `JWT_SECRET` : le même sur les ports 4000 et 5000 ;
- `CLIENT_SECRET` (port 4000) : le même que `BATAUTH_CLIENT_SECRET` (port 3000).

Comptes de test : `batman@batcave.com` / `gotham123` et `robin@batcave.com` / `nightwing2024`.

### Arborescence du TP5

```
batcave-oauth/
├── server.js
├── config/db.js           tables oauth_sessions et users
├── config/providers.js    réglages des fournisseurs
├── routes/                authRoutes.js, missionRoutes.js
├── controllers/           authController.js, missionController.js
├── services/              cryptoService.js (PKCE), oauthService.js (appels aux fournisseurs)
├── models/userModel.js    requêtes SQL
├── middlewares/authCheck.js
└── public/                index.html, error.html/.js, style.css
```
