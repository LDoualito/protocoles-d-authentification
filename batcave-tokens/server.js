// Point d'entrée : il ne contient aucune route.
// Il configure Express puis branche les routeurs. Plus de session en RAM :
// l'identité voyage dans le JWT, le serveur ne garde rien en mémoire.

require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');

const authRouter = require('./routes/auth');
const userRouter = require('./routes/user');

if (!process.env.JWT_SECRET) {
    console.error('JWT_SECRET manquant : copier .env.example en .env et générer une clé');
    process.exit(1);
}

const app = express();
const PORT = process.env.PORT;

app.use(express.json());
app.use(cookieParser()); // remplit req.cookies, lu par checkJWT et /refresh

// login.html, dashboard.html et leurs scripts. Le dashboard n'est pas protégé
// côté serveur : c'est dashboard.js qui gère l'expiration via /refresh.
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api/auth', authRouter);
app.use('/api/user', userRouter);

app.get('/', (req, res) => {
    res.redirect('/dashboard.html');
});

app.listen(PORT, () => {
    console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
