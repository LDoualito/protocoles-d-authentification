// Donne le rôle ADMIN à un utilisateur déjà inscrit.
// Usage : node make-admin.js batman

const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, 'database.db'));
const username = process.argv[2];

const result = db.prepare("UPDATE users SET role = 'ADMIN' WHERE username = ?").run(username);

// changes = nombre de lignes modifiées
if (result.changes === 0) {
    console.log(`Utilisateur ${username} introuvable, inscrivez-le d'abord sur /register.html`);
} else {
    console.log(`${username} est maintenant ADMIN`);
}
