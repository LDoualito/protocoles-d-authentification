const escapeHtml = require('../utils/escapeHtml')

// Sans "action", le formulaire garde les paramètres de l'URL
function renderLoginPage (cancelUrl, message = '') {
  return `
    <!DOCTYPE html>
    <html lang="fr">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>Bat-Auth</title>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body class="container py-5">
      <h1>Bat-Auth</h1>
      <p>L'application <strong>Batcave</strong> souhaite connaître votre identité et lire vos missions.</p>

      <form method="POST" class="col-md-4">
        <div class="mb-3">
          <label for="email" class="form-label">Email</label>
          <input type="email" class="form-control" id="email" name="email" required>
        </div>
        <div class="mb-3">
          <label for="password" class="form-label">Mot de passe</label>
          <input type="password" class="form-control" id="password" name="password" required>
        </div>
        <button type="submit" class="btn btn-dark">Se connecter et autoriser</button>
        <a class="btn btn-outline-dark" href="${escapeHtml(cancelUrl)}">Annuler</a>
        <p class="mt-3 text-danger">${escapeHtml(message)}</p>
      </form>
    </body>
    </html>
  `
}

module.exports = renderLoginPage
