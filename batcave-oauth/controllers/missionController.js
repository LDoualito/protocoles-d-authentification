const escapeHtml = require('../utils/escapeHtml')

// Bonus : missions du port 5000
async function showMissions (req, res) {
  // Pas connecté avec Bat-Auth
  if (!req.session.accessToken) {
    return res.redirect('/error.html?reason=batauth_required')
  }

  try {
    // Le jeton reste côté serveur
    const response = await fetch(process.env.MISSIONS_ENDPOINT, {
      headers: { Authorization: `Bearer ${req.session.accessToken}` }
    })

    // Jeton expiré
    if (response.status === 401) {
      return res.redirect('/error.html?reason=token_expired')
    }
    if (!response.ok) {
      throw new Error(`Erreur ${response.status} du serveur de ressources`)
    }

    const data = await response.json()

    const rows = data.missions.map(mission => `
      <tr>
        <td>${escapeHtml(mission.nom)}</td>
        <td>${escapeHtml(mission.lieu)}</td>
        <td>${escapeHtml(mission.statut)}</td>
      </tr>
    `).join('')

    res.send(`
      <!DOCTYPE html>
      <html lang="fr">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Missions</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
      </head>
      <body class="container py-5">
        <h1>Missions de la Batcave</h1>
        <table class="table table-striped">
          <thead>
            <tr><th>Mission</th><th>Lieu</th><th>Statut</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
        <a class="btn btn-dark" href="/api/auth/dashboard">Retour</a>
      </body>
      </html>
    `)
  } catch (error) {
    console.error(error)
    res.redirect('/error.html?reason=server_error')
  }
}

module.exports = { showMissions }
