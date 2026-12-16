// Messages possibles
const messages = {
  access_denied: 'Vous avez annulé la connexion.',
  provider_error: 'Le fournisseur d\'identité a renvoyé une erreur.',
  invalid_state: 'Cette demande de connexion est invalide ou a expiré. Recommencez.',
  unknown_provider: 'Ce fournisseur d\'identité n\'existe pas.',
  not_configured: 'Ce fournisseur d\'identité n\'est pas encore configuré.',
  batauth_required: 'Les missions demandent une connexion via Bat-Auth.',
  token_expired: 'Votre accès aux missions a expiré. Reconnectez-vous via Bat-Auth.',
  server_error: 'La connexion a échoué. Réessayez dans un instant.'
}

const reason = new URLSearchParams(window.location.search).get('reason')

if (messages[reason]) {
  document.getElementById('message').textContent = messages[reason]
}
