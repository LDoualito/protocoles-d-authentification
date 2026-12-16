// Serveur d'autorisation (port 4000)

require('dotenv').config()

const express = require('express')
const helmet = require('helmet')

const oauthRoutes = require('./routes/oauthRoutes')

if (!process.env.JWT_SECRET || !process.env.CLIENT_SECRET) {
  console.error('JWT_SECRET ou CLIENT_SECRET manquant : copier .env.example en .env et générer les clés')
  process.exit(1)
}

const app = express()
const PORT = process.env.PORT

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      // Autorise la redirection vers le port 3000
      formAction: ["'self'", process.env.CLIENT_ORIGIN]
    }
  }
}))

app.use(express.urlencoded({ extended: false }))

app.use('/', oauthRoutes)

app.listen(PORT, () => {
  console.log(`Serveur d'autorisation sur http://localhost:${PORT}`)
})
