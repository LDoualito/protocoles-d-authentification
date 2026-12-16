const express = require('express')
const router = express.Router()
const authController = require('../controllers/authController')
const { isAuthenticated, checkProvider } = require('../middlewares/authCheck')

// google, github, facebook ou batauth
router.get('/login/:provider', checkProvider, authController.redirectToProvider)
router.get('/callback/:provider', checkProvider, authController.handleCallback)

router.get('/dashboard', isAuthenticated, authController.showDashboard)
router.get('/logout', authController.logout)

module.exports = router
