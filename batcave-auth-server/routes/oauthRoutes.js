const express = require('express')
const router = express.Router()
const oauthController = require('../controllers/oauthController')
const { checkAuthorizeParams } = require('../middlewares/checkAuthorizeParams')

router.get('/authorize', checkAuthorizeParams, oauthController.showLogin)
router.post('/authorize', checkAuthorizeParams, oauthController.login)
router.post('/token', oauthController.exchangeCode)

module.exports = router
