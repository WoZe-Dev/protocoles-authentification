const express = require('express');
const path = require('path');
const fs = require('fs');
const { checkJWT } = require('../middlewares/authCheck');

const router = express.Router();

const gadgets = [
  { name: 'Batarang', desc: 'Arme de jet en forme de chauve-souris' },
  { name: 'Grappin', desc: 'Permet de se hisser sur les toits de Gotham' },
  { name: 'Batmobile', desc: 'Véhicule blindé ultra rapide' },
  { name: 'Bat-Signal', desc: "Projecteur d'appel du justicier" },
  { name: 'Fumigène', desc: 'Disparition tactique instantanée' },
  { name: 'Cape', desc: 'Permet le vol plané' }
];

router.get('/bat-computer', checkJWT, (req, res) => {
  const template = fs.readFileSync(path.join(__dirname, '..', 'views', 'bat-computer.html'), 'utf-8');
  // req.user provient du JWT validé par checkJWT (id, username, role)
  const html = template.replace('{{username}}', req.user.username);
  res.send(html);
});

router.get('/api/secrets', checkJWT, (req, res) => {
  res.json(gadgets);
});

module.exports = router;
