const jwt = require('jsonwebtoken');

// Vigile de vérification du JWT sur les routes protégées
function checkJWT(req, res, next) {
  // Le jeton d'accès est stocké dans le cookie 'token' (lu grâce à cookie-parser)
  const token = req.cookies && req.cookies.token;

  if (!token) {
    return res.status(401).json({ error: 'Accès refusé. Aucun jeton fourni.' });
  }

  try {
    // jwt.verify décode le jeton ET vérifie sa signature avec le JWT_SECRET.
    // Si le jeton est falsifié ou expiré, une erreur est levée -> 401.
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // On injecte les données du payload (id, username) dans la requête
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Jeton invalide ou expiré.' });
  }
}

module.exports = { checkJWT };
