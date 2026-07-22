// Configuration des 3 fournisseurs OAuth2 / OpenID Connect.
// Pour chacun on décrit : ses URLs officielles, les permissions demandées (scope)
// et comment lire l'identité renvoyée (id, nom, email).
// Les identifiants secrets (client_id / client_secret) viennent du fichier .env.

const BASE_URL = process.env.BASE_URL || 'http://localhost:4200';

const providers = {
  google: {
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userUrl: 'https://www.googleapis.com/oauth2/v2/userinfo',
    scope: 'openid email profile',
    // Google renvoie { id, name, email }
    getProfile: (data) => ({ id: String(data.id), name: data.name, email: data.email })
  },
  github: {
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    authUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    userUrl: 'https://api.github.com/user',
    scope: 'read:user user:email',
    // GitHub renvoie { id, login, email }
    getProfile: (data) => ({ id: String(data.id), name: data.login, email: data.email })
  },
  discord: {
    clientId: process.env.DISCORD_CLIENT_ID,
    clientSecret: process.env.DISCORD_CLIENT_SECRET,
    authUrl: 'https://discord.com/api/oauth2/authorize',
    tokenUrl: 'https://discord.com/api/oauth2/token',
    userUrl: 'https://discord.com/api/users/@me',
    scope: 'identify email',
    // Discord renvoie { id, username, email }
    getProfile: (data) => ({ id: String(data.id), name: data.username, email: data.email })
  }
};

// L'adresse de retour est toujours de la forme : /auth/oauth/<fournisseur>/callback
function getRedirectUri(provider) {
  return `${BASE_URL}/auth/oauth/${provider}/callback`;
}

module.exports = { providers, getRedirectUri };
