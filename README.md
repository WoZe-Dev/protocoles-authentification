# Batcave Security

Partiel  : Protocoles d'authentification - 4IW2 - Ilia  choumitzky 

## Installation

```bash
# installer les dépendances
npm install
```

```bash
# créer le fichier de configuration à partir de l'exemple
cp .env.example .env
```

Remplir ensuite les valeurs dans `.env` (au minimum `JWT_SECRET`).

```bash
# générer une clé aléatoire pour JWT_SECRET
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

## Lancement

```bash
# démarrer le serveur
npm start
```

Le serveur est disponible sur http://localhost:4200
