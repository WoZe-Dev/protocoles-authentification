// Charge l'arsenal depuis la route protégée (le cookie JWT est envoyé automatiquement)
async function loadArsenal() {
  const response = await fetch('/api/secrets');
  if (!response.ok) return;
  const gadgets = await response.json();
  const container = document.getElementById('arsenal');
  gadgets.forEach((gadget) => {
    const col = document.createElement('div');
    col.className = 'col';
    // arsenal-card : forme biseautée définie dans style.css
    const card = document.createElement('div');
    card.className = 'arsenal-card';
    const title = document.createElement('h5');
    title.textContent = gadget.name; // textContent : neutralise tout code (parade XSS)
    const desc = document.createElement('p');
    desc.textContent = gadget.desc;
    card.appendChild(title);
    card.appendChild(desc);
    col.appendChild(card);
    container.appendChild(col);
  });
}

loadArsenal();

// Déconnexion : POST /auth/logout révoque le refresh token puis on revient au login
document.getElementById('logout-btn').addEventListener('click', async () => {
  await fetch('/auth/logout', { method: 'POST' });
  window.location.href = '/auth/login';
});
