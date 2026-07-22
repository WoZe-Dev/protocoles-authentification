const form = document.getElementById('register-form');
const message = document.getElementById('message');

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  message.textContent = '';
  message.className = 'text-center mt-3';

  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;

  try {
    const response = await fetch('/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });

    const data = await response.json();

    if (response.ok) {
      message.classList.add('text-success');
      message.textContent = 'Inscription réussie ! Redirection vers la connexion...';
      setTimeout(() => { window.location.href = '/auth/login'; }, 1500);
    } else {
      message.classList.add('text-warning');
      message.textContent = data.error;
    }
  } catch (error) {
    message.classList.add('text-danger');
    message.textContent = 'Erreur de connexion au serveur';
  }
});
