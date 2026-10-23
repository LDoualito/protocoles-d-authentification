document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;

    // Les deux jetons arrivent dans des cookies httpOnly : ce script ne les voit
    // jamais, le navigateur les renverra tout seul aux requêtes suivantes.
    const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });

    if (res.ok) {
        window.location.href = '/dashboard.html';
        return;
    }

    const data = await res.json();
    document.getElementById('message').textContent = data.message;
});
