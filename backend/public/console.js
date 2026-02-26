/**
 * Developer Console Logic (Minimalist Registration Only)
 */

document.addEventListener('DOMContentLoaded', () => {
    setupRegistration();
    setupUserManagement();
});

const API_BASE = 'http://localhost:3001';

/**
 * Handle new application registration
 */
function setupRegistration() {
    const form = document.getElementById('registration-form');
    const resultEl = document.getElementById('registration-result');
    const credentialsEl = document.getElementById('credentials-display');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const formData = new FormData(form);
        const name = formData.get('name');
        const redirect_uri = formData.get('redirect_uri');
        const scopes = Array.from(formData.getAll('scopes'));

        try {
            const response = await fetch(`${API_BASE}/api/clients/register`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name,
                    redirect_uris: [redirect_uri],
                    allowed_scopes: scopes
                })
            });

            const data = await response.json();

            if (response.ok) {
                // Show result clearly for manual copying
                credentialsEl.textContent =
                    `CLIENT_ID=${data.client_id}
CLIENT_SECRET=${data.client_secret}
REDIRECT_URI=${data.redirect_uris[0]}`;

                resultEl.style.display = 'block';
                form.reset();

                // Scroll to result
                resultEl.scrollIntoView({ behavior: 'smooth' });
            } else {
                alert(`Error: ${data.error_description || data.error}`);
            }

        } catch (err) {
            console.error('Registration failed:', err);
            alert('Failed to register application. Check console for details.');
        }
    });
}
/**
 * Handle user management (Admin)
 */
function setupUserManagement() {
    const userForm = document.getElementById('user-registration-form');
    const userResultEl = document.getElementById('user-result');
    const usersDisplay = document.getElementById('users-display');

    // Load initial users
    loadUsers();

    userForm.addEventListener('submit', async (e) => {
        e.preventDefault();

        const formData = new FormData(userForm);
        const username = formData.get('username');
        const password = formData.get('password');
        const email = formData.get('email');

        try {
            const response = await fetch(`${API_BASE}/api/admin/users/register`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password, email })
            });

            const data = await response.json();

            if (response.ok) {
                userResultEl.innerHTML = `<div class="success-badge">User Created: ${data.username}</div>`;
                userResultEl.style.display = 'block';
                userForm.reset();
                loadUsers(); // Refresh list
            } else {
                alert(`Error: ${data.error_description || data.error}`);
            }
        } catch (err) {
            console.error('User creation failed:', err);
            alert('Failed to create user.');
        }
    });

    async function loadUsers() {
        try {
            const response = await fetch(`${API_BASE}/api/admin/users`);
            const users = await response.json();

            usersDisplay.innerHTML = users.map(user => `
                <div class="user-item">
                    <strong>${user.username}</strong>
                    <span>${user.email || 'No email'}</span>
                    <div style="font-size: 10px; color: #999; margin-top: 5px;">ID: ${user.id}</div>
                </div>
            `).join('');
        } catch (err) {
            console.error('Failed to load users:', err);
            usersDisplay.innerHTML = '<p style="color: #ea4335; font-size: 13px;">Error loading users.</p>';
        }
    }
}
