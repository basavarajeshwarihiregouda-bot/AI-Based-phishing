// ===== AUTH MODULE =====
const API_BASE = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
    ? 'http://127.0.0.1:5000'
    : 'https://phishing-detection-project-1-ysuh.onrender.com';

let currentUser = null;

export async function authenticate(username, password) {
    const res = await fetch(`${API_BASE}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok) {
        currentUser = { username, role: data.role };
        return currentUser;
    }
    throw { message: data.message || "Invalid credentials", lockout: data.lockout, remaining: data.remaining };
}

export async function register(username, password, email) {
    try {
        const res = await fetch(`${API_BASE}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password, email })
        });
        
        const data = await res.json();
        
        if (res.ok) {
            currentUser = { username, role: data.role };
            return { success: true, user: currentUser };
        } else {
            return { success: false, message: data.message || "Registration failed" };
        }
    } catch (err) {
        console.error("Registration error:", err);
        return { success: false, message: "Network error" };
    }
}

export function logout() {
    currentUser = null;
}

export function getCurrentUser() {
    return currentUser;
}

export async function resetPassword(username, password) {
    const res = await fetch(`${API_BASE}/reset_password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });
    if (!res.ok) {
        const data = await res.json();
        throw new Error(data.message || "Reset failed");
    }
    return await res.json();
}

