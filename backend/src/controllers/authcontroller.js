import { pool } from '../config/db.js';
import bcrypt from 'bcryptjs';
import { issueJWT, setAuthCookie } from '../middleware/auth.js';

export async function register(req, res) {
  const { email, username, password } = req.body;
  if (!email || !username || !password) {
    return res.status(400).json({ error: 'email, username, password are required' });
  }
  try {
    const [e1] = await pool.query('SELECT 1 FROM users WHERE email = ? LIMIT 1', [email]);
    if (e1.length) return res.status(400).json({ error: 'Email already registered' });

    const [e2] = await pool.query('SELECT 1 FROM users WHERE username = ? LIMIT 1', [username]);
    if (e2.length) return res.status(400).json({ error: 'Username already taken' });

    const password_hash = await bcrypt.hash(password, 12);

    const [result] = await pool.query(
      'INSERT INTO users (email, username, password_hash, created_at) VALUES (?, ?, ?, NOW(6))',
      [email, username, password_hash]
    );

    const userId = result.insertId;
    const token = issueJWT({ sub: userId, email, username });
    setAuthCookie(res, token);
    return res.status(201).json({ id: userId, email, username });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function login(req, res) {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password are required' });
  try {
    const [rows] = await pool.query(
      'SELECT user_id AS id, username, email, password_hash FROM users WHERE email = ? LIMIT 1',
      [email]
    );
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });

    const u = rows[0];
    const ok = await bcrypt.compare(password, u.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    await pool.query('UPDATE users SET last_login = NOW(6) WHERE user_id = ?', [u.id]);

    const token = issueJWT({ sub: u.id, email: u.email, username: u.username });
    setAuthCookie(res, token);
    return res.json({ id: u.id, email: u.email, username: u.username });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function me(req, res) {
  res.json({ id: req.user.sub, email: req.user.email, username: req.user.username });
}

export async function logout(_req, res) {
  res.clearCookie('token');
  res.status(204).end();
}
