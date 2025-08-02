import { Router } from 'express';
import pool from '../db';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { authenticateToken } from '../middleware/authMiddleware';

const router = Router();

// 🧪 Test DB
router.get('/test', async (req, res) => {
  try {
    const result = await pool.query('SELECT NOW()');
    res.json(result.rows[0]);
  } catch (err) {
    console.error('🔥 ERREUR DB →', err);
    res.status(500).json({ error: 'Database error' });
  }
});

// 🔐 Register
router.post('/register', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'email and password are required' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);

    const result = await pool.query(
      'INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *',
      [email, hashedPassword]
    );

    const { password: _, ...userSansMdp } = result.rows[0];
    res.status(201).json(userSansMdp);
  } catch (err) {
    console.error('🔥 ERREUR REGISTER →', err);
    res.status(500).json({ error: 'Error creating user' });
  }
});

// 🔐 Login
router.post('/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'email and password are required' });
  }

  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const user = result.rows[0];

    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET as string,
      { expiresIn: '1h' }
    );

    const { password: _, ...userSansMdp } = user;
    res.json({ user: userSansMdp, token });
  } catch (err) {
    console.error('🔥 ERREUR LOGIN →', err);
    res.status(500).json({ error: 'Erreur lors de la connexion' });
  }
});

// 🔒 Me (profil protégé)
router.get('/me', authenticateToken, (req, res) => {
  res.json({ user: req.user });
});

export default router;
