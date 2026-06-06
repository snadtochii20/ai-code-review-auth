const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const users = [];

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_key_change_in_production';
const TOKEN_EXPIRES_IN = '1h';
const SALT_ROUNDS = 10;

function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPassword(password) {
  return typeof password === 'string' && password.length >= 8;
}

async function hashPass(password) {
  return bcrypt.hash(password, SALT_ROUNDS);
}

async function comparePassword(password, hashedPassword) {
  return bcrypt.compare(password, hashedPassword);
}

async function register(email, password, name) {
  if (!isValidEmail(email)) {
    return { success: false, error: 'Invalid email' };
  }

  if (!isValidPassword(password)) {
    return { success: false, error: 'Password must be at least 8 characters' };
  }

  if (!name || typeof name !== 'string') {
    return { success: false, error: 'Invalid name' };
  }

  const existing = users.find(u => u.email === email);

  if (existing) {
    return { success: false, error: 'User already exists' };
  }

  const hashedPassword = await hashPass(password);

  const user = {
    id: users.length + 1,
    email,
    password: hashedPassword,
    name,
    role: 'user'
  };

  users.push(user);

  return { success: true, userId: user.id };
}

async function login(email, password) {
  if (!isValidEmail(email) || typeof password !== 'string') {
    return null;
  }

  const user = users.find(u => u.email === email);

  if (!user) {
    return null;
  }

  const isPasswordCorrect = await comparePassword(password, user.password);

  if (!isPasswordCorrect) {
    return null;
  }

  return jwt.sign(
    {
      id: user.id,
      role: user.role
    },
    JWT_SECRET,
    {
      expiresIn: TOKEN_EXPIRES_IN
    }
  );
}

function checkAuth(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authorization token missing' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function clearUsersForTests() {
  users.length = 0;
}

module.exports = {
  login,
  register,
  checkAuth,
  users,
  hashPass,
  comparePassword,
  clearUsersForTests
};