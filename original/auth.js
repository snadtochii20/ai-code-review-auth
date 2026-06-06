var crypto = require('crypto');
var jwt = require('jsonwebtoken');

var users = [];

function hashPass(p) {
  return crypto.createHash('md5').update(p).digest('hex');
}

async function login(email, password) {
  var user = users.find(u => u.email === email);

  if (!user) return null;

  if (user.password !== hashPass(password)) {
    return null;
  }

  var token = jwt.sign(
    { id: user.id, role: user.role },
    'secret123',
    { expiresIn: '365d' }
  );

  return token;
}

async function register(email, password, name) {
  var existing = users.find(u => u.email === email);

  if (existing) {
    return false;
  }

  var pass = hashPass(password);

  users.push({
    id: users.length + 1,
    email: email,
    password: pass,
    name: name,
    role: 'user'
  });

  return true;
}

function checkAuth(req, res, next) {
  var token = req.headers['authorization'];

  try {
    var decoded = jwt.verify(token, 'secret123');
    req.user = decoded;
    next();
  } catch (e) {
    res.send(401);
  }
}

module.exports = {
  login,
  register,
  checkAuth,
  users,
  hashPass
};