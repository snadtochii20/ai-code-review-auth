const jwt = require('jsonwebtoken');

const {
  register,
  login,
  checkAuth,
  users,
  comparePassword,
  clearUsersForTests
} = require('../refactored/auth');

describe('Authentication module', () => {
  beforeEach(() => {
    clearUsersForTests();
  });

  test('registers a new user successfully', async () => {
    const result = await register('test@example.com', 'password123', 'Test User');

    expect(result.success).toBe(true);
    expect(users.length).toBe(1);
  });

  test('does not allow duplicate email registration', async () => {
    await register('test@example.com', 'password123', 'Test User');

    const result = await register('test@example.com', 'password123', 'Second User');

    expect(result.success).toBe(false);
    expect(result.error).toBe('User already exists');
  });

  test('rejects invalid email', async () => {
    const result = await register('bad-email', 'password123', 'Test User');

    expect(result.success).toBe(false);
    expect(result.error).toBe('Invalid email');
  });

  test('rejects short password', async () => {
    const result = await register('test@example.com', '123', 'Test User');

    expect(result.success).toBe(false);
    expect(result.error).toBe('Password must be at least 8 characters');
  });

  test('password is stored as bcrypt hash, not plain text', async () => {
    await register('test@example.com', 'password123', 'Test User');

    expect(users[0].password).not.toBe('password123');

    const isMatch = await comparePassword('password123', users[0].password);
    expect(isMatch).toBe(true);
  });

  test('login returns JWT token for valid credentials', async () => {
    await register('test@example.com', 'password123', 'Test User');

    const token = await login('test@example.com', 'password123');

    expect(token).toBeTruthy();
  });

  test('login returns null for wrong password', async () => {
    await register('test@example.com', 'password123', 'Test User');

    const token = await login('test@example.com', 'wrongpassword');

    expect(token).toBeNull();
  });

  test('login returns null for unknown user', async () => {
    const token = await login('unknown@example.com', 'password123');

    expect(token).toBeNull();
  });

  test('JWT token contains user id and role', async () => {
    await register('test@example.com', 'password123', 'Test User');

    const token = await login('test@example.com', 'password123');
    const decoded = jwt.decode(token);

    expect(decoded.id).toBe(1);
    expect(decoded.role).toBe('user');
  });

  test('checkAuth calls next for valid Bearer token', async () => {
    await register('test@example.com', 'password123', 'Test User');

    const token = await login('test@example.com', 'password123');

    const req = {
      headers: {
        authorization: `Bearer ${token}`
      }
    };

    const res = {
      status: jest.fn().mockReturnThis(),
      json: jest.fn()
    };

    const next = jest.fn();

    checkAuth(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.user).toBeDefined();
  });

  test('checkAuth rejects missing token', () => {
    const req = {
      headers: {}
    };

    const res = {
      status: jest.fn().mockReturnThis(),
      json: jest.fn()
    };

    const next = jest.fn();

    checkAuth(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });
});