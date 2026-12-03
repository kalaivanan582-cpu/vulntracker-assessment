module.exports = {
  PORT: process.env.PORT || 3001,
  PYTHON_API_URL: process.env.PYTHON_API_URL || 'http://localhost:8000',

  RETRY_ATTEMPTS: 3,
  TIMEOUT_MS: 5000,
};
