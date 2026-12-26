// Safe pattern: read secrets from the environment, never hardcode them.
module.exports = {
  apiKey: process.env.API_KEY,
  password: process.env.DB_PASSWORD,
};
