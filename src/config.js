const path = require("node:path");
require("dotenv").config();

const isProduction = process.env.NODE_ENV === "production";

const config = {
  nodeEnv: process.env.NODE_ENV || "development",
  isProduction,
  port: Number(process.env.PORT || 3000),
  databasePath: process.env.DATABASE_PATH || path.join(process.cwd(), "data", "auth.sqlite"),
  jwtAccessSecret: process.env.JWT_ACCESS_SECRET || "dev-only-change-this-secret-before-production",
  jwtAccessTtl: process.env.JWT_ACCESS_TTL || "15m",
  refreshTokenDays: Number(process.env.REFRESH_TOKEN_DAYS || 7),
  passwordResetMinutes: Number(process.env.PASSWORD_RESET_MINUTES || 15),
  clientOrigin: process.env.CLIENT_ORIGIN || "http://localhost:3000",
  cookieSecure: process.env.COOKIE_SECURE === "true" || isProduction,
  bcryptRounds: Number(process.env.BCRYPT_ROUNDS || 12)
};

if (isProduction && config.jwtAccessSecret.length < 32) {
  throw new Error("JWT_ACCESS_SECRET must be at least 32 characters in production.");
}

module.exports = config;
