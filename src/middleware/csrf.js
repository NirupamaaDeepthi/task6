const crypto = require("node:crypto");
const config = require("../config");
const { HttpError } = require("../utils/errors");
const { randomToken } = require("../utils/security");

const csrfCookie = "csrf_secret";

function csrfToken(secret) {
  return crypto
    .createHmac("sha256", config.jwtAccessSecret)
    .update(secret)
    .digest("base64url");
}

function timingSafeEqual(a, b) {
  const left = Buffer.from(a || "");
  const right = Buffer.from(b || "");
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function cookieOptions() {
  return {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: "lax",
    path: "/auth"
  };
}

function issueCsrf(req, res) {
  const secret = req.cookies[csrfCookie] || randomToken(32);
  res.cookie(csrfCookie, secret, cookieOptions());
  return csrfToken(secret);
}

function csrfProtection(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    return next();
  }

  const secret = req.cookies[csrfCookie];
  const token = req.get("x-csrf-token");
  if (!secret || !token || !timingSafeEqual(token, csrfToken(secret))) {
    return next(new HttpError(403, "Invalid CSRF token", "csrf_invalid"));
  }
  return next();
}

module.exports = { issueCsrf, csrfProtection };
