const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const speakeasy = require("speakeasy");
const qrcode = require("qrcode");
const { v4: uuidv4 } = require("uuid");
const config = require("../config");
const { HttpError } = require("../utils/errors");
const { randomToken, sha256, addDays, addMinutes, toIso } = require("../utils/security");

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    mfaEnabled: Boolean(user.mfa_enabled),
    createdAt: user.created_at
  };
}

function createAuthService(db) {
  const users = {
    byEmail: db.prepare("SELECT * FROM users WHERE email = ?"),
    byId: db.prepare("SELECT * FROM users WHERE id = ?"),
    insert: db.prepare("INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, ?, ?)"),
    updatePassword: db.prepare("UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?"),
    updateMfa: db.prepare("UPDATE users SET mfa_enabled = ?, mfa_secret = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?"),
    list: db.prepare("SELECT id, email, role, mfa_enabled, created_at FROM users ORDER BY created_at DESC")
  };

  const refreshTokens = {
    insert: db.prepare("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)"),
    byHash: db.prepare("SELECT * FROM refresh_tokens WHERE token_hash = ?"),
    revoke: db.prepare("UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?"),
    revokeForUser: db.prepare("UPDATE refresh_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE user_id = ? AND revoked_at IS NULL")
  };

  const resetTokens = {
    insert: db.prepare("INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)"),
    byHash: db.prepare("SELECT * FROM password_reset_tokens WHERE token_hash = ?"),
    markUsed: db.prepare("UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP WHERE id = ?")
  };

  function signAccessToken(user) {
    return jwt.sign(
      { sub: user.id, email: user.email, role: user.role },
      config.jwtAccessSecret,
      { expiresIn: config.jwtAccessTtl, issuer: "secure-auth-api", audience: "secure-auth-api" }
    );
  }

  function issueRefreshToken(userId) {
    const token = randomToken(48);
    const expiresAt = toIso(addDays(new Date(), config.refreshTokenDays));
    refreshTokens.insert.run(uuidv4(), userId, sha256(token), expiresAt);
    return { token, expiresAt };
  }

  function completeLogin(user) {
    const accessToken = signAccessToken(user);
    const refreshToken = issueRefreshToken(user.id);
    return { accessToken, refreshToken, user: publicUser(user) };
  }

  async function signup({ email, password, role = "user" }) {
    const normalizedEmail = email.trim().toLowerCase();
    if (users.byEmail.get(normalizedEmail)) {
      throw new HttpError(409, "Email is already registered", "email_taken");
    }

    const hash = await bcrypt.hash(password, config.bcryptRounds);
    const id = uuidv4();
    users.insert.run(id, normalizedEmail, hash, role);
    return completeLogin(users.byId.get(id));
  }

  async function signin({ email, password, totp }) {
    const user = users.byEmail.get(email.trim().toLowerCase());
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      throw new HttpError(401, "Invalid email or password", "invalid_credentials");
    }

    if (user.mfa_enabled) {
      if (!totp) {
        const challengeToken = jwt.sign(
          { sub: user.id, purpose: "mfa" },
          config.jwtAccessSecret,
          { expiresIn: "5m", issuer: "secure-auth-api", audience: "secure-auth-api" }
        );
        return { mfaRequired: true, challengeToken };
      }
      verifyTotp(user, totp);
    }

    return completeLogin(user);
  }

  function completeMfaChallenge({ challengeToken, totp }) {
    let payload;
    try {
      payload = jwt.verify(challengeToken, config.jwtAccessSecret, {
        issuer: "secure-auth-api",
        audience: "secure-auth-api"
      });
    } catch {
      throw new HttpError(401, "Invalid or expired MFA challenge", "mfa_challenge_invalid");
    }
    if (payload.purpose !== "mfa") {
      throw new HttpError(401, "Invalid MFA challenge", "mfa_challenge_invalid");
    }
    const user = users.byId.get(payload.sub);
    if (!user || !user.mfa_enabled) {
      throw new HttpError(401, "Invalid MFA challenge", "mfa_challenge_invalid");
    }
    verifyTotp(user, totp);
    return completeLogin(user);
  }

  function verifyAccessToken(token) {
    try {
      return jwt.verify(token, config.jwtAccessSecret, {
        issuer: "secure-auth-api",
        audience: "secure-auth-api"
      });
    } catch {
      throw new HttpError(401, "Invalid or expired access token", "token_invalid");
    }
  }

  function refresh(rawToken) {
    if (!rawToken) {
      throw new HttpError(401, "Missing refresh token", "refresh_missing");
    }
    const stored = refreshTokens.byHash.get(sha256(rawToken));
    if (!stored || stored.revoked_at || new Date(stored.expires_at) <= new Date()) {
      throw new HttpError(401, "Invalid or expired refresh token", "refresh_invalid");
    }
    refreshTokens.revoke.run(stored.id);
    const user = users.byId.get(stored.user_id);
    if (!user) {
      throw new HttpError(401, "Invalid refresh token", "refresh_invalid");
    }
    return completeLogin(user);
  }

  function signout(rawToken) {
    if (!rawToken) return;
    const stored = refreshTokens.byHash.get(sha256(rawToken));
    if (stored) refreshTokens.revoke.run(stored.id);
  }

  function getUserById(id) {
    const user = users.byId.get(id);
    if (!user) throw new HttpError(404, "User not found", "user_not_found");
    return user;
  }

  async function setupMfa(userId) {
    const user = getUserById(userId);
    const secret = speakeasy.generateSecret({
      name: `Secure Auth API (${user.email})`,
      issuer: "Secure Auth API"
    });
    users.updateMfa.run(0, secret.base32, user.id);
    const qrCodeDataUrl = await qrcode.toDataURL(secret.otpauth_url);
    return { secret: secret.base32, otpauthUrl: secret.otpauth_url, qrCodeDataUrl };
  }

  function verifyMfaSetup(userId, totp) {
    const user = getUserById(userId);
    verifyTotp(user, totp);
    users.updateMfa.run(1, user.mfa_secret, user.id);
    return publicUser(users.byId.get(user.id));
  }

  function disableMfa(userId, totp) {
    const user = getUserById(userId);
    if (!user.mfa_enabled) return publicUser(user);
    verifyTotp(user, totp);
    users.updateMfa.run(0, null, user.id);
    return publicUser(users.byId.get(user.id));
  }

  function verifyTotp(user, token) {
    if (!user.mfa_secret) {
      throw new HttpError(400, "MFA is not configured", "mfa_not_configured");
    }
    const ok = speakeasy.totp.verify({
      secret: user.mfa_secret,
      encoding: "base32",
      token,
      window: 1
    });
    if (!ok) {
      throw new HttpError(401, "Invalid MFA code", "mfa_invalid");
    }
  }

  function requestPasswordReset(email) {
    const user = users.byEmail.get(email.trim().toLowerCase());
    if (!user) return { sent: true };
    const token = randomToken(48);
    const expiresAt = toIso(addMinutes(new Date(), config.passwordResetMinutes));
    resetTokens.insert.run(uuidv4(), user.id, sha256(token), expiresAt);
    return {
      sent: true,
      resetToken: config.isProduction ? undefined : token,
      expiresAt
    };
  }

  async function resetPassword({ token, password }) {
    const stored = resetTokens.byHash.get(sha256(token));
    if (!stored || stored.used_at || new Date(stored.expires_at) <= new Date()) {
      throw new HttpError(400, "Invalid or expired reset token", "reset_invalid");
    }
    const hash = await bcrypt.hash(password, config.bcryptRounds);
    users.updatePassword.run(hash, stored.user_id);
    resetTokens.markUsed.run(stored.id);
    refreshTokens.revokeForUser.run(stored.user_id);
    return { reset: true };
  }

  return {
    signup,
    signin,
    completeMfaChallenge,
    verifyAccessToken,
    refresh,
    signout,
    getUserById,
    setupMfa,
    verifyMfaSetup,
    disableMfa,
    requestPasswordReset,
    resetPassword,
    listUsers: () => users.list.all().map(publicUser),
    publicUser
  };
}

module.exports = { createAuthService };
