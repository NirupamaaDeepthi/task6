const express = require("express");
const config = require("../config");
const { authRequired } = require("../middleware/auth");
const { schemas, validate } = require("../validators");

const refreshCookie = "refresh_token";

function setRefreshCookie(res, token, expiresAt) {
  res.cookie(refreshCookie, token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: "lax",
    expires: new Date(expiresAt),
    path: "/auth"
  });
}

function clearRefreshCookie(res) {
  res.clearCookie(refreshCookie, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: "lax",
    path: "/auth"
  });
}

function respondWithSession(res, session) {
  if (session.mfaRequired) {
    return res.status(202).json(session);
  }
  setRefreshCookie(res, session.refreshToken.token, session.refreshToken.expiresAt);
  return res.json({ accessToken: session.accessToken, user: session.user });
}

function createAuthRouter({ authService, csrfProtection, issueCsrf }) {
  const router = express.Router();
  const protectedRoute = authRequired(authService);

  router.get("/csrf-token", (req, res) => {
    res.json({ csrfToken: issueCsrf(req, res) });
  });

  router.post("/signup", csrfProtection, validate(schemas.signup), async (req, res, next) => {
    try {
      const session = await authService.signup(req.body);
      respondWithSession(res.status(201), session);
    } catch (error) {
      next(error);
    }
  });

  router.post("/signin", csrfProtection, validate(schemas.signin), async (req, res, next) => {
    try {
      const session = await authService.signin(req.body);
      respondWithSession(res, session);
    } catch (error) {
      next(error);
    }
  });

  router.post("/mfa/challenge", csrfProtection, validate(schemas.mfaChallenge), (req, res, next) => {
    try {
      respondWithSession(res, authService.completeMfaChallenge(req.body));
    } catch (error) {
      next(error);
    }
  });

  router.post("/refresh", csrfProtection, (req, res, next) => {
    try {
      respondWithSession(res, authService.refresh(req.cookies[refreshCookie]));
    } catch (error) {
      clearRefreshCookie(res);
      next(error);
    }
  });

  router.post("/signout", csrfProtection, (req, res) => {
    authService.signout(req.cookies[refreshCookie]);
    clearRefreshCookie(res);
    res.status(204).send();
  });

  router.get("/me", protectedRoute, (req, res) => {
    res.json({ user: authService.publicUser(req.user) });
  });

  router.post("/mfa/setup", csrfProtection, protectedRoute, async (req, res, next) => {
    try {
      res.json(await authService.setupMfa(req.user.id));
    } catch (error) {
      next(error);
    }
  });

  router.post("/mfa/verify", csrfProtection, protectedRoute, validate(schemas.totp), (req, res, next) => {
    try {
      res.json({ user: authService.verifyMfaSetup(req.user.id, req.body.totp) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/mfa/disable", csrfProtection, protectedRoute, validate(schemas.totp), (req, res, next) => {
    try {
      res.json({ user: authService.disableMfa(req.user.id, req.body.totp) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/password/forgot", csrfProtection, validate(schemas.forgotPassword), (req, res) => {
    res.json(authService.requestPasswordReset(req.body.email));
  });

  router.post("/password/reset", csrfProtection, validate(schemas.resetPassword), async (req, res, next) => {
    try {
      res.json(await authService.resetPassword(req.body));
    } catch (error) {
      next(error);
    }
  });

  return router;
}

module.exports = { createAuthRouter, refreshCookie };
