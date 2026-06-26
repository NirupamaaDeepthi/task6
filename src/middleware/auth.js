const { HttpError } = require("../utils/errors");

function authRequired(authService) {
  return (req, _res, next) => {
    const header = req.get("authorization") || "";
    const [scheme, token] = header.split(" ");
    if (scheme !== "Bearer" || !token) {
      return next(new HttpError(401, "Missing bearer token", "auth_required"));
    }

    try {
      const payload = authService.verifyAccessToken(token);
      req.auth = payload;
      req.user = authService.getUserById(payload.sub);
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

function requireRole(...roles) {
  return (req, _res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return next(new HttpError(403, "Insufficient role", "forbidden"));
    }
    return next();
  };
}

module.exports = { authRequired, requireRole };
