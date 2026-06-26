const express = require("express");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const config = require("./config");
const { createDatabase } = require("./db");
const { createAuthService } = require("./services/authService");
const { createAuthRouter } = require("./routes/authRoutes");
const { createAdminRouter } = require("./routes/adminRoutes");
const { errorHandler, notFound } = require("./utils/errors");
const csrf = require("./middleware/csrf");

function createApp({ db = createDatabase() } = {}) {
  const app = express();
  const authService = createAuthService(db);

  app.disable("x-powered-by");
  app.use(helmet());
  app.use(cors({
    origin: config.clientOrigin,
    credentials: true
  }));
  app.use(express.json({ limit: "32kb" }));
  app.use(cookieParser());
  app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false
  }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true });
  });

  app.use("/auth", createAuthRouter({ authService, csrfProtection: csrf.csrfProtection, issueCsrf: csrf.issueCsrf }));
  app.use("/admin", createAdminRouter({ authService }));
  app.use(notFound);
  app.use(errorHandler);

  app.locals.authService = authService;
  app.locals.db = db;
  return app;
}

module.exports = { createApp };
