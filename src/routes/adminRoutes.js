const express = require("express");
const { authRequired, requireRole } = require("../middleware/auth");

function createAdminRouter({ authService }) {
  const router = express.Router();

  router.use(authRequired(authService));
  router.use(requireRole("admin"));

  router.get("/users", (req, res) => {
    res.json({ users: authService.listUsers() });
  });

  return router;
}

module.exports = { createAdminRouter };
