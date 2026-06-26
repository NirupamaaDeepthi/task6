class HttpError extends Error {
  constructor(status, message, code = "error") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function notFound(_req, _res, next) {
  next(new HttpError(404, "Not found", "not_found"));
}

function errorHandler(err, _req, res, _next) {
  if (err.code === "EBADCSRFTOKEN") {
    return res.status(403).json({ error: "Invalid CSRF token", code: "csrf_invalid" });
  }

  const status = err.status || 500;
  const message = status >= 500 ? "Internal server error" : err.message;
  return res.status(status).json({ error: message, code: err.code || "error" });
}

module.exports = { HttpError, notFound, errorHandler };
