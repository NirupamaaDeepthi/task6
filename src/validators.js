const { z } = require("zod");

const strongPassword = z.string()
  .min(12, "Password must be at least 12 characters")
  .regex(/[a-z]/, "Password must include a lowercase letter")
  .regex(/[A-Z]/, "Password must include an uppercase letter")
  .regex(/[0-9]/, "Password must include a number")
  .regex(/[^a-zA-Z0-9]/, "Password must include a symbol");

const schemas = {
  signup: z.object({
    email: z.string().email(),
    password: strongPassword,
    role: z.enum(["user", "admin"]).optional()
  }),
  signin: z.object({
    email: z.string().email(),
    password: z.string().min(1),
    totp: z.string().regex(/^\d{6}$/).optional()
  }),
  mfaChallenge: z.object({
    challengeToken: z.string().min(1),
    totp: z.string().regex(/^\d{6}$/)
  }),
  totp: z.object({
    totp: z.string().regex(/^\d{6}$/)
  }),
  forgotPassword: z.object({
    email: z.string().email()
  }),
  resetPassword: z.object({
    token: z.string().min(20),
    password: strongPassword
  })
};

function validate(schema) {
  return (req, _res, next) => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      return next({
        status: 400,
        code: "validation_failed",
        message: result.error.issues.map((issue) => issue.message).join("; ")
      });
    }
    req.body = result.data;
    return next();
  };
}

module.exports = { schemas, validate };
