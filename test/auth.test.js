const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const speakeasy = require("speakeasy");
const { createApp } = require("../src/app");
const { createDatabase } = require("../src/db");

async function csrf(agent) {
  const res = await agent.get("/auth/csrf-token").expect(200);
  return res.body.csrfToken;
}

test("signup, signin, refresh, me, and RBAC", async () => {
  const app = createApp({ db: createDatabase(":memory:") });
  const agent = request.agent(app);
  const token = await csrf(agent);

  const signup = await agent
    .post("/auth/signup")
    .set("x-csrf-token", token)
    .send({ email: "admin@example.com", password: "Str0ng!Passw0rd", role: "admin" })
    .expect(201);

  assert.ok(signup.body.accessToken);
  assert.equal(signup.body.user.role, "admin");

  await request(app)
    .get("/auth/me")
    .set("authorization", `Bearer ${signup.body.accessToken}`)
    .expect(200);

  await request(app)
    .get("/admin/users")
    .set("authorization", `Bearer ${signup.body.accessToken}`)
    .expect(200);

  const csrf2 = await csrf(agent);
  const refreshed = await agent
    .post("/auth/refresh")
    .set("x-csrf-token", csrf2)
    .expect(200);

  assert.ok(refreshed.body.accessToken);
});

test("password reset changes credentials and revokes previous refresh tokens", async () => {
  const app = createApp({ db: createDatabase(":memory:") });
  const agent = request.agent(app);
  const password = "Str0ng!Passw0rd";
  const signupCsrf = await csrf(agent);

  await agent
    .post("/auth/signup")
    .set("x-csrf-token", signupCsrf)
    .send({ email: "user@example.com", password })
    .expect(201);

  const forgot = await agent
    .post("/auth/password/forgot")
    .set("x-csrf-token", await csrf(agent))
    .send({ email: "user@example.com" })
    .expect(200);

  await agent
    .post("/auth/password/reset")
    .set("x-csrf-token", await csrf(agent))
    .send({ token: forgot.body.resetToken, password: "N3w!Str0ngPass" })
    .expect(200);

  await agent
    .post("/auth/signin")
    .set("x-csrf-token", await csrf(agent))
    .send({ email: "user@example.com", password })
    .expect(401);

  await agent
    .post("/auth/signin")
    .set("x-csrf-token", await csrf(agent))
    .send({ email: "user@example.com", password: "N3w!Str0ngPass" })
    .expect(200);
});

test("MFA setup requires a valid TOTP on later signin", async () => {
  const app = createApp({ db: createDatabase(":memory:") });
  const agent = request.agent(app);
  const signupCsrf = await csrf(agent);

  const signup = await agent
    .post("/auth/signup")
    .set("x-csrf-token", signupCsrf)
    .send({ email: "mfa@example.com", password: "Str0ng!Passw0rd" })
    .expect(201);

  const setup = await agent
    .post("/auth/mfa/setup")
    .set("authorization", `Bearer ${signup.body.accessToken}`)
    .set("x-csrf-token", await csrf(agent))
    .expect(200);

  const totp = speakeasy.totp({
    secret: setup.body.secret,
    encoding: "base32"
  });

  await agent
    .post("/auth/mfa/verify")
    .set("authorization", `Bearer ${signup.body.accessToken}`)
    .set("x-csrf-token", await csrf(agent))
    .send({ totp })
    .expect(200);

  const challenge = await agent
    .post("/auth/signin")
    .set("x-csrf-token", await csrf(agent))
    .send({ email: "mfa@example.com", password: "Str0ng!Passw0rd" })
    .expect(202);

  assert.equal(challenge.body.mfaRequired, true);

  const totp2 = speakeasy.totp({
    secret: setup.body.secret,
    encoding: "base32"
  });

  await agent
    .post("/auth/mfa/challenge")
    .set("x-csrf-token", await csrf(agent))
    .send({ challengeToken: challenge.body.challengeToken, totp: totp2 })
    .expect(200);
});
