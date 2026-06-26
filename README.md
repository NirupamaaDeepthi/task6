# Secure Auth API

Node/Express authentication API implementing:

- Secure sign up and sign in with bcrypt password hashing
- Short-lived JWT access tokens and rotating opaque refresh tokens
- HttpOnly refresh-token cookie sessions
- Optional TOTP MFA setup, verification, and disabling
- Password reset request and confirmation flow
- Role-based access control middleware
- Helmet, CORS, CSRF protection for cookie-mutating routes, and rate limits

## Quick Start

```bash
npm install
copy .env.example .env
npm run dev
```

Set a strong `JWT_ACCESS_SECRET` before using this outside local development.

## Main Endpoints

- `GET /health`
- `GET /auth/csrf-token`
- `POST /auth/signup`
- `POST /auth/signin`
- `POST /auth/mfa/challenge`
- `POST /auth/refresh`
- `POST /auth/signout`
- `GET /auth/me`
- `POST /auth/mfa/setup`
- `POST /auth/mfa/verify`
- `POST /auth/mfa/disable`
- `POST /auth/password/forgot`
- `POST /auth/password/reset`
- `GET /admin/users`

For unsafe cookie-based requests, first call `GET /auth/csrf-token`, keep the cookies, and send the returned token in `x-csrf-token`.

## Notes

Password reset tokens are returned in development responses to make the flow testable without email infrastructure. In production, send the reset URL by email and never return the raw token in the HTTP response.
