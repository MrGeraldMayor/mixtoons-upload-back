This is a [Next.js](https://nextjs.org) project bootstrapped with [`create-next-app`](https://nextjs.org/docs/app/api-reference/cli/create-next-app).

## Getting Started

First, run the development server:

```bash
npm run dev
# or
yarn dev
# or
pnpm dev
# or
bun dev
```

Open [http://localhost:3000](http://localhost:3000) with your browser to see the result.

## Signup API

Both signup endpoints create the account and its profile, then send a 6-digit email verification code. The session cookie is issued only after the code is verified.

- `POST /api/auth/signup` accepts `fullName`, `age`, `email`, `password`, and `confirmPassword`.
- `POST /api/auth/business/signup` accepts `businessName`, `teamName`, `workEmail`, `teamSize`, `password`, and `confirmPassword`. `website`, `portfolioLink`, and `cacRegId` are optional.
- `POST /api/auth/verify-email` accepts `email` and `code`.
- `POST /api/auth/verification/resend` accepts `email` and sends a new code after the resend cooldown.
- `GET /api/auth/me` returns the signed-in user's display name and account type.

Passwords must be at least 8 characters and match their confirmation.
Verification codes expire after 10 minutes and allow up to 5 attempts.

Before deploying, apply `db/migrations/20261222_email_verification.sql` to the Neon database and configure `RESEND_API_KEY` and `RESEND_FROM_EMAIL` in the backend environment. `RESEND_FROM_EMAIL` must use a sender/domain verified in Resend.

You can start editing the page by modifying `app/page.tsx`. The page auto-updates as you edit the file.

This project uses [`next/font`](https://nextjs.org/docs/app/building-your-application/optimizing/fonts) to automatically optimize and load [Geist](https://vercel.com/font), a new font family for Vercel.

## Learn More

To learn more about Next.js, take a look at the following resources:

- [Next.js Documentation](https://nextjs.org/docs) - learn about Next.js features and API.
- [Learn Next.js](https://nextjs.org/learn) - an interactive Next.js tutorial.

You can check out [the Next.js GitHub repository](https://github.com/vercel/next.js) - your feedback and contributions are welcome!

## Deploy on Vercel

The easiest way to deploy your Next.js app is to use the [Vercel Platform](https://vercel.com/new?utm_medium=default-template&filter=next.js&utm_source=create-next-app&utm_campaign=create-next-app-readme) from the creators of Next.js.

Check out our [Next.js deployment documentation](https://nextjs.org/docs/app/building-your-application/deploying) for more details.
