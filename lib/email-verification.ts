import { createHmac, randomInt, timingSafeEqual } from "node:crypto"
import { sql } from "@/lib/db"

export const VERIFICATION_CODE_TTL_MINUTES = 10
export const VERIFICATION_RESEND_DELAY_SECONDS = 60
export const MAX_VERIFICATION_ATTEMPTS = 5

export class EmailDeliveryError extends Error {
  constructor() {
    super("Unable to deliver the verification email")
    this.name = "EmailDeliveryError"
  }
}

function hashCode(email: string, code: string) {
  const secret = process.env.AUTH_SECRET?.trim()
  if (!secret) {
    throw new Error("AUTH_SECRET is not set")
  }

  return createHmac("sha256", secret).update(`${email}:${code}`).digest("hex")
}

export function isVerificationCodeValid(email: string, code: string, hash: string) {
  const actual = Buffer.from(hashCode(email, code), "hex")
  const expected = Buffer.from(hash, "hex")
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}

export async function sendVerificationCode(email: string) {
  const apiKey = process.env.RESEND_API_KEY?.trim()
  const from = process.env.RESEND_FROM_EMAIL?.trim()
  if (!apiKey || !from) {
    throw new EmailDeliveryError()
  }

  const code = randomInt(0, 1_000_000).toString().padStart(6, "0")
  const codeHash = hashCode(email, code)
  const rows = (await sql`
    INSERT INTO public.email_verification_codes (
      email,
      code_hash,
      expires_at,
      last_sent_at,
      attempts
    )
    VALUES (
      ${email},
      ${codeHash},
      NOW() + (${VERIFICATION_CODE_TTL_MINUTES} * INTERVAL '1 minute'),
      NOW(),
      0
    )
    ON CONFLICT (email) DO UPDATE SET
      code_hash = EXCLUDED.code_hash,
      expires_at = EXCLUDED.expires_at,
      last_sent_at = EXCLUDED.last_sent_at,
      attempts = 0
    WHERE public.email_verification_codes.last_sent_at
      <= NOW() - (${VERIFICATION_RESEND_DELAY_SECONDS} * INTERVAL '1 second')
    RETURNING email
  `) as { email: string }[]

  if (!rows[0]) {
    return {
      sent: false,
      retryAfterSeconds: VERIFICATION_RESEND_DELAY_SECONDS,
    }
  }

  let response: Response
  try {
    response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [email],
        subject: "Your MixtoonsPlus verification code",
        text: `Your MixtoonsPlus verification code is ${code}. It expires in ${VERIFICATION_CODE_TTL_MINUTES} minutes.`,
        html: `<p>Your MixtoonsPlus verification code is <strong>${code}</strong>.</p><p>It expires in ${VERIFICATION_CODE_TTL_MINUTES} minutes.</p>`,
      }),
    })
  } catch {
    await sql`
      DELETE FROM public.email_verification_codes
      WHERE email = ${email} AND code_hash = ${codeHash}
    `
    throw new EmailDeliveryError()
  }

  if (!response.ok) {
    await sql`
      DELETE FROM public.email_verification_codes
      WHERE email = ${email} AND code_hash = ${codeHash}
    `
    throw new EmailDeliveryError()
  }

  return { sent: true, retryAfterSeconds: VERIFICATION_RESEND_DELAY_SECONDS }
}
