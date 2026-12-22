import { NextRequest, NextResponse } from "next/server"
import { createSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth"
import {
  isVerificationCodeValid,
  MAX_VERIFICATION_ATTEMPTS,
} from "@/lib/email-verification"
import { sql } from "@/lib/db"

type VerificationCodeRow = {
  code_hash: string
  expires_at: Date | string
  attempts: number
}

type VerifiedUserRow = {
  id: string
  email: string
  account_type: "personal" | "business"
  display_name: string | null
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export async function POST(request: NextRequest) {
  const body: unknown = await request.json().catch(() => null)
  const email =
    isRecord(body) && typeof body.email === "string"
      ? body.email.trim().toLowerCase()
      : ""
  const code =
    isRecord(body) && typeof body.code === "string" ? body.code.trim() : ""

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) {
    return NextResponse.json(
      { error: "Enter a valid email address and 6-digit code" },
      { status: 400 }
    )
  }

  try {
    const codes = (await sql`
      SELECT code_hash, expires_at, attempts
      FROM public.email_verification_codes
      WHERE email = ${email}
      LIMIT 1
    `) as VerificationCodeRow[]

    const verification = codes[0]
    if (!verification) {
      return NextResponse.json(
        { error: "The verification code is invalid or expired" },
        { status: 400 }
      )
    }

    if (Number(verification.attempts) >= MAX_VERIFICATION_ATTEMPTS) {
      return NextResponse.json(
        { error: "Too many attempts. Request a new verification code." },
        { status: 429 }
      )
    }

    if (new Date(verification.expires_at).getTime() <= Date.now()) {
      await sql`
        DELETE FROM public.email_verification_codes
        WHERE email = ${email} AND code_hash = ${verification.code_hash}
      `
      return NextResponse.json(
        { error: "The verification code expired. Request a new one." },
        { status: 400 }
      )
    }

    if (!isVerificationCodeValid(email, code, verification.code_hash)) {
      const attempts = (await sql`
        UPDATE public.email_verification_codes
        SET attempts = attempts + 1
        WHERE email = ${email}
          AND code_hash = ${verification.code_hash}
          AND attempts < ${MAX_VERIFICATION_ATTEMPTS}
        RETURNING attempts
      `) as { attempts: number }[]

      if (Number(attempts[0]?.attempts) >= MAX_VERIFICATION_ATTEMPTS) {
        return NextResponse.json(
          { error: "Too many attempts. Request a new verification code." },
          { status: 429 }
        )
      }

      return NextResponse.json(
        { error: "The verification code is incorrect" },
        { status: 400 }
      )
    }

    const users = (await sql`
      WITH consumed_code AS (
        DELETE FROM public.email_verification_codes
        WHERE email = ${email}
          AND code_hash = ${verification.code_hash}
          AND expires_at > NOW()
          AND attempts < ${MAX_VERIFICATION_ATTEMPTS}
        RETURNING email
      ),
      verified_user AS (
        UPDATE public.upload_user AS user_record
        SET email_verified = true
        WHERE user_record.email IN (SELECT email FROM consumed_code)
        RETURNING
          user_record.id,
          user_record.email,
          user_record.account_type,
          user_record.full_name
      )
      SELECT
        verified_user.id,
        verified_user.email,
        verified_user.account_type,
        CASE
          WHEN verified_user.account_type = 'business'
            THEN business_profiles.business_name
          ELSE COALESCE(personal_profiles.full_name, verified_user.full_name)
        END AS display_name
      FROM verified_user
      LEFT JOIN public.personal_profiles
        ON personal_profiles.user_id = verified_user.id
      LEFT JOIN public.business_profiles
        ON business_profiles.user_id = verified_user.id
    `) as VerifiedUserRow[]

    const user = users[0]
    if (!user) {
      return NextResponse.json(
        { error: "The verification code is invalid or expired" },
        { status: 400 }
      )
    }

    const token = await createSessionToken({
      sub: String(user.id),
      email: user.email,
      accountType: user.account_type,
    })
    const response = NextResponse.json({
      user: {
        email: user.email,
        accountType: user.account_type,
        displayName: user.display_name ?? user.email,
      },
    })

    response.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: 60 * 60 * 24 * 7,
    })

    return response
  } catch (error) {
    console.error("Email verification failed:", error)
    return NextResponse.json(
      { error: "Unable to verify your email. Please try again." },
      { status: 500 }
    )
  }
}
