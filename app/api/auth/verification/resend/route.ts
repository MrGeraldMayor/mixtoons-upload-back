import { NextRequest, NextResponse } from "next/server"
import {
  EmailDeliveryError,
  sendVerificationCode,
} from "@/lib/email-verification"
import { sql } from "@/lib/db"

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export async function POST(request: NextRequest) {
  const body: unknown = await request.json().catch(() => null)
  const email =
    isRecord(body) && typeof body.email === "string"
      ? body.email.trim().toLowerCase()
      : ""

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return NextResponse.json(
      { error: "A valid email address is required" },
      { status: 400 }
    )
  }

  try {
    const users = (await sql`
      SELECT email_verified
      FROM public.upload_user
      WHERE email = ${email}
      LIMIT 1
    `) as { email_verified: boolean }[]

    if (!users[0] || users[0].email_verified) {
      return NextResponse.json({
        message:
          "If this account needs verification, a code has been sent to its email.",
      })
    }

    const delivery = await sendVerificationCode(email)
    if (!delivery.sent) {
      return NextResponse.json(
        {
          error: "Please wait before requesting another verification code.",
          retryAfterSeconds: delivery.retryAfterSeconds,
        },
        { status: 429 }
      )
    }

    return NextResponse.json({ message: "A new verification code was sent." })
  } catch (error) {
    if (error instanceof EmailDeliveryError) {
      return NextResponse.json(
        { error: "Email delivery failed. Please try again shortly." },
        { status: 503 }
      )
    }

    console.error("Verification email resend failed:", error)
    return NextResponse.json(
      { error: "Unable to resend the verification code" },
      { status: 500 }
    )
  }
}
