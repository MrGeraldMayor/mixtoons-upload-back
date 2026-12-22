import { NextRequest, NextResponse } from "next/server"
import bcrypt from "bcryptjs"
import {
  EmailDeliveryError,
  sendVerificationCode,
} from "@/lib/email-verification"
import { sql } from "@/lib/db"

type SignupRow = {
  id: string
  email: string
  full_name: string
  age: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isUniqueViolation(error: unknown) {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "23505"
  )
}

export async function POST(request: NextRequest) {
  const body: unknown = await request.json().catch(() => null)
  if (!isRecord(body)) {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const fullName =
    typeof body.fullName === "string" ? body.fullName.trim() : ""
  const email =
    typeof body.email === "string" ? body.email.trim().toLowerCase() : ""
  const age =
    typeof body.age === "number"
      ? body.age
      : typeof body.age === "string" && body.age.trim()
        ? Number(body.age)
        : NaN
  const password = typeof body.password === "string" ? body.password : ""
  const confirmPassword =
    typeof body.confirmPassword === "string" ? body.confirmPassword : ""

  if (!fullName || !email || !Number.isInteger(age) || age < 1 || !password) {
    return NextResponse.json(
      { error: "Full name, valid age, email, and password are required" },
      { status: 400 }
    )
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return NextResponse.json({ error: "A valid email is required" }, { status: 400 })
  }

  if (password.length < 8) {
    return NextResponse.json(
      { error: "Password must be at least 8 characters long" },
      { status: 400 }
    )
  }

  if (password !== confirmPassword) {
    return NextResponse.json(
      { error: "Passwords do not match" },
      { status: 400 }
    )
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12)
    const rows = (await sql`
      WITH inserted_user AS (
        INSERT INTO public.upload_user (
          email,
          password_hash,
          full_name,
          account_type,
          email_verified
        )
        VALUES (${email}, ${passwordHash}, ${fullName}, 'personal', false)
        RETURNING id, email, full_name
      ),
      inserted_profile AS (
        INSERT INTO public.personal_profiles (user_id, full_name, age)
        SELECT id, full_name, ${age}
        FROM inserted_user
        RETURNING user_id
      )
      SELECT
        inserted_user.id,
        inserted_user.email,
        inserted_user.full_name,
        ${age} AS age
      FROM inserted_user
      INNER JOIN inserted_profile
        ON inserted_profile.user_id = inserted_user.id
    `) as SignupRow[]

    const user = rows[0]
    if (!user) {
      throw new Error("Personal signup did not create a profile")
    }

    let emailSent = false
    try {
      const delivery = await sendVerificationCode(user.email)
      emailSent = delivery.sent
    } catch (error) {
      if (!(error instanceof EmailDeliveryError)) {
        throw error
      }
      console.error("Personal signup verification email could not be sent:", error)
    }

    return NextResponse.json(
      {
        user: {
          id: user.id,
          email: user.email,
          accountType: "personal",
          fullName: user.full_name,
          age: user.age,
        },
        verificationRequired: true,
        emailSent,
      },
      { status: 201 }
    )
  } catch (error) {
    if (isUniqueViolation(error)) {
      return NextResponse.json(
        { error: "An account with this email already exists" },
        { status: 409 }
      )
    }

    console.error("Personal signup failed:", error)
    return NextResponse.json(
      { error: "Unable to create personal account" },
      { status: 500 }
    )
  }
}
