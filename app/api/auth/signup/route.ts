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
  country: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  )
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
    return NextResponse.json(
      { error: "Invalid request body" },
      { status: 400 }
    )
  }

  // Extract and sanitize fields
  const fullName =
    typeof body.fullName === "string"
      ? body.fullName.trim()
      : ""

  const email =
    typeof body.email === "string"
      ? body.email.trim().toLowerCase()
      : ""

  const age =
    typeof body.age === "number"
      ? body.age
      : typeof body.age === "string" && body.age.trim()
        ? Number(body.age)
        : NaN

  const country =
    typeof body.country === "string"
      ? body.country.trim()
      : ""

  const password =
    typeof body.password === "string"
      ? body.password
      : ""

  const confirmPassword =
    typeof body.confirmPassword === "string"
      ? body.confirmPassword
      : ""

  const recaptchaToken =
    typeof body.recaptchaToken === "string"
      ? body.recaptchaToken.trim()
      : ""

  // ==============================
  // REQUIRED FIELD VALIDATION
  // ==============================

  if (!fullName) {
    return NextResponse.json(
      { error: "Full name is required." },
      { status: 400 }
    )
  }

  if (fullName.length < 2) {
    return NextResponse.json(
      {
        error: "Full name must contain at least 2 characters.",
      },
      { status: 400 }
    )
  }

  if (!Number.isInteger(age)) {
    return NextResponse.json(
      { error: "Please enter a valid age." },
      { status: 400 }
    )
  }

  // Minimum age: 15
  if (age < 15) {
    return NextResponse.json(
      {
        error: "You must be at least 15 years old to register.",
      },
      { status: 400 }
    )
  }

  // Maximum age: 120
  if (age > 120) {
    return NextResponse.json(
      {
        error: "Age cannot be greater than 120 years.",
      },
      { status: 400 }
    )
  }

  if (!email) {
    return NextResponse.json(
      { error: "Email address is required." },
      { status: 400 }
    )
  }

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

  if (!emailRegex.test(email)) {
    return NextResponse.json(
      { error: "Please enter a valid email address." },
      { status: 400 }
    )
  }

  // Country is compulsory
  if (!country) {
    return NextResponse.json(
      { error: "Please select your country." },
      { status: 400 }
    )
  }

  if (!password) {
    return NextResponse.json(
      { error: "Password is required." },
      { status: 400 }
    )
  }

  if (password.length < 8) {
    return NextResponse.json(
      {
        error: "Password must contain at least 8 characters.",
      },
      { status: 400 }
    )
  }

  if (!confirmPassword) {
    return NextResponse.json(
      { error: "Please confirm your password." },
      { status: 400 }
    )
  }

  if (password !== confirmPassword) {
    return NextResponse.json(
      { error: "Passwords do not match." },
      { status: 400 }
    )
  }

  // reCAPTCHA token is compulsory
  if (!recaptchaToken) {
    return NextResponse.json(
      {
        error: "Please complete the reCAPTCHA verification.",
      },
      { status: 400 }
    )
  }

  // IMPORTANT:
  // Verify recaptchaToken with Google's server-side
  // verification endpoint before creating the account.
  // A non-empty token alone is not proof of verification.

  // ==============================
  // CREATE PERSONAL ACCOUNT
  // ==============================

  try {
    // Hash password securely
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
        VALUES (
          ${email},
          ${passwordHash},
          ${fullName},
          'personal',
          false
        )
        RETURNING id, email, full_name
      ),

      inserted_profile AS (
        INSERT INTO public.personal_profiles (
          user_id,
          full_name,
          age,
          country
        )
        SELECT
          id,
          full_name,
          ${age},
          ${country}
        FROM inserted_user
        RETURNING user_id, age, country
      )

      SELECT
        inserted_user.id,
        inserted_user.email,
        inserted_user.full_name,
        inserted_profile.age,
        inserted_profile.country
      FROM inserted_user
      INNER JOIN inserted_profile
        ON inserted_profile.user_id = inserted_user.id
    `) as SignupRow[]

    const user = rows[0]

    if (!user) {
      throw new Error(
        "Personal signup did not create a profile"
      )
    }

    // ==============================
    // EMAIL VERIFICATION
    // ==============================

    let emailSent = false

    try {
      const delivery = await sendVerificationCode(user.email)
      emailSent = delivery.sent
    } catch (error) {
      if (!(error instanceof EmailDeliveryError)) {
        throw error
      }

      console.error(
        "Personal signup verification email could not be sent:",
        error
      )
    }

    // ==============================
    // SUCCESS RESPONSE
    // ==============================

    return NextResponse.json(
      {
        user: {
          id: user.id,
          email: user.email,
          accountType: "personal",
          fullName: user.full_name,
          age: user.age,
          country: user.country,
        },

        verificationRequired: true,
        emailSent,
      },
      { status: 201 }
    )
  } catch (error) {
    // Duplicate email
    if (isUniqueViolation(error)) {
      return NextResponse.json(
        {
          error: "An account with this email already exists.",
        },
        { status: 409 }
      )
    }

    console.error("Personal signup failed:", error)

    return NextResponse.json(
      {
        error: "Unable to create personal account.",
      },
      { status: 500 }
    )
  }
}