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
  business_name: string
  team_name: string
  team_size: string | number
  website: string | null
  portfolio_link: string | null
  cac_reg_id: string | null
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

function optionalText(value: unknown) {
  return typeof value === "string" && value.trim() ? value.trim() : null
}

export async function POST(request: NextRequest) {
  const body: unknown = await request.json().catch(() => null)
  if (!isRecord(body)) {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const businessName =
    typeof body.businessName === "string" ? body.businessName.trim() : ""
  const teamName = typeof body.teamName === "string" ? body.teamName.trim() : ""
  const email =
    typeof body.workEmail === "string" ? body.workEmail.trim().toLowerCase() : ""
  const teamSize =
    typeof body.teamSize === "string"
      ? body.teamSize.trim()
      : typeof body.teamSize === "number" && Number.isFinite(body.teamSize)
        ? String(body.teamSize)
        : ""
  const website = optionalText(body.website)
  const portfolioLink = optionalText(body.portfolioLink)
  const cacRegId = optionalText(body.cacRegId)
  const password = typeof body.password === "string" ? body.password : ""
  const confirmPassword =
    typeof body.confirmPassword === "string" ? body.confirmPassword : ""

  if (!businessName || !teamName || !email || !teamSize || !password) {
    return NextResponse.json(
      {
        error:
          "Business name, team name, work email, team size, and password are required",
      },
      { status: 400 }
    )
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return NextResponse.json(
      { error: "A valid work email is required" },
      { status: 400 }
    )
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
          account_type,
          email_verified
        )
        VALUES (${email}, ${passwordHash}, 'business', false)
        RETURNING id, email
      ),
      inserted_profile AS (
        INSERT INTO public.business_profiles (
          user_id,
          business_name,
          team_name,
          work_email,
          website,
          portfolio_link,
          cac_reg_id,
          team_size
        )
        SELECT
          id,
          ${businessName},
          ${teamName},
          email,
          ${website},
          ${portfolioLink},
          ${cacRegId},
          ${teamSize}
        FROM inserted_user
        RETURNING
          user_id,
          business_name,
          team_name,
          team_size,
          website,
          portfolio_link,
          cac_reg_id
      )
      SELECT
        inserted_user.id,
        inserted_user.email,
        inserted_profile.business_name,
        inserted_profile.team_name,
        inserted_profile.team_size,
        inserted_profile.website,
        inserted_profile.portfolio_link,
        inserted_profile.cac_reg_id
      FROM inserted_user
      INNER JOIN inserted_profile
        ON inserted_profile.user_id = inserted_user.id
    `) as SignupRow[]

    const user = rows[0]
    if (!user) {
      throw new Error("Business signup did not create a profile")
    }

    let emailSent = false
    try {
      const delivery = await sendVerificationCode(user.email)
      emailSent = delivery.sent
    } catch (error) {
      if (!(error instanceof EmailDeliveryError)) {
        throw error
      }
      console.error("Business signup verification email could not be sent:", error)
    }

    return NextResponse.json(
      {
        user: {
          id: user.id,
          email: user.email,
          accountType: "business",
          businessName: user.business_name,
          teamName: user.team_name,
          teamSize: user.team_size,
          website: user.website,
          portfolioLink: user.portfolio_link,
          cacRegId: user.cac_reg_id,
        },
        verificationRequired: true,
        emailSent,
      },
      { status: 201 }
    )
  } catch (error) {
    if (isUniqueViolation(error)) {
      return NextResponse.json(
        { error: "An account with this work email already exists" },
        { status: 409 }
      )
    }

    console.error("Business signup failed:", error)
    return NextResponse.json(
      { error: "Unable to create business account" },
      { status: 500 }
    )
  }
}
