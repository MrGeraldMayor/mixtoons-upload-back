import { NextRequest, NextResponse } from "next/server"
import bcrypt from "bcryptjs"
import { sql } from "@/lib/db"
import { createSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth"

export async function POST(request: NextRequest) {
  try {
    const body = await request.json().catch(() => null)
    const email =
      typeof body?.email === "string" ? body.email.trim().toLowerCase() : ""
    const password = typeof body?.password === "string" ? body.password : ""

    if (!email || !password) {
      return NextResponse.json(
        { error: "Email and password are required" },
        { status: 400 }
      )
    }

    const rows = await sql`
      SELECT
        u.id,
        u.email,
        u.password_hash,
        u.account_type,
        u.email_verified,
        COALESCE(p.full_name, u.full_name) AS full_name,
        p.age,
        b.business_name,
        b.team_name,
        b.work_email,
        b.website,
        b.portfolio_link,
        b.team_size,
        b.cac_reg_id
      FROM public.upload_user u
      LEFT JOIN public.personal_profiles p ON p.user_id = u.id
      LEFT JOIN public.business_profiles b ON b.user_id = u.id
      WHERE u.email = ${email}
      LIMIT 1
    `

    const user = rows[0]
    if (!user || typeof user.password_hash !== "string" || !user.password_hash) {
      return NextResponse.json({ error: "Invalid credentials" }, { status: 401 })
    }

    const isValid = await bcrypt.compare(password, String(user.password_hash))
    if (!isValid) {
      return NextResponse.json({ error: "Invalid credentials" }, { status: 401 })
    }

    if (!user.email_verified) {
      return NextResponse.json(
        { error: "Verify your email before signing in" },
        { status: 403 }
      )
    }

    const accountType =
      user.account_type === "business" ? "business" : "personal"

    const token = await createSessionToken({
      sub: String(user.id),
      email: String(user.email),
      accountType,
    })

    const profile =
      accountType === "business"
        ? {
            businessName: user.business_name,
            teamName: user.team_name,
            workEmail: user.work_email,
            website: user.website,
            portfolioLink: user.portfolio_link,
            teamSize: user.team_size,
            cacRegId: user.cac_reg_id,
          }
        : {
            name: user.full_name,
            age: user.age,
          }

    const response = NextResponse.json({
      user: {
        id: user.id,
        email: user.email,
        accountType,
        ...profile,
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
  } catch {
    return NextResponse.json({ error: "Unable to sign in" }, { status: 500 })
  }
}