import { NextResponse } from "next/server"
import { getSession } from "@/lib/auth"
import { sql } from "@/lib/db"

type UserProfileRow = {
  email: string
  account_type: "personal" | "business"
  display_name: string | null
}

export async function GET() {
  const session = await getSession()
  if (!session) {
    return NextResponse.json({ error: "Not signed in" }, { status: 401 })
  }

  try {
    const users = (await sql`
      SELECT
        user_record.email,
        user_record.account_type,
        CASE
          WHEN user_record.account_type = 'business'
            THEN business_profiles.business_name
          ELSE COALESCE(personal_profiles.full_name, user_record.full_name)
        END AS display_name
      FROM public.upload_user AS user_record
      LEFT JOIN public.personal_profiles
        ON personal_profiles.user_id = user_record.id
      LEFT JOIN public.business_profiles
        ON business_profiles.user_id = user_record.id
      WHERE user_record.email = ${session.email}
        AND user_record.email_verified = true
      LIMIT 1
    `) as UserProfileRow[]

    const user = users[0]
    if (!user) {
      return NextResponse.json({ error: "Account not found" }, { status: 404 })
    }

    return NextResponse.json({
      user: {
        email: user.email,
        accountType: user.account_type,
        displayName: user.display_name ?? user.email,
      },
    })
  } catch (error) {
    console.error("Current user lookup failed:", error)
    return NextResponse.json(
      { error: "Unable to load account details" },
      { status: 500 }
    )
  }
}
