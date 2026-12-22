import { NextRequest, NextResponse } from "next/server";
import { OAuth2Client } from "google-auth-library";
import { createSessionToken, SESSION_COOKIE_NAME } from "@/lib/auth";
import { sql } from "@/lib/db";

function getAppUrl(req: NextRequest) {
  return (process.env.APP_URL ?? req.nextUrl.origin).replace(/\/+$/, "");
}

function getGoogleClient(appUrl: string) {
  return new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    `${appUrl}/api/auth/google/callback`
  );
}

type DbUserRow = {
  id: string;
  email: string;
  account_type: "personal" | "business";
  full_name: string | null;
  avatar_url: string | null;
  google_sub: string | null;
};

function redirectToApp(appUrl: string, error?: string) {
  const destination = new URL("/", appUrl);
  if (error) destination.searchParams.set("error", error);

  const response = NextResponse.redirect(destination);
  response.cookies.delete("google_oauth_state");
  return response;
}

export async function GET(req: NextRequest) {
  const appUrl = getAppUrl(req);
  const code = req.nextUrl.searchParams.get("code");
  const state = req.nextUrl.searchParams.get("state");
  const cookieRaw = req.cookies.get("google_oauth_state")?.value;

  if (!code || !state || !cookieRaw) {
    return redirectToApp(appUrl, "oauth_state");
  }

  let parsed: { state: string; accountType?: "PERSONAL" | "BUSINESS" };
  try {
    parsed = JSON.parse(cookieRaw);
  } catch {
    return redirectToApp(appUrl, "bad_state_cookie");
  }

  if (parsed.state !== state) {
    return redirectToApp(appUrl, "state_mismatch");
  }

  const requestedAccountType =
    parsed.accountType === "BUSINESS" ? "business" : "personal";

  try {
    const googleClient = getGoogleClient(appUrl);
    const { tokens } = await googleClient.getToken(code);
    if (!tokens.id_token) {
      return redirectToApp(appUrl, "missing_id_token");
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();

    if (!payload?.email || !payload.email_verified) {
      return redirectToApp(appUrl, "unverified_email");
    }

    const googleSub = payload.sub;
    const email = payload.email.toLowerCase();
    const name = payload.name ?? "";
    const picture = payload.picture ?? "";

    const existing = (await sql`
      SELECT id, email, account_type, full_name, avatar_url, google_sub
      FROM public.upload_user
      WHERE google_sub = ${googleSub} OR email = ${email}
      LIMIT 1
    `) as DbUserRow[];

    let user: DbUserRow;

    if (existing.length > 0) {
      if (existing[0].google_sub && existing[0].google_sub !== googleSub) {
        return redirectToApp(appUrl, "google_account_conflict");
      }

      const updated = (await sql`
        UPDATE public.upload_user
        SET
          google_sub = COALESCE(google_sub, ${googleSub}),
          email_verified = true,
          full_name = CASE
            WHEN ${name} <> '' AND (full_name IS NULL OR full_name = '') THEN ${name}
            ELSE full_name
          END,
          avatar_url = CASE
            WHEN ${picture} <> '' THEN ${picture}
            ELSE avatar_url
          END
        WHERE id = ${existing[0].id}
        RETURNING id, email, account_type, full_name, avatar_url, google_sub
      `) as DbUserRow[];
      user = updated[0];
    } else {
      const inserted = (await sql`
        INSERT INTO public.upload_user (
          email,
          password_hash,
          google_sub,
          full_name,
          avatar_url,
          account_type
        )
        VALUES (
          ${email},
          NULL,
          ${googleSub},
          ${name || null},
          ${picture || null},
          ${requestedAccountType}
        )
        RETURNING id, email, account_type, full_name, avatar_url, google_sub
      `) as DbUserRow[];
      user = inserted[0];
    }

    const token = await createSessionToken({
      sub: user.id,
      email: user.email,
      accountType: user.account_type,
    });

    const response = redirectToApp(appUrl);
    response.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: 60 * 60 * 24 * 7,
    });
    return response;
  } catch (err) {
    console.error("Google OAuth / Neon error:", err);
    return redirectToApp(appUrl, "oauth_failed");
  }
}
