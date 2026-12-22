// app/api/auth/google/start/route.ts
import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";

export async function GET(req: NextRequest) {
  const appUrl = (process.env.APP_URL ?? req.nextUrl.origin).replace(/\/+$/, "");
  const clientId = process.env.GOOGLE_CLIENT_ID;
  if (!clientId) {
    return NextResponse.redirect(new URL("/?error=oauth_config", appUrl));
  }

  const rawType = req.nextUrl.searchParams.get("accountType");
  const accountType = rawType === "business" ? "BUSINESS" : "PERSONAL";

  const state = crypto.randomBytes(24).toString("hex");
  const redirectUri = `${appUrl}/api/auth/google/callback`;

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  });

  const res = NextResponse.redirect(
    `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`
  );

  res.cookies.set("google_oauth_state", JSON.stringify({ state, accountType }), {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 10, // 10 minutes
  });

  return res;
}