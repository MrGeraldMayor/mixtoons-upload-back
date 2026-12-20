import { SignJWT, jwtVerify } from "jose"
import { cookies } from "next/headers"

export const SESSION_COOKIE_NAME = "session"

export interface SessionPayload {
  sub: string
  email: string
  accountType: "personal" | "business"
}

function getSecretKey() {
  const secret = process.env.AUTH_SECRET?.trim()
  if (!secret) {
    throw new Error("AUTH_SECRET is not set")
  }
  return new TextEncoder().encode(secret)
}

export async function createSessionToken(payload: SessionPayload) {
  return new SignJWT({
    email: payload.email,
    accountType: payload.accountType,
  })
    .setSubject(payload.sub)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("7d")
    .sign(getSecretKey())
}

export async function verifySessionToken(token: string) {
  const { payload } = await jwtVerify(token, getSecretKey())
  if (!payload.sub || typeof payload.email !== "string") {
    return null
  }
  return {
    sub: payload.sub,
    email: payload.email,
    accountType: payload.accountType === "business" ? "business" : "personal",
  } satisfies SessionPayload
}

export async function getSession() {
  const cookieStore = await cookies()
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value
  if (!token) return null

  try {
    return await verifySessionToken(token)
  } catch {
    return null
  }
}