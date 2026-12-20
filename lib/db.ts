import { neon, type NeonQueryFunction } from "@neondatabase/serverless"

type SqlClient = NeonQueryFunction<false, false>

const globalForDb = globalThis as typeof globalThis & {
  __neonSql?: SqlClient
}

function getSqlClient(): SqlClient {
  if (globalForDb.__neonSql) {
    return globalForDb.__neonSql
  }

  const databaseUrl = process.env.DATABASE_URL?.trim()
  if (!databaseUrl) {
    throw new Error("DATABASE_URL is not set in environment variables")
  }

  const client = neon(databaseUrl)
  if (process.env.NODE_ENV !== "production") {
    globalForDb.__neonSql = client
  }
  return client
}

export const sql: SqlClient = new Proxy((() => {}) as unknown as SqlClient, {
  apply(_target, _thisArg, argArray) {
    return (getSqlClient() as unknown as (...args: unknown[]) => unknown)(...argArray)
  },
  get(_target, prop, receiver) {
    const client = getSqlClient()
    const value = Reflect.get(client, prop, receiver)
    return typeof value === "function" ? value.bind(client) : value
  },
})