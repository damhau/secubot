import createFetchClient, { type Middleware } from "openapi-fetch"
import createClient from "openapi-react-query"

import type { components, paths } from "./schema"

export type Schema = components["schemas"]

export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, detail: string) {
    super(detail)
    this.status = status
    this.code = code
  }
}

function problem(body: unknown): { code: string; message: string } {
  const { detail, code } = (body ?? {}) as { detail?: unknown; code?: unknown }
  const message = Array.isArray(detail)
    ? detail.map((e: { msg?: string }) => e.msg ?? "Invalid value").join(". ")
    : typeof detail === "string"
      ? detail
      : "The console didn’t answer as expected."
  return { code: typeof code === "string" ? code : "error", message }
}

const conventions: Middleware = {
  onRequest({ request }) {
    // Another site can't send this header, so the backend knows that the request is ours.
    if (request.method !== "GET") request.headers.set("x-console-csrf", "1")
  },
  async onResponse({ response }) {
    if (response.ok) return
    const { code, message } = problem(await response.json().catch(() => undefined))
    throw new ApiError(response.status, code, message)
  },
}

const client = createFetchClient<paths>({
  baseUrl: window.location.origin,
  querySerializer: { array: { style: "form", explode: true } },
})
client.use(conventions)

export const api = createClient(client)
