// Calls to the dashboard's API. Every call that changes something carries
// the session's CSRF token; an error comes back as an ApiError whose
// message is the server's, written for the person reading it.

import { app } from "@ui/lib/store.js"

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error || `The request failed (${status}).`)
    this.status = status
    this.body = body || {}
  }
}

// Responses fetched ahead of a page change (see go in store.js), for the
// page to pick up as it mounts instead of asking again. Each is used once,
// and only for a few seconds.
const ahead = new Map()

export const prefetch = path => {
  ahead.delete(path)
  const response = api("GET", path)
  ahead.set(path, { response, until: Date.now() + 5000 })
  return response
}

const send = async (method, path, body, extraHeaders) => {
  const headers = { ...extraHeaders }
  if (body !== undefined) headers["Content-Type"] = "application/json"
  if (method !== "GET" && app.csrf) headers["X-CSRF-Token"] = app.csrf
  let response
  try {
    response = await fetch("/api" + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    })
  } catch {
    throw new ApiError(0, { error: "intergate can't be reached. Check your connection and try again." })
  }
  const rotatedCSRF = response.headers.get("X-CSRF-Token")
  if (rotatedCSRF && app.user) app.csrf = rotatedCSRF
  if (response.status === 204) return null
  const data = await response.json().catch(() => null)
  if (response.status === 401 && app.user) {
    // The session ended elsewhere (sign-out, expiry, a disabled account):
    // back to the sign-in form, which returns here.
    app.user = null
    app.csrf = ""
  }
  if (response.status === 403 && data?.step_up_required && !extraHeaders?.["X-Step-Up-Token"]) {
    const { stepUp, problem } = await import("@ui/lib/passkeys.js")
    let token
    try {
      token = await stepUp()
    } catch (err) {
      throw new ApiError(403, { error: problem(err) || "Passkey confirmation cancelled." })
    }
    return send(method, path, body, { ...extraHeaders, "X-Step-Up-Token": token })
  }
  if (!response.ok) throw new ApiError(response.status, data)
  return data
}

export const api = async (method, path, body) => {
  const early = method === "GET" && ahead.get(path)
  if (early) {
    ahead.delete(path)
    if (early.until > Date.now()) return early.response
  }
  return send(method, path, body)
}
