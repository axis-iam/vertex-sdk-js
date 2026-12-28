export class PortalOpenApiError extends Error {
  readonly status: number
  readonly code: string
  readonly details: unknown
  readonly retryAfter?: string

  constructor(message: string, status: number, code: string, details?: unknown, retryAfter?: string) {
    super(message)
    this.name = 'PortalOpenApiError'
    this.status = status
    this.code = code
    this.details = details
    this.retryAfter = retryAfter
  }
}

export class PortalOpenApiTokenError extends Error {
  readonly status?: number
  readonly code: string
  readonly details: unknown
  readonly retryAfter?: string

  constructor(message: string, code: string, status?: number, details?: unknown, retryAfter?: string) {
    super(message)
    this.name = 'PortalOpenApiTokenError'
    this.status = status
    this.code = code
    this.details = details
    this.retryAfter = retryAfter
  }
}
