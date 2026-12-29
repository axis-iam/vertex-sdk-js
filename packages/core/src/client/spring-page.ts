import type { AuthorizationPageMetadata } from './portal-open-api-client.js'

export const MAX_PAGE_INT = 2_147_483_647

export function springPageMetadata(
  fields: Record<string, unknown>,
  query: { number: number; size: number },
  contentLength: number,
): AuthorizationPageMetadata | undefined {
  const { number, size, totalElements, totalPages } = fields
  if (number !== query.number || size !== query.size ||
      typeof totalElements !== 'number' || !Number.isSafeInteger(totalElements) || totalElements < 0) {
    return undefined
  }
  // PageImpl narrows only the page count to int. The actual offset still determines the rows.
  const pages = Math.min(MAX_PAGE_INT, Math.ceil(totalElements / size))
  const remaining = totalElements - number * size
  if (totalPages !== pages || contentLength !== Math.max(0, Math.min(size, remaining))) return undefined
  return { number, size, totalElements, totalPages }
}
