import { isRecord } from './authorization-error.js'
import { exactRecord } from './iam-client.js'
import type { AuthorizationPageMetadata } from './portal-open-api-client.js'

const statuses = ['ACTIVE', 'PENDING', 'SUSPENDED', 'DEACTIVATED'] as const
export type UserStatus = typeof statuses[number]

export interface UserSummary {
  id: string
  displayName: string | null
  username: string | null
  status: UserStatus
}

export interface UserDirectoryRequestOptions {
  signal?: AbortSignal
}

export interface UserSearchOptions extends UserDirectoryRequestOptions {
  search?: string
  status?: UserStatus
  page?: number
  size?: number
}

export interface UserPage {
  content: UserSummary[]
  page: AuthorizationPageMetadata
}

export interface UserBatchItem {
  userId: string
  user: UserSummary | null
}

export interface UserBatchGetResponse {
  items: UserBatchItem[]
}

const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

export function directoryId(value: unknown): string {
  if (typeof value !== 'string' || !uuid.test(value)) throw new TypeError('Expected a user UUID')
  return value.toLowerCase()
}

export function directoryIds(values: readonly string[]): string[] {
  if (!Array.isArray(values) || values.length < 1 || values.length > 100) {
    throw new TypeError('Expected 1–100 user IDs')
  }
  // Snapshot even sparse arrays before awaiting the machine token.
  const ids: string[] = []
  const count = values.length
  for (let index = 0; index < count; index++) ids.push(directoryId(values[index]))
  return ids
}

export function isUserStatus(value: unknown): value is UserStatus {
  return statuses.some(status => status === value)
}

// Match String.strip() in OpenUserDirectoryController, including preserved non-breaking spaces.
function stripWhitespace(text: string): string {
  const whitespace = /[\t-\r\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]/u
  let first = 0
  let last = text.length
  while (first < last && whitespace.test(text[first])) first++
  while (last > first && whitespace.test(text[last - 1])) last--
  return text.slice(first, last)
}

export function directorySearch(options: UserSearchOptions) {
  if (!isRecord(options) || Object.prototype.toString.call(options) !== '[object Object]' ||
      Object.keys(options).some(key => !['search', 'status', 'page', 'size', 'signal'].includes(key))) {
    throw new TypeError('Unsupported user search options')
  }
  const { search, status, page, size } = options
  const number = page === undefined ? 0 : page
  const limit = size === undefined ? 20 : size
  if (typeof number !== 'number' || !Number.isSafeInteger(number) || number < 0 ||
      typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
      number * limit > 2_147_483_647) {
    throw new TypeError('Invalid user search page or size')
  }
  const params = new URLSearchParams()
  if (search !== undefined) {
    if (typeof search !== 'string') throw new TypeError('Expected user search text')
    const term = stripWhitespace(search)
    if (term.length > 256 || /[\0\ud800-\udfff]/u.test(term) || [...term].length > 128) {
      throw new TypeError('Invalid user search text (maximum 128 code points)')
    }
    if (term) params.set('search', term)
  }
  if (status !== undefined) {
    if (!isUserStatus(status)) throw new TypeError('Invalid user status')
    params.set('status', status)
  }
  if (page !== undefined) params.set('page', String(page))
  if (size !== undefined) params.set('size', String(size))
  const query = params.toString()
  return { path: '/open/v1/users' + (query ? '?' + query : ''), number, size: limit, status }
}

function nullableText(value: unknown): value is string | null {
  return value === null || (typeof value === 'string' && stripWhitespace(value).length > 0)
}

export function parseUserSummary(value: unknown, expectedId?: string): UserSummary {
  const { id, displayName, username, status } = exactRecord(value, ['id', 'displayName', 'username', 'status'], 'user')
  const userId = directoryId(id)
  if ((expectedId !== undefined && userId !== expectedId) || !isUserStatus(status) ||
      !nullableText(displayName) || !nullableText(username)) {
    throw new TypeError('Invalid user summary')
  }
  return { id: userId, displayName, username, status }
}

export function parseUserPage(value: unknown, query: ReturnType<typeof directorySearch>): UserPage {
  const { content, page } = exactRecord(value, ['content', 'page'], 'user search')
  const { number, size, totalElements, totalPages } = exactRecord(page, ['number', 'size', 'totalElements', 'totalPages'], 'user page')
  if (!Array.isArray(content) || number !== query.number || size !== query.size ||
      typeof totalElements !== 'number' || !Number.isSafeInteger(totalElements) || totalElements < 0 ||
      totalPages !== Math.ceil(totalElements / size) ||
      content.length !== Math.max(0, Math.min(size, totalElements - number * size))) {
    throw new TypeError('Invalid user pagination')
  }
  const users = content.map((entry: unknown) => parseUserSummary(entry))
  if (new Set(users.map(user => user.id)).size !== users.length ||
      (query.status !== undefined && users.some(user => user.status !== query.status))) {
    throw new TypeError('Inconsistent user search results')
  }
  return { content: users, page: { number, size, totalElements, totalPages } }
}

export function parseUserBatch(value: unknown, ids: readonly string[]): UserBatchGetResponse {
  const { items } = exactRecord(value, ['items'], 'user batch')
  if (!Array.isArray(items) || items.length !== ids.length) throw new TypeError('Invalid user batch length')
  const seen = new Map<string, UserSummary | null>()
  const results = items.map((item: unknown, index) => {
    const { userId, user } = exactRecord(item, ['userId', 'user'], 'user batch item')
    const id = directoryId(userId)
    if (id !== ids[index]) throw new TypeError('Invalid user batch position')
    const summary = user === null ? null : parseUserSummary(user, id)
    const previous = seen.get(id)
    if (previous !== undefined && (previous?.status !== summary?.status ||
        previous?.displayName !== summary?.displayName || previous?.username !== summary?.username)) {
      throw new TypeError('Inconsistent repeated user')
    }
    seen.set(id, summary)
    return { userId: id, user: summary }
  })
  return { items: results }
}
