import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { arrayBuffer } from 'node:stream/consumers'
import { parseStrictJSON } from './iam-client.js'
import { sendDirectoryRequest, type DirectoryRequest, type DirectoryResponse } from './user-directory-transport.js'

interface OrganizationResponse extends DirectoryResponse {
  etag?: string
}

// JSON.parse can round a fraction to a safe integer (including zero). All numeric
// fields on these DTOs are required integers. Mark only such lossy tokens invalid,
// leaving quoted strings, exact integers like 10e-1 and extension fields usable.
export function parseManagementJson(text: string, mode: 'exact' | 'integerTokens' = 'exact'): unknown {
  const parsed = parseStrictJSON(text)
  const checked = text.replace(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g, token => {
    if (token.startsWith('"') || !/[.eE]/.test(token)) return token
    if (mode === 'integerTokens') throw new SyntaxError('Expected a JSON integer')
    if (!Number.isSafeInteger(Number(token))) return token
    const [mantissa, exponent = '0'] = token.split(/[eE]/)
    const [whole, fraction = ''] = mantissa.split('.')
    const places = fraction.length - Number(exponent)
    // Keep a non-integer number so nullable fields like member.email also reject it.
    if (places > 0 && /[1-9]/.test((whole + fraction).slice(-places))) return '0.5'
    return token
  })
  return checked === text ? parsed : JSON.parse(checked)
}

// Like the directory transport, read the first response even on 307 and 421.
// Organization create/get/update also need the original, unique ETag.
export function sendOrganizationRequest(url: string, init: DirectoryRequest, tagged: boolean): Promise<OrganizationResponse> {
  if (!tagged) return sendDirectoryRequest(url, init)
  const endpoint = new URL(url)
  const request = endpoint.protocol === 'https:' ? httpsRequest : httpRequest
  const headers = { ...init.headers, 'Cache-Control': 'no-store', 'Accept-Encoding': 'identity' }
  return new Promise((resolve, reject) => {
    const closed = () => reject(new TypeError('Organization request closed before response'))
    const outgoing = request(endpoint, { method: init.method, headers, signal: init.signal }, response => {
      outgoing.off('close', closed)
      const { etag, 'content-type': types, 'retry-after': hints } = response.headersDistinct
      resolve({
        status: response.statusCode!,
        etag: etag?.length === 1 ? etag[0] : undefined,
        contentType: types?.length === 1 ? types[0] : undefined,
        retryAfter: hints?.length === 1 ? hints[0] : undefined,
        arrayBuffer: () => arrayBuffer(response),
      })
    })
    outgoing.on('error', reject)
    outgoing.once('close', closed)
    outgoing.end(init.body)
  })
}
