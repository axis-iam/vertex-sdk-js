import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { arrayBuffer } from 'node:stream/consumers'

export interface DirectoryRequest {
  method: 'GET' | 'POST' | 'PATCH'
  headers: Record<string, string>
  body?: string
  signal?: AbortSignal
}

export interface DirectoryResponse {
  status: number
  contentType?: string
  retryAfter?: string
  arrayBuffer(): Promise<ArrayBuffer>
}

// Node fetch can replay a bodyless GET on 421. Send one request and expose the first response.
export function sendDirectoryRequest(url: string, init: DirectoryRequest): Promise<DirectoryResponse> {
  const endpoint = new URL(url)
  const request = endpoint.protocol === 'https:' ? httpsRequest : httpRequest
  const headers = { ...init.headers, 'Cache-Control': 'no-store', 'Accept-Encoding': 'identity' }
  return new Promise((resolve, reject) => {
    // Node closes an unsolicited 101 upgrade without emitting a response or an error.
    const closedBeforeResponse = () => reject(new Error('Connection closed before directory response'))
    const outgoing = request(endpoint, { method: init.method, headers, signal: init.signal }, response => {
      outgoing.off('close', closedBeforeResponse)
      const types = response.headersDistinct['content-type']
      const hints = response.headersDistinct['retry-after']
      resolve({
        status: response.statusCode!,
        contentType: types?.length === 1 ? types[0] : undefined,
        retryAfter: hints?.length === 1 ? hints[0] : undefined,
        arrayBuffer: () => arrayBuffer(response),
      })
    })
    outgoing.on('error', reject)
    outgoing.once('close', closedBeforeResponse)
    outgoing.end(init.body)
  })
}
