// Server-side part of the JavaScript challenge.
//
// The server signs a random token. The browser must find a number whose
// SHA-256 hash, combined with the token, starts with DIFFICULTY zero bits.
// A client that does not run JavaScript cannot answer.

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'crypto'
import { getRedis } from './redis'
import type { Challenge, ChallengeAnswer } from './types'

const DIFFICULTY  = 12              // about 4,000 hashes on average
const MAX_AGE_SEC = 5 * 60
const SESSION_TTL = 30 * 60         // matches session/redis.go

// The prefix keeps these signatures separate from those of the session cookie.
function sign(body: string, secret: string): string {
  return createHmac('sha256', secret).update(`challenge:${body}`).digest('hex')
}

export function createChallenge(secret: string): Challenge {
  const body = `${randomBytes(16).toString('hex')}.${Math.floor(Date.now() / 1000)}.${DIFFICULTY}`
  return { token: `${body}.${sign(body, secret)}`, difficulty: DIFFICULTY }
}

function leadingZeroBits(hash: Buffer): number {
  let bits = 0
  for (const byte of hash) {
    if (byte !== 0) return bits + Math.clz32(byte) - 24
    bits += 8
  }
  return bits
}

export type ChallengeStatus = 'passed' | 'missing' | 'invalid' | 'expired' | 'reused'

export async function checkChallenge(answer: ChallengeAnswer | null, secret: string): Promise<ChallengeStatus> {
  if (!answer) return 'missing'
  // The answer comes from the client: check its types before using it.
  const { token, solution } = answer
  if (typeof token !== 'string' || token.length > 200) return 'invalid'
  if (typeof solution !== 'string' || !/^\d{1,10}$/.test(solution)) return 'invalid'

  const parts = token.split('.')
  if (parts.length !== 4) return 'invalid'
  const [nonce, issuedAt, difficulty, signature] = parts

  const expected = Buffer.from(sign(`${nonce}.${issuedAt}.${difficulty}`, secret))
  const received = Buffer.from(signature)
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) return 'invalid'

  if (Date.now() / 1000 - Number(issuedAt) > MAX_AGE_SEC) return 'expired'

  const hash = createHash('sha256').update(`${token}:${solution}`).digest()
  if (leadingZeroBits(hash) < Number(difficulty)) return 'invalid'

  // Each token is accepted only once.
  const redis = getRedis()
  if (redis) {
    const first = await redis.set(`challenge:${nonce}`, '1', 'EX', MAX_AGE_SEC + 10, 'NX')
    if (first !== 'OK') return 'reused'
  }
  return 'passed'
}

// Remembers that this session has run JavaScript (read by the no-JS pages).
export async function markSessionVerified(sessionId: string): Promise<void> {
  const redis = getRedis()
  if (!redis) return
  const key = `session:${sessionId}`
  await redis.multi().hset(key, 'js_verified', '1').expire(key, SESSION_TTL).exec()
}
