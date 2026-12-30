'use client'
// Browser-side part of the JavaScript challenge (see challenge.ts).

import { analyzeFingerprint, requestChallenge } from '@/app/actions'
import type { AnalysisResult, Challenge, ChallengeAnswer, FingerprintPayload } from './types'

async function solve({ token, difficulty }: Challenge): Promise<ChallengeAnswer | null> {
  if (!globalThis.crypto?.subtle) return null
  const encoder = new TextEncoder()
  const BATCH = 64
  for (let start = 0; start < 1_000_000; start += BATCH) {
    const hashes = await Promise.all(
      Array.from({ length: BATCH }, (_, i) =>
        crypto.subtle.digest('SHA-256', encoder.encode(`${token}:${start + i}`))),
    )
    for (let i = 0; i < BATCH; i++) {
      const first32 = new DataView(hashes[i]).getUint32(0)
      if (Math.clz32(first32) >= difficulty) return { token, solution: String(start + i) }
    }
  }
  return null
}

// Solves a new challenge, then sends the fingerprint with the answer.
export async function challengeAndAnalyze(payload: FingerprintPayload): Promise<AnalysisResult> {
  const challenge = await requestChallenge()
  const answer = challenge ? await solve(challenge) : null
  return analyzeFingerprint(payload, answer)
}
