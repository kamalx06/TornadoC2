import { describe, expect, it } from 'vitest'
import { PARITY, parityFor } from '../src/renderer/src/lib/parity'

describe('parity manifest', () => {
  it('is unique per kind', () => {
    const seen = new Set<string>()
    for (const r of PARITY) {
      const key = `${r.kind}:${r.id}`
      expect(seen.has(key), key).toBe(false)
      seen.add(key)
    }
  })

  it('names the surfaces each status promises', () => {
    for (const r of PARITY) {
      if (r.status === 'both' || r.status === 'cli') expect(r.cli).toBeTruthy()
      if (r.status === 'both' || r.status === 'gui') expect(r.gui).toBeTruthy()
      if (r.status === 'na') expect(r.reason).toBeTruthy()
    }
  })

  it('looks up commands', () => {
    expect(parityFor('halt')?.gui).toMatch(/Halt/)
    expect(parityFor('nope')).toBeUndefined()
  })
})
