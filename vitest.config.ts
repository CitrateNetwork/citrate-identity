// AUTH-HARDEN (owner decision 2026-12-08 round 3 item 6): passwords hash with Argon2id at
// 64 MiB / t=3 (about 4x the old 19 MiB / t=2 cost on purpose), and the login rate-limit
// suites drive dozens of real hashes in one test. The default 5 s per test is too short for
// that on a shared CI runner, so tests and hooks get 60 s. Nothing else differs from vitest's
// defaults (same include and exclude).
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
