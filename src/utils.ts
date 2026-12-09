// src/utils.ts
export function generateULID(): string {
  const now = Date.now();
  const time = now.toString(16).padStart(12, '0');
  const random = Array.from({ length: 10 }, () => Math.floor(Math.random() * 16).toString(16)).join('');
  return time + random;
}
