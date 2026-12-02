/* ============================================================
   ตรวจรูปแบบรหัสผ่าน
   - >= 6 ตัว, มี A-Z/a-z, มี 0-9, มีอักขระพิเศษ, ห้ามมีช่องว่าง
============================================================ */

export const MIN_PASSWORD_LENGTH = 6;
export const MAX_PASSWORD_LENGTH = 64;

/// คืนข้อความ error ถ้าไม่ผ่าน หรือ null ถ้าผ่าน
export function validatePassword(pw: unknown): string | null {
  if (typeof pw !== "string" || pw.length === 0) return "กรุณาระบุรหัสผ่าน";
  if (/[\s\u200B-\u200D\u2060\uFEFF]/.test(pw)) return "รหัสผ่านต้องไม่มีช่องว่าง";
  if (pw.length < MIN_PASSWORD_LENGTH) return `รหัสผ่านต้องมีอย่างน้อย ${MIN_PASSWORD_LENGTH} ตัวอักษร`;
  if (pw.length > MAX_PASSWORD_LENGTH) return `รหัสผ่านต้องไม่เกิน ${MAX_PASSWORD_LENGTH} ตัวอักษร`;
  if (!/[A-Za-z]/.test(pw)) return "รหัสผ่านต้องมีตัวอักษรภาษาอังกฤษ (A-Z หรือ a-z)";
  if (!/[0-9]/.test(pw)) return "รหัสผ่านต้องมีตัวเลข (0-9)";
  if (!/[^A-Za-z0-9\s\u200B-\u200D\u2060\uFEFF]/.test(pw)) return "รหัสผ่านต้องมีอักขระพิเศษ";
  return null;
}