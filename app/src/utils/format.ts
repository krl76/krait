import { formatLocalizedText } from "../i18n";
import type { ApiError } from "../types/krait";

const UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  if (unitIndex === 0) {
    return `${Math.round(value)} B`;
  }
  return `${value.toFixed(1)} ${UNITS[unitIndex]}`;
}

export function formatDate(unixSecs: number, locale?: string): string {
  if (!Number.isFinite(unixSecs) || unixSecs <= 0) {
    return "";
  }
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "short",
    day: "numeric",
  }).format(new Date(unixSecs * 1000));
}

export function isApiError(value: unknown): value is ApiError {
  return (
    typeof value === "object" &&
    value !== null &&
    "code" in value &&
    typeof (value as ApiError).code === "string" &&
    "message" in value &&
    typeof (value as ApiError).message === "object" &&
    (value as ApiError).message !== null &&
    "key" in (value as ApiError).message &&
    typeof (value as ApiError).message.key === "string"
  );
}

export function formatErrorDetail(err: unknown, fallback: string): string {
  if (isApiError(err)) {
    return formatLocalizedText(err.message);
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}
