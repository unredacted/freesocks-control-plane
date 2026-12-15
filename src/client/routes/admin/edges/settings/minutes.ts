/**
 * Long minute values in Settings read as hours (pure; unit-tested in
 * minutes.test.ts). A knob stored in minutes (unit `min`) whose stored value is
 * 120 or more prints and is edited in hours, with up to two decimals; what is
 * stored stays minutes. The choice follows the STORED value, never the text
 * being typed, so the unit does not flip under the cursor.
 *
 * Exports:
 *   HOURS_FROM                 the first minute value shown in hours (120)
 *   inHours(minutes)           whether a stored value shows in hours
 *   toHours(minutes)           minutes -> hours, rounded to two decimals
 *   fromHours(hours)           hours -> whole minutes
 *   hoursBounds(bounds)        minute bounds -> hour bounds (inside the minute range)
 *   minutesWords(minutes)      "45 min", "24 h", "2.5 h"
 */
export const HOURS_FROM = 120;

export const inHours = (minutes: number): boolean =>
  Number.isFinite(minutes) && minutes >= HOURS_FROM;

export const toHours = (minutes: number): number => Math.round((minutes / 60) * 100) / 100;

export const fromHours = (hours: number): number => Math.round(hours * 60);

export function hoursBounds(bounds: { min: number; max: number }): { min: number; max: number } {
  return {
    min: Math.ceil((bounds.min / 60) * 100) / 100,
    max: Math.floor((bounds.max / 60) * 100) / 100,
  };
}

export const minutesWords = (minutes: number): string =>
  inHours(minutes) ? `${toHours(minutes)} h` : `${minutes} min`;
