import { shellColors } from "./geometry.generated"

/** Both sides of a fold draw the same single device-pixel edge. */
export function shellShadow(opacity = 1, tone?: "light" | "dark" | null) {
  if (opacity <= 0.001) return "none"
  const dark = tone ? tone === "dark" : matchMedia("(prefers-color-scheme: dark)").matches
  const { rim, catchlight, contact, ambient } = shellColors[dark ? 1 : 0]
  const px = 1 / (globalThis.devicePixelRatio || 1)
  const fade = (color: string) => opacity >= 1 ? color : `color-mix(in srgb, ${color} ${opacity * 100}%, transparent)`
  return [
    `0 0 0 ${px}px ${fade(rim)}`,
    `0 ${-px}px 0 ${fade(catchlight)}`,
    `0 2px 4px ${fade(contact)}`,
    `0 8px 16px ${fade(ambient)}`,
  ].join(", ")
}
