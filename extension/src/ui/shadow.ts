/** The two documents exchange ownership at the boundary of a fold. */
export function shellShadow(opacity = 1) {
  if (opacity <= 0.001) return "none"
  const dark = matchMedia("(prefers-color-scheme: dark)").matches
  const rim = 1 / (globalThis.devicePixelRatio || 1)
  const a = (v: number) => (v * opacity).toFixed(3)
  return [
    `0 0 0 ${rim}px rgb(${dark ? "255 255 255" : "0 0 0"} / ${a(dark ? 0.16 : 0.12)})`,
    `0 2px 4px rgb(0 0 0 / ${a(dark ? 0.24 : 0.09)})`,
    `0 8px 16px rgb(0 0 0 / ${a(dark ? 0.26 : 0.06)})`,
  ].join(", ")
}
