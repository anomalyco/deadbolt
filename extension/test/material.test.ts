import { expect, test } from "bun:test"
import { join } from "node:path"
import { palette } from "../tokens/deadbolt.tokens.json"
import { ring } from "../src/ui/ring"

const root = join(import.meta.dir, "..")
test("generated theme, geometry and motion are current", () => {
  const result = Bun.spawnSync(["bun", "scripts/tokens.ts", "--check"], { cwd: root })
  expect(result.stderr.toString()).toBe("")
  expect(result.exitCode).toBe(0)
})

const clamp = (v: number) => Math.min(1, Math.max(0, v))
const dot = (a: number[], b: number[]) => a.reduce((s, v, i) => s + v * b[i], 0)
function rgb([l, c, h = 255]: number[]) {
  const a = c * Math.cos(h * Math.PI / 180)
  const b = c * Math.sin(h * Math.PI / 180)
  const x = (l + .3963377774*a + .2158037573*b) ** 3
  const y = (l - .1055613458*a - .0638541728*b) ** 3
  const z = (l - .0894841775*a - 1.291485548*b) ** 3
  return [4.0767416621*x - 3.3077115913*y + .2309699292*z, -1.2684380046*x + 2.6097574011*y - .3413193965*z, -.0041960863*x - .7034186147*y + 1.707614701*z].map(clamp)
}
function lab([r,g,b]: number[]) {
  const l = Math.cbrt(.4122214708*r + .5363325363*g + .0514459929*b)
  const m = Math.cbrt(.2119034982*r + .6806995451*g + .1073969566*b)
  const s = Math.cbrt(.0883024619*r + .2817188376*g + .6299787005*b)
  return [.2104542553*l + .793617785*m - .0040720468*s, 1.9779984951*l - 2.428592205*m + .4505937099*s, .0259040371*l + .7827717662*m - .808675766*s]
}
// Machado, Oliveira & Fernandes (2009), severity 1, linear sRGB.
const matrices = [
  [[.367322,.860646,-.227968],[.280085,.672501,.047413],[-.01182,.04294,.968881]],
  [[.152286,1.052583,-.204868],[.114503,.786281,.099216],[-.003882,-.048116,1.051998]],
  [[1.255528,-.076749,-.178779],[-.078411,.930809,.147602],[.004733,.691367,.3039]],
]
for (const mode of [0,1]) test(`legible ink and distinct status colors, ${mode ? "dark" : "light"}`, () => {
  const color = (role: keyof typeof palette) => rgb(palette[role][mode])
  const y = (role: keyof typeof palette) => dot(color(role), [.212639,.715169,.072192])
  const contrast = (ink: keyof typeof palette, surface: keyof typeof palette, wcag: number, minPhi: number) => {
    const fg = y(ink)
    const bg = y(surface)
    const ratio = (Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05)
    const p = fg < bg ? .55 : .62
    const phi = 115 * Math.abs((fg+.01)**p - (bg+.01)**p)
    expect(ratio, `${ink} on ${surface}`).toBeGreaterThanOrEqual(wcag)
    expect(phi, `${ink} on ${surface}`).toBeGreaterThanOrEqual(minPhi)
  }
  for (const surface of ["surface.base", "surface.raised", "surface.tile", "row.hover", "row.selected", "row.pressed", "button.secondary"] as const) {
    contrast("ink.primary", surface, 7, 75)
    contrast("ink.keyhole", surface, 3, 34)
    for (const role of ["ink.quiet", "ink.ok", "ink.danger", "ink.warn", "ink.focus"] as const) contrast(role, surface, 4.5, 55)
  }
  for (const state of ["button.primary", "button.hover", "button.pressed"] as const) contrast("button.ink", state, 7, 75)

  for (const matrix of matrices) {
    const colors = (["ink.ok","ink.danger","ink.warn"] as const).map(role => lab(matrix.map(row => clamp(dot(row, color(role))))))
    for (const [i, a] of colors.entries()) for (const b of colors.slice(i + 1))
      expect(Math.hypot(...a.map((v, j) => v - b[j]))).toBeGreaterThanOrEqual(.07)
  }
})

test("reduced pending ring is static after one opacity fade", () => {
  const media = globalThis.matchMedia
  const animate = Element.prototype.animate
  const raf = globalThis.requestAnimationFrame
  const effects: KeyframeAnimationOptions[] = []
  const tile = document.body.appendChild(document.createElement("span"))
  Object.defineProperties(tile, { offsetWidth: { value: 18 }, offsetHeight: { value: 18 } })
  try {
    globalThis.matchMedia = () => ({ matches: true }) as MediaQueryList
    globalThis.requestAnimationFrame = () => { throw new Error("idle frame") }
    Element.prototype.animate = ((_, options) => {
      effects.push(options as KeyframeAnimationOptions)
      return { finished: Promise.resolve() } as unknown as Animation
    }) as typeof animate
    const pending = ring(tile)
    expect(effects.map(e => e.duration)).toEqual([180])
    expect(effects.every(e => (e.iterations ?? 1) === 1)).toBe(true)
    pending?.stop()
  } finally {
    tile.remove()
    globalThis.matchMedia = media
    globalThis.requestAnimationFrame = raf
    Element.prototype.animate = animate
  }
})
