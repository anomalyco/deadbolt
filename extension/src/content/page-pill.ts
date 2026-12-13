// The two hints that live directly on a page (provider sign-in and the
// pointer to a linked account) don't have the menu frame's stylesheets.
import { geometry, pageColors } from "../ui/geometry.generated"
import { keyhole } from "../ui/keyhole"
import { shellShadow } from "../ui/shadow"

export function pagePill() {
  const { chip } = geometry
  const dark = matchMedia("(prefers-color-scheme: dark)").matches
  const colors = pageColors[dark ? 1 : 0]
  const pill = document.createElement("div")
  pill.style.cssText = `
    position:fixed; display:flex; align-items:center; gap:${chip.gap}px;
    height:${chip.height}px; border-radius:${chip.radius}px;
    padding:0 ${chip.padRight}px 0 ${chip.padLeft}px; box-sizing:border-box;
    background:${colors.raised}; color:${colors.text}; box-shadow:${shellShadow()};
    font:500 12px/16px "Inter",-apple-system,BlinkMacSystemFont,system-ui,sans-serif;
    font-variation-settings:"wght" 530; letter-spacing:-.04px; -webkit-font-smoothing:antialiased;
    white-space:nowrap; pointer-events:none; user-select:none;`
  const mark = keyhole()
  mark.style.cssText = `
    display:block; flex:none; width:${chip.tile}px; height:${chip.tile}px;
    border-radius:${chip.tileRadius}px; background:${colors.tile}; color:${colors.keyhole};`
  const label = document.createElement("span")
  label.style.cssText = "overflow:hidden;text-overflow:ellipsis"
  pill.append(mark, label)
  return { pill, label, colors, dark }
}
