// Only the shadow animates outside the frame on entry. On exit the host
// already ignores presses and the whole frame can move together.
import { MENU_MOTION, reducedMotion, timing } from "../../ui/motion"
import { SHADOW_ROOM } from "../../ui/curtain"
import type { MenuSide } from "./dom"

export function enterShadow(root: ShadowRoot, f: HTMLIFrameElement, cornerOffer: boolean, origin: string, restore: (anim: Animation) => void) {
  const shadow = document.createElement("div")
  // A corner offer comes in where it rests, from its corner, never past the frame's edges.
  shadow.style.cssText = `all:initial;position:absolute;inset:0;border-radius:${f.style.borderRadius};box-shadow:${f.style.boxShadow};pointer-events:none;transform-origin:${cornerOffer ? "100% 0" : origin};`
  root.insertBefore(shadow, f.parentElement ?? f)
  f.style.boxShadow = "none"
  const anim = shadow.animate(
    reducedMotion()
      ? [{ opacity: 0 }, { opacity: 1 }]
      : [
          { opacity: 0, transform: "scale(0.96)" },
          { opacity: 1, transform: "none" },
        ],
    timing(cornerOffer ? MENU_MOTION.openCorner : MENU_MOTION.open),
  )
  const done = () => {
    shadow.remove()
    restore(anim)
  }
  anim.finished.then(done, done)
  return anim
}

/** The frame moves *under* the field. Its stationary parent owns the cut
 * so neither the frame, its rim nor its shadow can slide across the input. */
export function leaveFrame(f: HTMLElement, corner: boolean, side: MenuSide | null, gap: number, done: () => void) {
  if (typeof f.animate !== "function") return done()
  const reduced = reducedMotion()
  let anim: Animation
  if (side && !reduced && f.parentElement) {
    const room = SHADOW_ROOM
    const below = side === "below"
    const travel = (below ? -1 : 1) * (f.getBoundingClientRect().height + gap + room)
    const clip = `inset(-${below ? gap : room}px -${room}px -${below ? room : gap}px)`
    Object.assign(f.parentElement.style, { display: "block", position: "absolute", inset: "0", clipPath: clip })
    anim = f.animate([{ translate: "0 0" }, { translate: `0 ${travel}px` }], { ...timing(MENU_MOTION.dismiss), fill: "forwards" })
  } else {
    // The ink leaves first. Even over a narrow, filled input there is only
    // one line to read when the small empty plate starts to dissolve.
    f.style.transformOrigin = corner ? "top right" : "right center"
    const end = reduced ? {} : { transform: "scale(0.94)" }
    anim = f.animate([{ opacity: 1 }, { opacity: 1, offset: 0.5 }, { ...end, opacity: 0 }], {
      duration: MENU_MOTION.fadeIn, easing: "ease-in-out", fill: "forwards",
    })
  }
  anim.finished.then(done, done)
  setTimeout(done, 900)
}
