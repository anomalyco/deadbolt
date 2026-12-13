// Only the shadow animates outside the frame on entry. On exit the host
// already ignores presses and the whole frame can move together.
import { MENU_MOTION, reducedMotion, timing } from "../../ui/motion"
import { SHADOW, type MenuSide, type Rect } from "./dom"

export function enterShadow(root: ShadowRoot, f: HTMLIFrameElement, radius: number, cornerOffer: boolean, origin: string, restore: (anim: Animation) => void) {
  const shadow = document.createElement("div")
  // A corner offer comes in where it rests, from its corner, never past the frame's edges.
  shadow.style.cssText = `all:initial;position:absolute;inset:0;border-radius:${radius}px;box-shadow:${SHADOW()};pointer-events:none;transform-origin:${cornerOffer ? "100% 0" : origin};`
  root.insertBefore(shadow, f)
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

export function leaveFrame(f: HTMLIFrameElement, travel: boolean, lastTarget: Rect | null, triggerX: number | null, side: MenuSide | null, done: () => void) {
  if (typeof f.animate !== "function") return done()
  const keyframes = reducedMotion()
    ? [{ opacity: 1 }, { opacity: 0 }]
    : travel
      ? [
          { opacity: 1, transform: "none" },
          { opacity: 0, transform: `translate(${Math.min(40, innerWidth - (lastTarget?.left ?? 0) - (lastTarget?.width ?? 0))}px, -36px) scale(0.6)` },
        ]
      : [
          { opacity: 1, transform: "none" },
          { opacity: 0, transform: "scale(0.96)" },
        ]
  const x = Math.max(0, Math.min(lastTarget?.width ?? 0, (triggerX ?? lastTarget?.left ?? 0) - (lastTarget?.left ?? 0)))
  f.style.transformOrigin = travel ? "top right" : side ? `${x}px ${side === "above" ? "bottom" : "top"}` : "center"
  const anim = f.animate(keyframes, { ...(reducedMotion() ? { duration: MENU_MOTION.fadeOut, easing: "ease-out" } : timing(travel ? MENU_MOTION.leaveTravel : MENU_MOTION.leave)), fill: "forwards" })
  anim.finished.then(done, done)
  // In case the page stops the animation from finishing (a hidden tab).
  setTimeout(done, 900)
}
