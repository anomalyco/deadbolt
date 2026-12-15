const SVG_NS = "http://www.w3.org/2000/svg"

/** Builds the two-primitive Deadbolt keyhole icon without innerHTML (Trusted Types safe). */
export function keyhole(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg")
  // The round head carries more ink. Shift the viewBox so the blurred
  // centre of mass falls on (12, 12) at every size, including the field badge.
  svg.setAttribute("viewBox", "0 -0.68 24 24")
  svg.setAttribute("class", "keyhole")
  svg.setAttribute("aria-hidden", "true")
  const circle = document.createElementNS(SVG_NS, "circle")
  circle.setAttribute("cx", "12")
  circle.setAttribute("cy", "8.6")
  circle.setAttribute("r", "4.1")
  circle.setAttribute("fill", "currentColor")
  const path = document.createElementNS(SVG_NS, "path")
  path.setAttribute("d", "M10.4 11.4h3.2l1.5 7.5H8.9Z")
  path.setAttribute("fill", "currentColor")
  svg.append(circle, path)
  return svg
}
