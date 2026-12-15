const SVG_NS = "http://www.w3.org/2000/svg"

/**
 * Deadbolt's mark, Soft Flare in its micro cut (eyes opened up to read at
 * 14–18 px), as one even-odd path built without innerHTML (Trusted Types safe).
 * The drawing's centre of mass sits on (12, 12), so every tile and badge that
 * centres the box centres the mark optically too.
 */
const MARK = "M10.349 15.053C10.436 14.624 10.228 14.292 9.833 14.104C7.708 13.091 6.568 10.742 7.087 8.446C7.606 6.15 9.646 4.52 12 4.52C14.354 4.52 16.394 6.15 16.913 8.446C17.432 10.742 16.292 13.091 14.167 14.104C13.772 14.292 13.564 14.624 13.651 15.053L14.942 19.843C15.082 20.392 14.714 20.84 14.148 20.84L9.852 20.84C9.286 20.84 8.918 20.392 9.058 19.843ZM9.025 9.163H10.802C11.169 9.163 11.413 9.428 11.309 9.817C11.1 10.602 10.541 11.126 9.913 11.126C9.286 11.126 8.726 10.602 8.517 9.817C8.413 9.428 8.657 9.163 9.025 9.163ZM13.198 9.163H14.975C15.343 9.163 15.587 9.428 15.483 9.817C15.274 10.602 14.714 11.126 14.087 11.126C13.459 11.126 12.9 10.602 12.69 9.817C12.587 9.428 12.831 9.163 13.198 9.163Z"

export function keyhole(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg")
  svg.setAttribute("viewBox", "0 0 24 24")
  svg.setAttribute("class", "keyhole")
  svg.setAttribute("aria-hidden", "true")
  const path = document.createElementNS(SVG_NS, "path")
  path.setAttribute("d", MARK)
  path.setAttribute("fill", "currentColor")
  path.setAttribute("fill-rule", "evenodd")
  svg.append(path)
  return svg
}
