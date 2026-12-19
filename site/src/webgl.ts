const SOFTWARE_RENDERER = /swiftshader|llvmpipe|softpipe|lavapipe|microsoft basic/i

type ParallelCompile = { readonly COMPLETION_STATUS_KHR: number }

const CONTEXT_OPTIONS: WebGLContextAttributes = {
  antialias: false,
  alpha: true,
  premultipliedAlpha: true,
  powerPreference: "low-power",
  failIfMajorPerformanceCaveat: true,
}

export function releaseWebGL2(gl: WebGL2RenderingContext) {
  if (!gl.isContextLost()) gl.getExtension("WEBGL_lose_context")?.loseContext()
}

function isSoftwareRenderer(gl: WebGL2RenderingContext): boolean {
  const debug = gl.getExtension("WEBGL_debug_renderer_info")
  const renderer = debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)
  return typeof renderer === "string" && SOFTWARE_RENDERER.test(renderer)
}

/** Acquires a hardware-backed WebGL2 context, returning null on software renderers or major performance caveats. */
export function acquireWebGL2(canvas: HTMLCanvasElement): WebGL2RenderingContext | null {
  const gl = canvas.getContext("webgl2", CONTEXT_OPTIONS)
  if (!gl) return null
  if (isSoftwareRenderer(gl)) {
    releaseWebGL2(gl)
    return null
  }
  return gl
}

/** Defers WebGL initialization past the browser's first painted frame. */
export function afterFirstPaint(fn: () => void): () => void {
  let first = 0, second = 0, cancelled = false
  first = requestAnimationFrame(() => {
    second = requestAnimationFrame(() => { if (!cancelled) fn() })
  })
  return () => { cancelled = true; cancelAnimationFrame(first); cancelAnimationFrame(second) }
}

/** Compiles and links a WebGL2 program without blocking the main thread when KHR_parallel_shader_compile is present. */
export async function linkProgramAsync(
  gl: WebGL2RenderingContext,
  vertexSource: string,
  fragmentSource: string,
  isCancelled: () => boolean,
): Promise<WebGLProgram | null> {
  const vs = gl.createShader(gl.VERTEX_SHADER)
  const fs = gl.createShader(gl.FRAGMENT_SHADER)
  const program = gl.createProgram()
  const cleanup = () => {
    if (vs) gl.deleteShader(vs)
    if (fs) gl.deleteShader(fs)
    if (program) gl.deleteProgram(program)
  }
  if (!vs || !fs || !program) { cleanup(); return null }
  gl.shaderSource(vs, vertexSource); gl.compileShader(vs)
  gl.shaderSource(fs, fragmentSource); gl.compileShader(fs)
  gl.attachShader(program, vs)
  gl.attachShader(program, fs)
  gl.linkProgram(program)

  const parallel = gl.getExtension("KHR_parallel_shader_compile") as ParallelCompile | null
  if (parallel) {
    while (!gl.isContextLost() && !isCancelled() && !gl.getProgramParameter(program, parallel.COMPLETION_STATUS_KHR)) {
      await new Promise<void>(resolve => { requestAnimationFrame(() => resolve()) })
    }
  }
  if (isCancelled() || gl.isContextLost()) { cleanup(); return null }
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    if (!gl.getShaderParameter(vs, gl.COMPILE_STATUS)) console.warn(gl.getShaderInfoLog(vs))
    if (!gl.getShaderParameter(fs, gl.COMPILE_STATUS)) console.warn(gl.getShaderInfoLog(fs))
    console.warn(gl.getProgramInfoLog(program))
    cleanup()
    return null
  }
  gl.deleteShader(vs)
  gl.deleteShader(fs)
  return program
}