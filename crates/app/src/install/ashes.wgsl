// Deadbolt's installed mark: a stark >_ prompt raised out of ember and ash.
//
// One instanced quad per El::effect slot, shaded in the slot's points. Everything is a pure
// function of the slot's age, so a tooling --at snapshot is exact. Output is premultiplied
// colour, linear unless the frame blends in sRGB (Uniforms.p0.w).

struct Uniforms {
    // age, dark, reduced, encode
    p0: vec4<f32>,
    // device pixels per point, opacity, -, -
    p1: vec4<f32>,
    // viewport in points, -, -
    p2: vec4<f32>,
    // slot rect in points: x, y, width, height
    p3: vec4<f32>,
};

@group(0) @binding(0) var<uniform> u: Uniforms;

struct Varyings {
    @builtin(position) position: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs(@builtin(vertex_index) index: u32) -> Varyings {
    var corners = array<vec2<f32>, 4>(
        vec2<f32>(0.0, 0.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(0.0, 1.0),
        vec2<f32>(1.0, 1.0),
    );
    let corner = corners[index];
    let rect = u.p3;
    let world = rect.xy + corner * rect.zw;
    let viewport = max(u.p2.xy, vec2<f32>(1.0, 1.0));
    var out: Varyings;
    out.position = vec4<f32>(
        world.x / viewport.x * 2.0 - 1.0,
        1.0 - world.y / viewport.y * 2.0,
        0.0,
        1.0,
    );
    out.uv = corner;
    return out;
}

fn hash21(p: vec2<f32>) -> f32 {
    var q = fract(p * vec2<f32>(123.34, 456.21));
    q += dot(q, q + 45.32);
    return fract(q.x * q.y);
}

fn sd_segment(p: vec2<f32>, a: vec2<f32>, b: vec2<f32>) -> f32 {
    let pa = p - a;
    let ba = b - a;
    let h = clamp(dot(pa, ba) / max(dot(ba, ba), 1e-5), 0.0, 1.0);
    return length(pa - ba * h);
}

fn sd_round_box(p: vec2<f32>, half: vec2<f32>, radius: f32) -> f32 {
    let q = abs(p) - half + vec2<f32>(radius);
    return length(max(q, vec2<f32>(0.0))) + min(max(q.x, q.y), 0.0) - radius;
}

fn chevron_sdf(p: vec2<f32>) -> f32 {
    let a = sd_segment(p, vec2<f32>(58.0, 41.0), vec2<f32>(80.0, 62.0));
    let b = sd_segment(p, vec2<f32>(80.0, 62.0), vec2<f32>(58.0, 83.0));
    return min(a, b) - 3.8;
}

fn underscore_sdf(p: vec2<f32>) -> f32 {
    return sd_segment(p, vec2<f32>(94.0, 83.0), vec2<f32>(118.0, 83.0)) - 3.8;
}

// A critically damped step: fast off the mark, no bounce, a firm place to land.
fn settle(t: f32) -> f32 {
    let k = 6.5;
    let x = clamp(t, 0.0, 1.0);
    let s = 1.0 - exp(-k * x) * (1.0 + k * x);
    return clamp(s / 0.9985, 0.0, 1.0);
}

// A slow, broad curl that bends the embers' paths without making them wander.
fn curl(p: vec2<f32>, t: f32) -> vec2<f32> {
    let x = sin(p.y * 0.085 + t * 0.42) + 0.55 * sin(p.y * 0.19 - t * 0.63 + p.x * 0.031);
    let y = cos(p.x * 0.074 - t * 0.35) + 0.55 * cos(p.x * 0.17 + t * 0.47 + p.y * 0.042);
    return vec2<f32>(x, y) * 2.4;
}

// One sparse field of rising cinders. Each cell may hold a cinder that drifts up through it
// and fades before the cell wraps.
fn ember_layer(p: vec2<f32>, t: f32, cell: f32, speed: f32, seed: f32) -> vec2<f32> {
    let q = (p + curl(p, t) * 0.35) / cell + vec2<f32>(0.0, t * speed);
    let id = floor(q);
    let f = fract(q);
    let h = hash21(id + vec2<f32>(seed));
    let alive = smoothstep(0.68, 0.74, h);
    let centre = vec2<f32>(
        0.16 + 0.68 * hash21(id + vec2<f32>(seed + 11.3)),
        0.14 + 0.72 * hash21(id + vec2<f32>(seed + 27.9)),
    );
    let d = length(f - centre);
    let r = 0.05 + 0.07 * hash21(id + vec2<f32>(seed + 5.1));
    let core = 1.0 - smoothstep(0.0, r, d);
    let halo = exp(-d * 11.0) * 0.40;
    let fade = smoothstep(0.02, 0.14, f.y) * (1.0 - smoothstep(0.84, 0.98, f.y));
    return vec2<f32>(core, halo) * alive * fade;
}

fn to_linear(c: vec3<f32>) -> vec3<f32> {
    let lo = c / 12.92;
    let hi = pow((c + vec3<f32>(0.055)) / 1.055, vec3<f32>(2.4));
    return select(hi, lo, c <= vec3<f32>(0.04045));
}

fn to_srgb(c: vec3<f32>) -> vec3<f32> {
    let lo = c * 12.92;
    let hi = 1.055 * pow(max(c, vec3<f32>(0.0)), vec3<f32>(1.0 / 2.4)) - 0.055;
    return select(hi, lo, c <= vec3<f32>(0.0031308));
}

@fragment
fn fs(in: Varyings) -> @location(0) vec4<f32> {
    let age = u.p0.x;
    let dark = u.p0.y > 0.5;
    let reduced = u.p0.z > 0.5;
    let encode = u.p0.w > 0.5;
    let scale = max(u.p1.x, 0.0001);

    let size = u.p3.zw;
    let p = in.uv * size;
    // Under Reduce Motion the drift holds still; the age stays settled.
    let t = select(age, 0.0, reduced);

    // Deadbolt's ink: warm bone and steel, and Deadbolt red (#ff2a2a) from the site's print.
    let bone = to_linear(select(vec3<f32>(0.105, 0.095, 0.082), vec3<f32>(0.910, 0.894, 0.863), dark));
    let steel = to_linear(select(vec3<f32>(0.290, 0.270, 0.240), vec3<f32>(0.640, 0.618, 0.580), dark));
    let ember = to_linear(select(vec3<f32>(0.820, 0.100, 0.100), vec3<f32>(1.000, 0.165, 0.165), dark));
    let hot = to_linear(select(vec3<f32>(0.940, 0.135, 0.135), vec3<f32>(1.000, 0.210, 0.195), dark));
    let ash = to_linear(select(vec3<f32>(0.360, 0.335, 0.300), vec3<f32>(0.555, 0.525, 0.480), dark));
    let light_k = select(0.55, 1.0, dark);

    // The bed the prompt rises through. Its line sits just under the resting underscore.
    let bed_y = 88.0;

    let rise_chev = settle((age - 0.10) / 0.85);
    let rise_bar = settle((age - 0.45) / 0.85);
    let y_chev = (1.0 - rise_chev) * 30.0;
    let y_bar = (1.0 - rise_bar) * 30.0;

    let dc = chevron_sdf(p - vec2<f32>(0.0, y_chev));
    let db = underscore_sdf(p - vec2<f32>(0.0, y_bar));

    let aa_c = max(fwidth(dc), 0.55 / scale);
    let aa_b = max(fwidth(db), 0.55 / scale);
    let wipe = 1.0 - smoothstep(bed_y - 2.0, bed_y + 2.0, p.y);

    let a_c = (1.0 - smoothstep(-aa_c, aa_c, dc))
        * smoothstep(0.0, 0.20, rise_chev)
        * wipe;
    let pulse = select(1.0, 1.0 + 0.035 * sin((age - 1.7) * 2.2), age > 1.7);
    let a_b = (1.0 - smoothstep(-aa_b, aa_b, db))
        * smoothstep(0.0, 0.20, rise_bar)
        * wipe
        * select(pulse, 1.0, reduced);

    // Heat lives at the cut edges: the glyph cuts in hot, then cools to matte bone.
    let heat_c = exp(-max(age - 1.05, 0.0) * 1.7) * smoothstep(0.0, 0.25, rise_chev);
    let heat_b = exp(-max(age - 1.40, 0.0) * 1.7) * smoothstep(0.0, 0.25, rise_bar);

    var colour = vec3<f32>(0.0);
    var alpha = 0.0;

    // Additive red rim first, so it reads as light rather than paint.
    let rim_c = exp(-abs(dc) * 0.55) * heat_c;
    let rim_b = exp(-abs(db) * 0.55) * heat_b;
    colour += ember * (rim_c * 0.72 + rim_b * 0.62) * light_k;

    // The rising prompt: Deadbolt red at first, cold bone at rest.
    let fill_c = mix(bone, hot, heat_c * 0.94);
    let fill_b = mix(bone, hot, heat_b * 0.94);
    colour += fill_c * a_c * (1.0 - alpha);
    alpha += a_c * (1.0 - alpha);
    colour += fill_b * a_b * (1.0 - alpha);
    alpha += a_b * (1.0 - alpha);

    // Cinders drifting up around the prompt, and the smouldering bed they leave.
    let oval = 1.0 - smoothstep(0.72, 1.0, length((p - vec2<f32>(88.0, 64.0)) / vec2<f32>(66.0, 58.0)));
    let fine = ember_layer(p, t, 15.0, 0.44, 8.0);
    let coarse = ember_layer(p, t, 24.0, 0.30, 3.0);
    let cinders = (coarse.x + fine.x * 0.75) * oval;
    let cinder_glow = (coarse.y * 0.9 + fine.y * 0.7) * oval;
    let cool = exp(-max(age - 0.65, 0.0) * 1.15);
    let cinder = mix(ash, ember, 0.20 + 0.80 * cool);
    colour += cinder * (cinders * 1.55 + cinder_glow * 0.45) * light_k;
    alpha += cinders * 0.55 + cinder_glow * 0.09;

    let bed = exp(-pow((p.y - 84.0) / 11.0, 2.0)) * exp(-pow((p.x - 88.0) / 46.0, 2.0));
    let ash_a = bed * (0.025 + 0.075 * cool);
    colour += mix(ash, ember, cool * 0.35) * ash_a * light_k;
    alpha += ash_a;

    // Quiet dust, almost still: the surface is never empty, never busy.
    let dust = ember_layer(p + vec2<f32>(41.0, 7.0), t * 0.55, 33.0, 0.14, 21.0);
    colour += ash * dust.x * 0.34;
    alpha += dust.x * 0.11 + dust.y * 0.02;

    // Feather to nothing well inside the slot: no rectangle, no seam on either theme.
    let half = size * 0.5 - vec2<f32>(1.0);
    let edge_d = sd_round_box(p - size * 0.5, half, 28.0);
    let feather = 1.0 - smoothstep(-24.0, 0.0, edge_d);
    colour *= feather;
    alpha *= feather;

    alpha = clamp(alpha, 0.0, 1.0);
    colour = clamp(colour, vec3<f32>(0.0), vec3<f32>(alpha));
    if (encode) {
        if (alpha > 0.0001) {
            colour = to_srgb(clamp(colour / alpha, vec3<f32>(0.0), vec3<f32>(1.0))) * alpha;
        }
    }
    return vec4<f32>(colour, alpha);
}
