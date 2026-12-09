//! Deadbolt's installed mark: a stark \`>_\` prompt raised out of ember and ash. The
//! compositor paints it into the page's \`El::effect\` slot; the WGSL is in \`ashes.wgsl\`.

use rune::compose::{Compositor, DeviceKey, Frame};
use rune::render::EffectSite;
use rune::wgpu;
use rune::{El, effect};

use crate::model::App;

/// The one effect slot the main window's compositor knows.
const MARK: u32 = 0x0a5e;
/// The surface, in points. Landscape, like a prompt on a line.
pub(super) const W: f32 = 176.0;
pub(super) const H: f32 = 122.0;

/// The settled frame: past every rise and cooling edge.
const SETTLED: f32 = 9.0;

const SHADER: &str = include_str!("ashes.wgsl");

/// The effect slot the installed page places above its title.
pub(super) fn surface(k: &rune_kit::Kit, at: f64, reduced: bool) -> El {
    effect(MARK)
        .key("ashes")
        .size(W, H)
        .effect_data([at as f32, k.dark as u8 as f32, reduced as u8 as f32, 0.0])
        .a11y_hidden()
}

/// Paints the ash mark and otherwise leaves Rune's own frame alone.
#[derive(Default)]
pub struct Ashes {
    gpu: Option<Gpu>,
    drew: bool,
    animating: bool,
}

struct Gpu {
    key: DeviceKey,
    format: wgpu::TextureFormat,
    srgb: bool,
    pipeline: wgpu::RenderPipeline,
    layer_pipeline: wgpu::RenderPipeline,
    uniform: wgpu::Buffer,
    bind: wgpu::BindGroup,
}

impl Gpu {
    fn new(device: &wgpu::Device, key: DeviceKey, format: wgpu::TextureFormat, srgb: bool) -> Self {
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("deadbolt-ashes"),
            source: wgpu::ShaderSource::Wgsl(SHADER.into()),
        });
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("deadbolt-ashes"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("deadbolt-ashes"),
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });
        let make = |format| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some("deadbolt-ashes"),
                layout: Some(&pipeline_layout),
                vertex: wgpu::VertexState {
                    module: &module,
                    entry_point: Some("vs"),
                    compilation_options: Default::default(),
                    buffers: &[],
                },
                primitive: wgpu::PrimitiveState {
                    topology: wgpu::PrimitiveTopology::TriangleStrip,
                    ..Default::default()
                },
                depth_stencil: None,
                multisample: Default::default(),
                fragment: Some(wgpu::FragmentState {
                    module: &module,
                    entry_point: Some("fs"),
                    compilation_options: Default::default(),
                    targets: &[Some(wgpu::ColorTargetState {
                        format,
                        blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                }),
                multiview_mask: None,
                cache: None,
            })
        };
        let uniform = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("deadbolt-ashes"),
            size: 64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("deadbolt-ashes"),
            layout: &layout,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniform.as_entire_binding(),
            }],
        });
        Self {
            key,
            format,
            srgb,
            pipeline: make(format),
            layer_pipeline: make(wgpu::TextureFormat::Rgba16Float),
            uniform,
            bind,
        }
    }
}

impl Compositor<App> for Ashes {
    fn render(&mut self, f: &mut Frame<'_, App>) {
        let Some(slot) = f.effect_slot(MARK) else {
            self.drew = false;
            self.animating = false;
            f.draw_ui();
            return;
        };
        let key = f.device_key();
        let srgb = f.srgb_blend();
        if self
            .gpu
            .as_ref()
            .is_none_or(|g| g.key != key || g.format != f.format || g.srgb != srgb)
        {
            self.gpu = Some(Gpu::new(f.device, key, f.format, srgb));
        }
        let reduced = slot.data[2] != 0.0;
        self.drew = true;
        self.animating = !reduced;
        let clock = f.rt.t;
        let clear = f.rt.clear_color();
        f.ui.set_fade_stops(f.rt.fade_stops());
        f.ui.prepare(
            f.device,
            f.queue,
            &mut f.rt.text.atlas,
            &f.rt.instances,
            f.size,
        );
        let queue = f.queue;
        let Some(gpu) = self.gpu.as_ref() else {
            return;
        };
        f.ui.draw_with(f.encoder, f.target, clear, &mut |pass, site| {
            if site.mark != MARK {
                return;
            }
            queue.write_buffer(&gpu.uniform, 0, &uniform(site, clock));
            let pipeline = if site.format == wgpu::TextureFormat::Rgba16Float {
                &gpu.layer_pipeline
            } else {
                &gpu.pipeline
            };
            pass.set_pipeline(pipeline);
            pass.set_bind_group(0, &gpu.bind, &[]);
            pass.draw(0..4, 0..1);
        });
    }

    fn release_gpu(&mut self) {
        self.gpu = None;
    }

    fn animating(&self) -> bool {
        self.animating
    }

    fn draws_own(&self) -> bool {
        self.drew
    }
}

/// The slot's values in points, relative to the pass it draws in, packed for the uniform buffer.
fn uniform(site: &EffectSite<'_>, clock: f64) -> [u8; 64] {
    let scale = site.scale.max(0.0001);
    let rect = site.instance.rect;
    let at = site.data[0] as f64;
    let age = if site.data[2] != 0.0 {
        SETTLED
    } else {
        (clock - at).max(0.0) as f32
    };
    let x = (rect[0] - site.origin[0]) / scale;
    let y = (rect[1] - site.origin[1]) / scale;
    let values = [
        [
            age,
            site.data[1],
            site.data[2],
            site.srgb_blend as u8 as f32,
        ],
        [scale, 1.0, 0.0, 0.0],
        [
            site.size[0] as f32 / scale,
            site.size[1] as f32 / scale,
            0.0,
            0.0,
        ],
        [x, y, rect[2] / scale, rect[3] / scale],
    ];
    let mut out = [0u8; 64];
    for (i, value) in values.iter().flatten().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_ne_bytes());
    }
    out
}
