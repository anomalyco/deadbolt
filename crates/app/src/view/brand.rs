//! Site brand marks for items, from the browser extension's bundled Simple
//! Icons subset (`extension/static/site-icons/simple-icons.json`, the same
//! file, built by `extension/scripts/simple-icons.ts`). Nothing asks the
//! network: a mark is found by the item's URL host (the nearest parent
//! domain the subset names, so accounts.google.com is google.com's), else by
//! its name when that names a site (`github.com`) or is a brand's own title
//! (`GitHub`, `Cloudflare (work)`). Items with no mark keep their kind's glyph.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use deadbolt_core::listing::host;
use deadbolt_proto::daemon::{FieldInfo, ItemInfo};
use rune::{Color, El, Icon};
use rune_kit::Kit;

use super::theme::{glyph_tile, icon_tile};

const SIMPLE_ICONS: &str =
    include_str!("../../../../extension/static/site-icons/simple-icons.json");

/// Below this contrast with what it sits on, a mark draws in the glyph ink
/// instead of its brand colour (the extension's threshold): GitHub's near
/// black on a dark tile.
const MIN_CONTRAST: f32 = 1.6;

/// A brand's mark (a 24×24 path) and colour.
pub(crate) struct Brand {
    pub icon: &'static Icon,
    pub color: Color,
}

struct Subset {
    /// Registrable domain to slug.
    domains: HashMap<String, String>,
    /// Lower-cased title to slug.
    titles: HashMap<String, String>,
    /// Slug to (hex colour, path).
    brands: HashMap<String, (String, String)>,
    /// Marks made so far. Each is made once and lives for the process (at
    /// most one per brand in the subset), as Rune keys an icon's raster by
    /// its address.
    made: Mutex<HashMap<String, &'static Brand>>,
}

fn subset() -> Option<&'static Subset> {
    static SUBSET: OnceLock<Option<Subset>> = OnceLock::new();
    SUBSET.get_or_init(|| parse(SIMPLE_ICONS)).as_ref()
}

fn parse(json: &str) -> Option<Subset> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let domains = value
        .get("domains")?
        .as_object()?
        .iter()
        .filter_map(|(domain, slug)| Some((domain.clone(), slug.as_str()?.to_owned())))
        .collect();
    let mut titles = HashMap::new();
    let mut brands = HashMap::new();
    for (slug, brand) in value.get("brands")?.as_object()? {
        let Some([title, hex, path]) = brand.as_array().map(Vec::as_slice) else {
            continue;
        };
        let (Some(title), Some(hex), Some(path)) = (title.as_str(), hex.as_str(), path.as_str())
        else {
            continue;
        };
        titles.insert(title.to_lowercase(), slug.clone());
        brands.insert(slug.clone(), (hex.to_owned(), path.to_owned()));
    }
    Some(Subset {
        domains,
        titles,
        brands,
        made: Mutex::new(HashMap::new()),
    })
}

impl Subset {
    /// The slug for `host` or its nearest parent domain.
    fn by_host(&self, host: &str) -> Option<&str> {
        let labels: Vec<&str> = host.split('.').collect();
        (0..labels.len().saturating_sub(1))
            .find_map(|i| self.domains.get(&labels[i..].join(".")))
            .map(String::as_str)
    }

    /// The slug an item's name gives: a site it names, else a brand whose
    /// title it is, whole or before a dash or a parenthesis ("Bandcamp —
    /// label", "Google (work)").
    fn by_name(&self, name: &str) -> Option<&str> {
        if let Some(slug) = self.by_host(&host(name)) {
            return Some(slug);
        }
        let name = name.trim();
        let head = [" — ", " – ", " - ", " ("]
            .iter()
            .filter_map(|cut| name.split_once(cut).map(|(head, _)| head.trim()))
            .min_by_key(|head| head.len());
        [Some(name), head]
            .into_iter()
            .flatten()
            .find_map(|s| self.titles.get(&s.to_lowercase()))
            .map(String::as_str)
    }

    fn brand(&self, slug: &str) -> Option<&'static Brand> {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(brand) = made.get(slug) {
            return Some(brand);
        }
        let (hex, path) = self.brands.get(slug)?;
        let color = rune::color::hex(&format!("#{hex}"))?;
        let name: &'static str = Box::leak(format!("brand-{slug}").into_boxed_str());
        let body: &'static str = Box::leak(
            format!(r#"<svg viewBox="0 0 24 24"><path d="{path}"/></svg>"#).into_boxed_str(),
        );
        let icon: &'static Icon = Box::leak(Box::new(Icon::svg(name, body)));
        let brand: &'static Brand = Box::leak(Box::new(Brand { icon, color }));
        made.insert(slug.to_owned(), brand);
        Some(brand)
    }
}

/// The brand mark for a verified web URL or host alone (never falling back to
/// an item's title, and never walking past its PSL registrable domain).
pub(crate) fn for_host(url: &str) -> Option<&'static Brand> {
    let subset = subset()?;
    let full = host(url);
    if full.is_empty() {
        return None;
    }
    let reg = deadbolt_core::site::url_site(url).unwrap_or_else(|| full.clone());
    let labels: Vec<&str> = full.split('.').collect();
    let slug = (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .take_while(|cand| cand.len() >= reg.len())
        .find_map(|cand| subset.domains.get(&cand))?;
    subset.brand(slug)
}

/// The brand mark for an item named `name`, at `url` if it has one.
pub(crate) fn for_item(name: &str, url: Option<&str>) -> Option<&'static Brand> {
    let subset = subset()?;
    let slug = url
        .and_then(|u| subset.by_host(&host(u)))
        .or_else(|| subset.by_name(name))?;
    subset.brand(slug)
}

/// WCAG contrast between two colours.
fn contrast(a: Color, b: Color) -> f32 {
    let (x, y) = (a.luminance(), b.luminance());
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// The colour `brand`'s mark takes on `surface`: its own, or `ink` where its
/// own would fade into the surface.
pub(crate) fn ink(brand: &Brand, surface: Color, ink: Color) -> Color {
    if contrast(brand.color, surface) < MIN_CONTRAST {
        ink
    } else {
        brand.color
    }
}

/// The first web address among an item's `fields`: a login's site.
pub(crate) fn url(fields: &[FieldInfo]) -> Option<&str> {
    fields
        .iter()
        .find(|f| f.kind == "url")
        .map(|f| f.value.as_str())
}

/// `item`'s tile: its site's mark, found by its URL (in `item`'s fields,
/// once they're loaded) or its name, else its kind's glyph.
pub(crate) fn item_tile(k: &Kit, item: &ItemInfo, size: f32, radius: f32) -> El {
    match for_item(&item.label, url(&item.fields)) {
        Some(brand) => tile(k, brand, size, radius),
        None => glyph_tile(k, &item.kind, size, radius),
    }
}

/// A `size` tile with `brand`'s mark: the kind glyph tile's surface, the
/// mark in its colour at the glyph's size.
fn tile(k: &Kit, brand: &Brand, size: f32, radius: f32) -> El {
    icon_tile(
        k,
        brand.icon,
        ink(brand, k.c.layer_02, k.c.icon_base),
        size,
        radius,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slug(name: &str, url: Option<&str>) -> Option<&'static str> {
        for_item(name, url)?.icon.name.strip_prefix("brand-")
    }

    #[test]
    fn the_extensions_subset_parses() {
        let subset = subset().expect("the bundled subset");
        assert!(subset.domains.len() > 100, "{}", subset.domains.len());
        assert!(subset.brands.len() > 100, "{}", subset.brands.len());
    }

    #[test]
    fn a_mark_comes_from_the_url_then_the_name() {
        assert_eq!(
            slug("Work", Some("https://github.com/login")),
            Some("github")
        );
        assert_eq!(slug("Mail", Some("accounts.google.com")), Some("google"));
        assert_eq!(slug("github.com", None), Some("github"));
        assert_eq!(slug("www.github.com", None), Some("github"));
        assert_eq!(slug("GitHub", None), Some("github"));
        assert_eq!(slug("Cloudflare (work)", None), Some("cloudflare"));
        assert_eq!(slug("Cloudflare — deploys", None), Some("cloudflare"));
        assert_eq!(slug("Garden notes", None), None);
        assert_eq!(slug("", None), None);
        // The URL wins over the name.
        assert_eq!(slug("GitHub", Some("https://gitlab.com")), Some("gitlab"));
        // A bare host, a subdomain or a path in the URL name the site too.
        assert_eq!(slug("Work", Some("github.com")), Some("github"));
        assert_eq!(
            slug("Work", Some("https://gist.github.com/x")),
            Some("github")
        );
        // A URL the subset doesn't know falls back to the name for vault items,
        // while `for_host` resolves strictly from the destination host.
        assert_eq!(
            slug("GitHub", Some("https://intranet.acme.test")),
            Some("github")
        );
        assert_eq!(
            for_host("https://idmsa.apple.com").and_then(|b| b.icon.name.strip_prefix("brand-")),
            Some("apple")
        );
        assert_eq!(
            for_host("https://www.stripe.com").and_then(|b| b.icon.name.strip_prefix("brand-")),
            Some("stripe")
        );
        assert!(for_host("https://intranet.acme.test").is_none());
        assert!(for_host("https://github.com.attacker.example").is_none());
        assert_eq!(slug("Work", Some("https://intranet.acme.test")), None);
    }

    #[test]
    fn a_pages_url_is_its_first_url_field() {
        let field = |name: &str, kind: &str, value: &str| FieldInfo {
            name: name.into(),
            kind: kind.into(),
            value: value.into(),
        };
        let fields = [
            field("username", "text", "alex@acme.test"),
            field("url", "url", "https://github.com"),
            field("admin-console", "url", "https://gitlab.com"),
        ];
        assert_eq!(url(&fields), Some("https://github.com"));
        assert_eq!(url(&fields[..1]), None);
    }

    #[test]
    fn a_mark_is_made_once() {
        let a = for_item("github.com", None).unwrap();
        let b = for_item("GitHub", None).unwrap();
        assert!(std::ptr::eq(a.icon, b.icon));
    }

    #[test]
    fn a_dark_mark_on_a_dark_surface_takes_the_ink() {
        let github = for_item("github.com", None).unwrap();
        let dark = rune::color::hex("#1a1a1a").unwrap();
        let ink = rune::color::hex("#eeeeee").unwrap();
        assert_eq!(super::ink(github, dark, ink), ink);
        let light = rune::color::hex("#f4f4f4").unwrap();
        assert_eq!(super::ink(github, light, ink), github.color);
    }
}
