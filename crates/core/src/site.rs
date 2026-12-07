//! Which saved logins belong to a web page, for browser autofill.
//!
//! The rules follow those of Foyer, the autofill extension by Ryan Vogel
//! that Deadbolt's extension learned from (no code is shared):
//!
//! - A page's site is its registrable domain under the full Public Suffix
//!   List, private section included, so `alice.github.io` and
//!   `bob.github.io` are different sites. A page on a public suffix itself
//!   (`github.io`) has no site and gets nothing.
//! - A saved URL belongs to the site `domain` when its host is `domain`, a
//!   subdomain of it, or has `domain` as its registrable domain. A URL
//!   without a scheme is read as https. The port and path don't matter.
//! - Logins are offered only to https pages, or http ones on local
//!   development hosts.
//! - Among a site's logins, those saved for the page's own origin come first
//!   (port included, so `localhost:3000` isn't `localhost:5173`), then its
//!   host, then a parent or child of it or a host sharing a parent below the
//!   site, then the rest of the site; see [`Closeness`].
//! - A page is also offered the logins of sites that share its credentials
//!   by Apple's list (`apple/password-manager-resources`), such as
//!   `envato.com` on `themeforest.net` or `twitter.com` on `x.com` (see
//!   [`shared`]), when they were saved for https. They come after every
//!   login of the page's own site.

pub mod recipe;
pub mod shared;

use url::Url;

/// The site of a web page that asked for logins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The page's registrable domain, lowercase.
    pub domain: String,
}

impl Site {
    /// The site of the page at `origin`, if Deadbolt fills logins there.
    pub fn from_origin(origin: &str) -> Result<Self, &'static str> {
        let host = fillable_host(origin).ok_or("Not a secure web page")?;
        let domain = registrable_domain(&host);
        if !valid_domain(&domain) {
            return Err("The page is not on a site of its own");
        }
        Ok(Self { domain })
    }

    /// The site and canonical origin of a bare domain identifier (such as
    /// macOS `ASCredentialServiceIdentifierTypeDomain`), if Deadbolt fills
    /// logins there. Returns `(site, origin_for_ranking)`.
    pub fn from_domain(domain: &str) -> Result<(Self, String), &'static str> {
        let raw = domain.trim();
        if raw.is_empty()
            || raw.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@' | ':')
            })
        {
            return Err("Not a valid domain");
        }
        let parsed = Url::parse(&format!("https://{raw}")).map_err(|_| "Not a valid domain")?;
        let host = host_of(&parsed).ok_or("Not a valid domain")?;
        let bare = host.strip_suffix('.').unwrap_or(&host);
        if is_dotted_quad(bare) {
            return Ok((
                Self {
                    domain: bare.to_string(),
                },
                format!("https://{bare}"),
            ));
        }
        let reg = registrable_domain(bare);
        if !valid_domain(&reg) || !valid_domain(bare) {
            return Err("The domain is not a site of its own");
        }
        let local = bare == "localhost" || bare.ends_with(".localhost") || bare.ends_with(".test");
        let scheme = if local { "http" } else { "https" };
        Ok((Self { domain: reg }, format!("{scheme}://{bare}")))
    }

    /// Whether any of `urls` belongs to this site.
    pub fn matches<'a>(&self, urls: impl IntoIterator<Item = &'a str>) -> bool {
        urls.into_iter().any(|url| self.matches_url(url))
    }

    /// Whether `url` is on this site, or on one that shares its
    /// credentials (see [`shared`]).
    pub fn matches_url(&self, url: &str) -> bool {
        self.owns_url(url) || parse_url(url).is_some_and(|saved| shares(&self.domain, &saved))
    }

    /// Whether `url` is on this site itself, leaving out sites that only
    /// share its credentials.
    pub fn owns_url(&self, url: &str) -> bool {
        url_host(url).is_some_and(|host| host_matches(&host, &self.domain))
    }
}

/// The other sites a login saved at `url` is offered on by Apple's
/// shared-credentials list (see [`shared`]): https only, never its own
/// site, so a login saved on `twitter.com` is offered on `x.com` and not
/// the other way round. Empty for a URL the list knows nothing about.
pub fn shared_sites(url: &str) -> Vec<String> {
    let Some(saved) = parse_url(url).filter(|saved| saved.scheme() == "https") else {
        return Vec::new();
    };
    let Some(host) = host_of(&saved) else {
        return Vec::new();
    };
    let domain = registrable_domain(&host);
    shared::offered_on(&domain)
        .into_iter()
        .filter(|page| *page != domain)
        .collect()
}

/// Whether the login saved at `saved` is offered on the site `domain` by a
/// shared-credentials group: only for https, never another scheme.
fn shares(domain: &str, saved: &Url) -> bool {
    saved.scheme() == "https"
        && host_of(saved).is_some_and(|host| shared::offered(domain, &registrable_domain(&host)))
}

/// A URL's host as WHATWG URL parsing gives it (lowercase, IDNs in
/// punycode, no port), without IPv6 brackets. A URL without `://` is read
/// as https.
pub fn url_host(url: &str) -> Option<String> {
    host_of(&parse_url(url)?)
}

/// A saved URL as WHATWG URL parsing gives it, read as https without `://`.
fn parse_url(url: &str) -> Option<Url> {
    let raw = url.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.contains("://") {
        Url::parse(raw).ok()
    } else {
        Url::parse(&format!("https://{raw}")).ok()
    }
}

fn host_of(parsed: &Url) -> Option<String> {
    let host = parsed.host_str()?.to_lowercase();
    let host = host.strip_prefix('[').unwrap_or(&host);
    let host = host.strip_suffix(']').unwrap_or(host);
    (!host.is_empty()).then(|| host.to_string())
}

/// How closely a saved URL on a page's site matches the page, closest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Closeness {
    /// The page's origin: scheme, host and port.
    Origin,
    /// The page's host, on another scheme or port.
    Host,
    /// A parent or child of the page's host, or a host sharing a parent
    /// with it below the site (`a.eu.example.com`, `b.eu.example.com`).
    Parent,
    /// Elsewhere on the page's site.
    Site,
    /// On another site that shares the page's credentials (see [`shared`]).
    Shared,
}

/// How closely `url` matches the page at `origin`, if it's on its site or
/// one sharing its credentials.
pub fn closeness(origin: &str, url: &str) -> Option<Closeness> {
    let page = Url::parse(origin).ok()?;
    let page_host = host_of(&page)?;
    let saved = parse_url(url)?;
    let host = host_of(&saved)?;
    let site = registrable_domain(&page_host);
    if !host_matches(&host, &site) {
        return (page.scheme() == "https" && shares(&site, &saved)).then_some(Closeness::Shared);
    }
    let trim = |h: &str| h.strip_suffix('.').unwrap_or(h).to_string();
    let (page_host, host) = (trim(&page_host), trim(&host));
    if host == page_host {
        return Some(if saved.origin() == page.origin() {
            Closeness::Origin
        } else {
            Closeness::Host
        });
    }
    let shared = page_host
        .rsplit('.')
        .zip(host.rsplit('.'))
        .take_while(|(a, b)| a == b)
        .count();
    let site_labels = site.split('.').count();
    let nested = host_within(&host, &page_host) || host_within(&page_host, &host);
    Some(if nested || shared > site_labels {
        Closeness::Parent
    } else {
        Closeness::Site
    })
}

/// `host` is `domain` or under it, ignoring case and a trailing dot.
fn host_within(host: &str, domain: &str) -> bool {
    let host = host.to_lowercase();
    let domain = domain.to_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let domain = domain.strip_suffix('.').unwrap_or(&domain);
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// `host` belongs to the site `domain`.
pub fn host_matches(host: &str, domain: &str) -> bool {
    host_within(host, domain) || registrable_domain(host) == domain.to_lowercase()
}

/// The registrable domain of `host` under the full Public Suffix List; an
/// IPv4 address, `localhost` or a single label is its own. A host that is a
/// public suffix itself is returned as it is.
pub fn registrable_domain(host: &str) -> String {
    let host = host.to_lowercase();
    let host = host.strip_prefix("*.").unwrap_or(&host);
    let host = host.strip_suffix('.').unwrap_or(host);
    if is_dotted_quad(host) || host == "localhost" || !host.contains('.') {
        return host.to_string();
    }
    psl::domain(host.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .unwrap_or(host)
        .to_string()
}

fn is_dotted_quad(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A lowercase site name that isn't a public suffix itself.
pub(crate) fn valid_domain(domain: &str) -> bool {
    if domain.is_empty()
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    if domain == "localhost" {
        return true;
    }
    let probe = format!("x.{domain}");
    registrable_domain(&probe) != probe
}

/// The host of `url` if it is a site of its own: an IPv4 address,
/// `localhost`, or a valid domain that is not a public suffix.
fn bare_site_host(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let own =
        is_dotted_quad(host) || (valid_domain(&registrable_domain(host)) && valid_domain(host));
    own.then_some(host)
}

/// The site `url` is on: its host's registrable domain, if that is a site
/// of its own ([`Site::from_origin`]'s rule). `None` for a URL with no host,
/// or one on a public suffix or single non-local label.
pub fn url_site(url: &str) -> Option<String> {
    url_host(url)
        .as_deref()
        .and_then(bare_site_host)
        .map(registrable_domain)
}

/// Normalized domain identifiers for `ASCredentialIdentityStore` from a
/// login's saved URLs, in order without duplicates: each URL's own host,
/// then the sites that share its credentials ([`shared_sites`]), so a login
/// saved on `twitter.com` is registered for `x.com` too, as
/// [`Site::matches_url`] offers it there in the browser. Public suffixes,
/// single labels other than `localhost`, IPv6 addresses and malformed URLs
/// are skipped.
pub fn login_domains<'a>(urls: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for url in urls {
        let Some(host) = url_host(url) else {
            continue;
        };
        let Some(host) = bare_site_host(&host) else {
            continue;
        };
        for domain in std::iter::once(host.to_string()).chain(shared_sites(url)) {
            if !out.contains(&domain) {
                out.push(domain);
            }
        }
    }
    out
}

/// Validates a standalone relying party id (such as macOS
/// `ASPasskeyCredentialRequestParameters.relyingPartyIdentifier`, where the
/// OS already checked the requesting app or frame origin): lowercase domain,
/// never an IP address or a public suffix.
pub fn valid_rp_id(rp_id: &str) -> Result<String, &'static str> {
    if rp_id.is_empty() {
        return Err("the relying party id is empty");
    }
    let rp_id = rp_id.to_ascii_lowercase();
    if is_dotted_quad(&rp_id) || rp_id.contains(':') {
        return Err("an IP address has no relying party id");
    }
    let site = registrable_domain(&rp_id);
    if !valid_domain(&site) || !valid_domain(&rp_id) {
        return Err("not a valid relying party id");
    }
    Ok(rp_id)
}

/// The relying party id a page at `origin` may use for a passkey: `rp_id`
/// if it is the page's host or a parent of it on the same site, else the
/// host when the page names none. Never a public suffix (`github.io`,
/// `co.uk`), an IP address, or another site, as WebAuthn requires.
pub fn rp_id(origin: &str, rp_id: Option<&str>) -> Result<String, &'static str> {
    let host = fillable_host(origin).ok_or("not a secure web page")?;
    let host = host.strip_suffix('.').unwrap_or(&host);
    if is_dotted_quad(host) || host.contains(':') {
        return Err("an IP address has no relying party id");
    }
    let site = registrable_domain(host);
    if !valid_domain(&site) {
        return Err("the page is not on a site of its own");
    }
    let Some(rp_id) = rp_id else {
        return Ok(host.to_string());
    };
    let rp_id = rp_id.to_ascii_lowercase();
    let within = rp_id == host
        || host
            .strip_suffix(rp_id.as_str())
            .is_some_and(|rest| rest.ends_with('.'));
    if !valid_domain(&rp_id) || !within || registrable_domain(&rp_id) != site {
        return Err("the relying party id isn't this page's host or its site");
    }
    Ok(rp_id)
}

/// A URL a page offers to save, trimmed: whole (with a scheme) and on a
/// page Deadbolt fills, by the rule for origins.
pub fn page_url(url: &str) -> Result<&str, &'static str> {
    let url = url.trim();
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("a URL has no spaces");
    }
    fillable_host(url).ok_or("not the URL of a secure web page")?;
    Ok(url)
}

/// The host of `origin` if Deadbolt fills logins there: https, or http on
/// `localhost`, `127.0.0.1`, `*.localhost` or `*.test`.
fn fillable_host(origin: &str) -> Option<String> {
    let url = Url::parse(origin).ok()?;
    let host = url.host_str()?.to_lowercase();
    let bare = host.strip_suffix('.').unwrap_or(&host);
    let local = bare == "localhost"
        || bare == "127.0.0.1"
        || bare.ends_with(".localhost")
        || bare.ends_with(".test");
    match url.scheme() {
        "https" => Some(host),
        "http" if local => Some(host),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(origin: &str) -> Site {
        Site::from_origin(origin).unwrap()
    }

    #[test]
    fn hosts_parse_like_whatwg_urls() {
        assert_eq!(
            url_host("https://GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(url_host("github.com").as_deref(), Some("github.com"));
        assert_eq!(url_host("  github.com/x  ").as_deref(), Some("github.com"));
        assert_eq!(
            url_host("https://github.com:8443/").as_deref(),
            Some("github.com")
        );
        assert_eq!(url_host("localhost:3000").as_deref(), Some("localhost"));
        assert_eq!(url_host("http://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(
            url_host("https://user:pw@github.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            url_host("https://bücher.de").as_deref(),
            Some("xn--bcher-kva.de")
        );
        assert_eq!(
            url_host("https://github.com.").as_deref(),
            Some("github.com.")
        );
        // Without "://" a scheme-looking prefix is userinfo, as in Foyer.
        assert_eq!(url_host("mailto:a@b.com").as_deref(), Some("b.com"));
        assert_eq!(url_host(""), None);
        assert_eq!(url_host("   "), None);
        assert_eq!(url_host("https://"), None);
        assert_eq!(url_host("https://exa mple.com"), None);
        assert_eq!(url_host("not a url"), None);
        assert_eq!(url_host("file:///etc/passwd"), None);
    }

    #[test]
    fn closeness_ranks_origin_host_parent_then_site() {
        use Closeness::*;
        let page = "https://accounts.eu.example.com";
        for (url, want) in [
            ("https://accounts.eu.example.com/login", Some(Origin)),
            ("accounts.eu.example.com", Some(Origin)),
            ("https://accounts.eu.example.com:443/", Some(Origin)),
            ("https://accounts.eu.example.com:8443/", Some(Host)),
            ("http://accounts.eu.example.com", Some(Host)),
            ("https://eu.example.com", Some(Parent)),
            ("https://example.com", Some(Parent)),
            ("https://x.accounts.eu.example.com", Some(Parent)),
            ("https://billing.eu.example.com", Some(Parent)),
            ("https://www.example.com", Some(Site)),
            ("https://us.example.com", Some(Site)),
            ("https://example.org", None),
        ] {
            assert_eq!(closeness(page, url), want, "{url}");
        }
        assert_eq!(
            closeness("http://localhost:3000", "http://localhost:3000/login"),
            Some(Origin)
        );
        assert_eq!(
            closeness("http://localhost:3000", "http://localhost:5173"),
            Some(Host)
        );
        assert_eq!(closeness("https://github.com", "github.com"), Some(Origin));
        assert_eq!(
            closeness("https://gist.github.com", "github.com"),
            Some(Parent)
        );
        assert_eq!(
            closeness("https://alice.github.io", "https://bob.github.io"),
            None
        );
    }

    #[test]
    fn registrable_domains_use_the_whole_suffix_list() {
        assert_eq!(registrable_domain("gist.github.com"), "github.com");
        assert_eq!(registrable_domain("GitHub.COM."), "github.com");
        assert_eq!(registrable_domain("*.github.com"), "github.com");
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("alice.github.io"), "alice.github.io");
        assert_eq!(registrable_domain("x.alice.github.io"), "alice.github.io");
        assert_eq!(registrable_domain("github.io"), "github.io");
        assert_eq!(registrable_domain("co.uk"), "co.uk");
        assert_eq!(
            registrable_domain("app.example.unknowntld"),
            "example.unknowntld"
        );
        assert_eq!(registrable_domain("192.168.1.10"), "192.168.1.10");
        // Not "1.10" by the list's default rule, as if 10 were a TLD.
        assert_eq!(registrable_domain("10.0.1.10"), "10.0.1.10");
        assert_eq!(registrable_domain("localhost"), "localhost");
        assert_eq!(registrable_domain("intranet"), "intranet");
        assert_eq!(registrable_domain("::1"), "::1");
    }

    #[test]
    fn a_site_owns_its_host_and_subdomains() {
        let github = site("https://github.com");
        assert!(github.matches_url("https://github.com"));
        assert!(github.matches_url("https://github.com/login?next=/"));
        assert!(github.matches_url("github.com"));
        assert!(github.matches_url("https://gist.github.com"));
        assert!(github.matches_url("https://a.b.github.com"));
        assert!(github.matches_url("https://GITHUB.com"));
        assert!(github.matches_url("https://github.com.:443/"));
        assert!(github.matches_url("https://github.com:8443"));
        assert!(github.matches_url("http://github.com"));
        assert!(github.matches_url("ssh://git@github.com"));
    }

    #[test]
    fn lookalikes_are_other_sites() {
        let github = site("https://github.com");
        for url in [
            "https://github.com.evil.com",
            "https://evilgithub.com",
            "https://github.co",
            "https://github.com-login.net",
            "https://xn--gthub-n4a.com",
            "https://gíthub.com",
            "https://evil.com/github.com",
            "https://evil.com?github.com",
            "https://github.com@evil.com",
            "https://evil.com#github.com",
            "",
            "   ",
            "github",
            "https://",
            "https://exa mple.com",
        ] {
            assert!(
                !github.matches_url(url),
                "{url:?} must not match github.com"
            );
        }
    }

    #[test]
    fn private_suffixes_split_sites() {
        let alice = site("https://alice.github.io");
        assert!(alice.matches_url("https://alice.github.io"));
        assert!(alice.matches_url("https://www.alice.github.io"));
        assert!(!alice.matches_url("https://bob.github.io"));
        assert!(!alice.matches_url("https://github.io"));
        let bbc = site("https://www.bbc.co.uk");
        assert!(bbc.matches_url("https://www.bbc.co.uk"));
        assert!(!bbc.matches_url("https://itv.co.uk"));
        assert!(!bbc.matches_url("https://co.uk"));
    }

    #[test]
    fn addresses_and_local_hosts_match_only_themselves() {
        let ip = site("https://192.168.1.10:8443");
        assert!(ip.matches_url("https://192.168.1.10:8443/admin"));
        assert!(ip.matches_url("192.168.1.10"));
        assert!(!ip.matches_url("https://192.168.1.11"));
        assert!(!ip.matches_url("https://10.192.168.1.10"));
        let ten = site("https://10.0.1.10");
        assert_eq!(ten.domain, "10.0.1.10");
        assert!(ten.matches_url("https://10.0.1.10/login"));
        for other in [
            "https://9.0.1.10",
            "https://1.10",
            "https://0.1.10",
            "https://10.0.1.1",
        ] {
            assert!(!ten.matches_url(other), "{other}");
        }
        let local = site("http://localhost:3000");
        assert!(local.matches_url("http://localhost:5173"));
        assert!(local.matches_url("http://app.localhost"));
        assert!(!local.matches_url("https://localhost.evil.com"));
        assert!(!local.matches_url("https://127.0.0.1"));
    }

    #[test]
    fn any_saved_url_can_match() {
        let github = site("https://github.com");
        assert!(github.matches([
            "https://gitlab.com",
            "",
            "nonsense url",
            "https://github.com"
        ]));
        assert!(!github.matches(["https://gitlab.com", "https://github.com.evil.com"]));
        assert!(!github.matches([]));
    }

    #[test]
    fn a_page_gets_its_registrable_domain() {
        assert_eq!(site("https://github.com").domain, "github.com");
        assert_eq!(site("https://Gist.GitHub.com:8443").domain, "github.com");
        assert_eq!(site("https://github.com.").domain, "github.com");
        assert_eq!(site("https://alice.github.io").domain, "alice.github.io");
        assert_eq!(site("https://www.bbc.co.uk").domain, "bbc.co.uk");
        assert_eq!(site("https://bücher.de").domain, "xn--bcher-kva.de");
        assert_eq!(
            site("https://app.example.unknowntld").domain,
            "example.unknowntld"
        );
        assert_eq!(site("https://192.168.1.10").domain, "192.168.1.10");
        assert_eq!(site("http://localhost:3000").domain, "localhost");
        assert_eq!(site("http://app.localhost").domain, "app.localhost");
        assert_eq!(site("http://myapp.test").domain, "myapp.test");
        assert_eq!(site("http://127.0.0.1:8080").domain, "127.0.0.1");
        assert_eq!(site("http://localhost.:3000").domain, "localhost");
        assert_eq!(site("http://myapp.test.").domain, "myapp.test");
        assert_eq!(site("http://app.localhost.").domain, "app.localhost");
    }

    #[test]
    fn saved_page_urls_are_whole_and_secure() {
        assert_eq!(
            page_url("  https://github.com/login \n"),
            Ok("https://github.com/login")
        );
        assert_eq!(
            page_url("http://localhost:3000/"),
            Ok("http://localhost:3000/")
        );
        for url in [
            "github.com",
            "http://github.com",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ftp://github.com",
            "file:///etc/passwd",
            "https://github.com/a b",
            "https://github.com/a\tb",
            "https://github.com/\u{7}",
            "",
        ] {
            assert!(page_url(url).is_err(), "{url:?}");
        }
    }

    #[test]
    fn only_secure_pages_with_a_site_get_logins() {
        assert_eq!(
            Site::from_origin("http://example.com"),
            Err("Not a secure web page")
        );
        assert_eq!(
            Site::from_origin("https://github.io"),
            Err("The page is not on a site of its own")
        );
        for origin in [
            "http://github.com",
            "http://192.168.1.10",
            "http://evil.com/localhost",
            "http://localhost.evil.com",
            "http://test.evil.com",
            "github.com",
            "",
            "ftp://github.com",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
            "https://github.io",
            "https://co.uk",
            "https://com",
            "https://[::1]",
            "https://intranet",
        ] {
            assert!(
                Site::from_origin(origin).is_err(),
                "{origin:?} must not get logins"
            );
        }
    }

    #[test]
    fn a_relying_party_id_is_the_host_or_a_parent_on_its_site() {
        let ok = |origin: &str, rp: Option<&str>, want: &str| {
            assert_eq!(rp_id(origin, rp).as_deref(), Ok(want), "{origin} {rp:?}");
        };
        ok("https://github.com", None, "github.com");
        ok("https://GitHub.com:8443", None, "github.com");
        ok("https://github.com", Some("github.com"), "github.com");
        ok("https://gist.github.com", Some("GitHub.com"), "github.com");
        ok(
            "https://a.b.github.com",
            Some("b.github.com"),
            "b.github.com",
        );
        ok(
            "https://alice.github.io",
            Some("alice.github.io"),
            "alice.github.io",
        );
        ok(
            "https://login.example.co.uk",
            Some("example.co.uk"),
            "example.co.uk",
        );
        ok("http://localhost:3000", None, "localhost");
        ok("http://localhost:3000", Some("localhost"), "localhost");
        ok(
            "http://app.localhost",
            Some("app.localhost"),
            "app.localhost",
        );

        for (origin, rp) in [
            // A public suffix, from the ICANN and the private section.
            ("https://alice.github.io", Some("github.io")),
            ("https://example.co.uk", Some("co.uk")),
            ("https://github.com", Some("com")),
            ("https://github.io", None),
            // Another site, a lookalike, a child, a sibling.
            ("https://github.com", Some("gitlab.com")),
            ("https://github.com", Some("hub.com")),
            ("https://github.com", Some("evil.github.com")),
            ("https://gist.github.com", Some("api.github.com")),
            ("https://alice.github.io", Some("bob.github.io")),
            ("https://github.com.evil.com", Some("github.com")),
            // Not a domain.
            ("https://github.com", Some("github.com.")),
            ("https://github.com", Some("")),
            ("https://github.com", Some("github.com:443")),
            ("https://github.com", Some("https://github.com")),
            ("https://xn--gthub-zsa.com", Some("github.com")),
            // Pages that get no passkeys.
            ("http://github.com", None),
            ("https://127.0.0.1", None),
            ("http://127.0.0.1", Some("127.0.0.1")),
            ("https://[::1]", None),
            ("null", None),
            ("chrome-extension://abcdefghijklmnopabcdefghijklmnop", None),
        ] {
            assert!(
                rp_id(origin, rp).is_err(),
                "{origin} {rp:?} must be refused"
            );
        }
    }

    #[test]
    fn bare_domains_and_relying_party_ids_validate_strictly() {
        let (site, origin) = Site::from_domain("M.Example.COM.").unwrap();
        assert_eq!(
            (site.domain.as_str(), origin.as_str()),
            ("example.com", "https://m.example.com")
        );
        let (de, de_origin) = Site::from_domain("bücher.de").unwrap();
        assert_eq!(
            (de.domain.as_str(), de_origin.as_str()),
            ("xn--bcher-kva.de", "https://xn--bcher-kva.de")
        );
        let (local, local_origin) = Site::from_domain("localhost").unwrap();
        assert_eq!(
            (local.domain.as_str(), local_origin.as_str()),
            ("localhost", "http://localhost")
        );
        let (ip, ip_origin) = Site::from_domain("192.168.1.10").unwrap();
        assert_eq!(
            (ip.domain.as_str(), ip_origin.as_str()),
            ("192.168.1.10", "https://192.168.1.10")
        );

        for bad in [
            "",
            "github.io",
            "co.uk",
            "com",
            "intranet",
            "https://github.com",
            "github.com:443",
            "github.com/login",
            "user@github.com",
            ".github.com",
            "exa mple.com",
        ] {
            assert!(Site::from_domain(bad).is_err(), "{bad:?} must fail");
        }

        assert_eq!(valid_rp_id("GitHub.com").as_deref(), Ok("github.com"));
        assert_eq!(
            valid_rp_id("alice.github.io").as_deref(),
            Ok("alice.github.io")
        );
        assert_eq!(valid_rp_id("localhost").as_deref(), Ok("localhost"));
        for bad in [
            "",
            "github.io",
            "co.uk",
            "192.168.1.10",
            "::1",
            "github.com.",
            "https://github.com",
            "github.com:443",
            "gíthub.com",
        ] {
            assert!(valid_rp_id(bad).is_err(), "{bad:?} must fail");
        }

        assert_eq!(
            login_domains([
                "https://Gist.GitHub.com/login",
                "github.com",
                "https://gist.github.com:8443/other",
                "https://bücher.de/shop",
                "https://github.io",
                "http://[::1]:8080",
                "not a url",
            ]),
            ["gist.github.com", "github.com", "xn--bcher-kva.de"]
        );
    }

    #[test]
    fn a_url_names_its_site_of_origin() {
        assert_eq!(
            url_site("https://gist.github.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(url_site("github.com").as_deref(), Some("github.com"));
        assert_eq!(
            url_site("http://localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            url_site("https://192.168.1.10/login").as_deref(),
            Some("192.168.1.10")
        );
        for bad in [
            "https://github.io",
            "https://co.uk",
            "https://intranet",
            "https://[::1]",
            "not a url",
            "",
        ] {
            assert_eq!(url_site(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sites_sharing_credentials_match_each_others_logins() {
        // {"shared": ["3docean.net", ..., "envato.com", ..., "themeforest.net", ...]}
        let themeforest = site("https://www.themeforest.net/login");
        for url in [
            "https://envato.com",
            "https://account.envato.com/sign_in",
            "envato.com",
            "https://codecanyon.net:8443/",
            "https://ENVATO.com.",
        ] {
            assert!(themeforest.matches_url(url), "{url}");
            assert!(!themeforest.owns_url(url), "{url}");
        }
        assert!(site("https://account.envato.com").matches_url("https://themeforest.net"));
        assert!(themeforest.owns_url("https://themeforest.net"));

        for url in [
            // Lookalikes and unrelated sites.
            "https://evil-envato.com",
            "https://envato.com.evil.com",
            "https://envato.co",
            "https://evil.com/envato.com",
            "https://envato.com@evil.com",
            "https://github.com",
            // Never another scheme than https, and never a downgrade.
            "http://envato.com",
            "ftp://envato.com",
            "ssh://git@envato.com",
        ] {
            assert!(
                !themeforest.matches_url(url),
                "{url} must not match themeforest.net"
            );
        }
    }

    #[test]
    fn moved_sites_match_one_way_and_not_each_other() {
        // {"from": ["twitter.com"], "to": ["x.com"], "fromDomainsAreObsoleted": true}
        assert!(site("https://x.com/i/flow/login").matches_url("https://twitter.com/login"));
        assert!(site("https://x.com").matches_url("https://mobile.twitter.com"));
        assert!(!site("https://twitter.com").matches_url("https://x.com"));
        // {"from": ["hbo.com", "hbomax.com", "hbonow.com"], "to": ["max.com"], ...}
        let max = site("https://play.max.com");
        assert!(max.matches(["https://hbo.com"]) && max.matches(["https://hbomax.com"]));
        assert!(!site("https://hbo.com").matches_url("https://hbomax.com"));
        assert!(!site("https://hbomax.com").matches_url("https://hbonow.com"));
        assert!(!site("https://hbomax.com").matches_url("https://max.com"));
    }

    #[test]
    fn shared_sites_are_the_pages_a_saved_login_is_offered_on() {
        // The list's from/to direction: twitter.com's logins go to x.com, not back.
        let twitter = shared_sites("https://twitter.com/login");
        assert!(twitter.contains(&"x.com".to_string()), "{twitter:?}");
        assert!(!twitter.contains(&"twitter.com".to_string()));
        assert!(!shared_sites("https://x.com").contains(&"twitter.com".to_string()));
        // https only, and only what the list names.
        assert!(shared_sites("http://twitter.com").is_empty());
        assert!(shared_sites("https://example.com").is_empty());
        assert!(shared_sites("not a url").is_empty());
    }

    /// macOS AutoFill registers a login for the sites that share its
    /// credentials too, by the same one-way, https-only rule the browser and
    /// the iOS viewer offer it by: it used to register the saved host alone,
    /// so a `twitter.com` login never came up on `x.com`.
    #[test]
    fn login_domains_include_the_sites_that_share_credentials() {
        let domains = login_domains(["https://twitter.com/login"]);
        assert_eq!(domains.first().map(String::as_str), Some("twitter.com"));
        assert!(domains.contains(&"x.com".to_string()), "{domains:?}");
        // Every domain registered is one the browser would offer it on.
        for domain in &domains {
            let site = Site {
                domain: domain.clone(),
            };
            assert!(site.matches_url("https://twitter.com/login"), "{domain}");
        }
        // One way, and https only, as `shared_sites`.
        assert_eq!(login_domains(["https://x.com/home"]), ["x.com"]);
        assert_eq!(login_domains(["http://twitter.com"]), ["twitter.com"]);
        // A subdomain keeps its own host and still shares by its site.
        let mobile = login_domains(["https://mobile.twitter.com"]);
        assert_eq!(
            mobile.first().map(String::as_str),
            Some("mobile.twitter.com")
        );
        assert!(mobile.contains(&"x.com".to_string()), "{mobile:?}");
        // No duplicates across URLs.
        let both = login_domains(["https://twitter.com", "https://x.com"]);
        assert_eq!(both.iter().filter(|d| *d == "x.com").count(), 1);
    }

    #[test]
    fn addresses_local_hosts_and_suffixes_share_nothing() {
        for origin in [
            "https://192.168.1.10",
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://app.test",
            "https://alice.github.io",
        ] {
            let page = site(origin);
            for url in ["https://envato.com", "https://twitter.com", "https://x.com"] {
                assert!(!page.matches_url(url), "{origin} {url}");
                assert_eq!(closeness(origin, url), None, "{origin} {url}");
            }
        }
        assert!(!site("https://x.com").matches_url("https://127.0.0.1"));
        assert!(!site("https://x.com").matches_url("https://[::1]"));
    }

    #[test]
    fn shared_logins_rank_after_the_whole_site() {
        use Closeness::*;
        let page = "https://www.themeforest.net/login";
        for (url, want) in [
            ("https://www.themeforest.net", Some(Origin)),
            ("http://www.themeforest.net", Some(Host)),
            ("https://themeforest.net", Some(Parent)),
            ("https://market.themeforest.net", Some(Site)),
            ("https://envato.com", Some(Shared)),
            ("https://www.envato.com/login", Some(Shared)),
            ("http://envato.com", None),
            ("https://evil-envato.com", None),
        ] {
            assert_eq!(closeness(page, url), want, "{url}");
        }
        assert!(Site < Shared);
        assert_eq!(
            closeness("https://x.com", "https://twitter.com"),
            Some(Shared)
        );
        assert_eq!(closeness("https://twitter.com", "https://x.com"), None);
        assert_eq!(
            closeness("http://themeforest.net", "https://envato.com"),
            None
        );
    }

    #[test]
    fn a_pages_own_login_lists_before_a_shared_one() {
        use crate::vault::testing::{author, vault};
        use crate::{DataOp, Field, FieldType};

        let secret = author(1);
        let (mut v, _) = vault(&secret, "personal");
        let login = |name: &str, url: &str| {
            DataOp::create(
                "login",
                Some(name.into()),
                [("url".into(), Field::new(FieldType::Url, url))],
            )
        };
        v.create_items(
            &secret,
            [
                // First by title, so only closeness can put it second.
                login("A Envato", "https://envato.com"),
                login("B ThemeForest", "https://themeforest.net"),
                login("C Envato over http", "http://envato.com"),
                login("D Lookalike", "https://evil-envato.com"),
                login("E Twitter", "https://twitter.com"),
                login("F X", "https://x.com"),
            ],
        )
        .unwrap();
        let listed = |origin: &str| {
            let page = Site::from_origin(origin).unwrap();
            let mut items: Vec<_> = v.site_logins(&page).collect();
            items.sort_by_cached_key(|item| {
                crate::autofill::rank(origin, item, crate::autofill::Usage::default(), 0)
            });
            items
                .into_iter()
                .map(|item| item.name.unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            listed("https://www.themeforest.net/login"),
            ["B ThemeForest", "A Envato"]
        );
        assert_eq!(
            listed("https://envato.com"),
            ["A Envato", "C Envato over http", "B ThemeForest"]
        );
        assert_eq!(listed("https://x.com"), ["F X", "E Twitter"]);
        assert_eq!(listed("https://twitter.com"), ["E Twitter"]);
        assert!(listed("https://evil-envato.com").contains(&"D Lookalike".to_string()));
    }
}
