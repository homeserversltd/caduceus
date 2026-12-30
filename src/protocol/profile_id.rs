/// Map named products (including their suffixed variants) to the carapace ID.
pub(crate) fn canonical_profile_id(profile: &str) -> &str {
    let product = profile.split_once('-').map_or(profile, |(prefix, _)| prefix);
    if product.eq_ignore_ascii_case("homeserver") {
        "homeserver"
    } else if product.eq_ignore_ascii_case("homesi") {
        "homesi"
    } else if product.eq_ignore_ascii_case("homeconsole") {
        "homeconsole"
    } else if product.eq_ignore_ascii_case("hometv") || product.eq_ignore_ascii_case("tv") {
        "hometv"
    } else if product.eq_ignore_ascii_case("specula") {
        "specula"
    } else {
        profile
    }
}
