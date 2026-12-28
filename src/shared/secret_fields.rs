fn normalized(name: &str) -> String {
    name.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect()
}

fn keyman_name(name: &str) -> bool {
    name.contains("password") || name.ends_with("pin") || matches!(name,
        "key" | "keymaterial" | "privatekey" | "secretkey" | "seed" | "seedphrase"
        | "token" | "credential" | "passphrase" | "keybytes" | "keydata" | "keyfilematerial")
}

pub(crate) fn keyman_secret_field(name: &str) -> bool {
    keyman_name(&normalized(name))
}

pub(crate) fn chord_secret_field(name: &str) -> bool {
    let name = normalized(name);
    keyman_name(&name) || matches!(name.as_str(),
        "secret" | "authkey" | "apikey" | "accesskey" | "accesstoken" | "authtoken"
        | "bearertoken" | "refreshtoken" | "credentials")
}

pub(crate) fn chord_reference_names_secret(reference: &str) -> bool {
    let path = reference.strip_prefix("request.payload.").or_else(|| {
        reference.strip_prefix("stages.")?.split_once(".receipt.").map(|(_, path)| path)
    });
    path.is_some_and(|path| path.split('.').any(chord_secret_field))
}