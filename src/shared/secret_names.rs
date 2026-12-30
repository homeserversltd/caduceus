fn normalized(name: &str) -> String {
    name.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect()
}

fn sshd_directive(name: &str) -> bool {
    matches!(name, "passwordauthentication" | "pubkeyauthentication")
}

fn keyman_name(name: &str) -> bool {
    name.contains("password")
        || name.ends_with("pin")
        || matches!(
            name,
            "key"
                | "keymaterial"
                | "privatekey"
                | "secretkey"
                | "seed"
                | "seedphrase"
                | "token"
                | "credential"
                | "passphrase"
                | "keybytes"
                | "keydata"
                | "keyfilematerial"
        )
}

pub(crate) fn chord_secret_field(name: &str) -> bool {
    let name = normalized(name);
    if sshd_directive(&name) {
        return false;
    }
    keyman_name(&name)
        || matches!(
            name.as_str(),
            "secret"
                | "authkey"
                | "apikey"
                | "accesskey"
                | "accesstoken"
                | "authtoken"
                | "bearertoken"
                | "refreshtoken"
                | "credentials"
        )
}
