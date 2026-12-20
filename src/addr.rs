use crate::error::{Result, YoujuError};

/// Normalize a mailbox address: trim, strip angle brackets, lowercase.
pub fn normalize_address(raw: &str) -> Result<String> {
    let mut s = raw.trim();
    if s.starts_with('<') && s.ends_with('>') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
        s = s.trim();
    }
    if s.is_empty() {
        return Err(YoujuError::msg("empty address"));
    }
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(YoujuError::msg(
            "address contains whitespace or control characters",
        ));
    }
    let Some((local, domain)) = s.rsplit_once('@') else {
        return Err(YoujuError::msg("address must contain @"));
    };
    if local.is_empty() || domain.is_empty() {
        return Err(YoujuError::msg(
            "address local-part and domain must be non-empty",
        ));
    }
    if local.contains('@') {
        return Err(YoujuError::msg("address local-part must not contain @"));
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '='))
    {
        return Err(YoujuError::msg(
            "address local-part contains unsupported characters",
        ));
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(YoujuError::msg(
            "address domain contains unsupported characters",
        ));
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(YoujuError::msg("address domain is invalid"));
    }
    Ok(format!(
        "{}@{}",
        local.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    ))
}

pub fn split_address(address: &str) -> Result<(String, String)> {
    let normalized = normalize_address(address)?;
    let (local, domain) = normalized
        .rsplit_once('@')
        .ok_or_else(|| YoujuError::msg("address must contain @"))?;
    Ok((local.to_string(), domain.to_string()))
}

pub fn domain_of(address: &str) -> Result<String> {
    Ok(split_address(address)?.1)
}

/// Resolve a login name to a full address. Bare local-parts use `default_domain`.
pub fn resolve_login(login: &str, default_domain: &str) -> Result<String> {
    let login = login.trim();
    if login.contains('@') {
        normalize_address(login)
    } else {
        if login.is_empty()
            || !login
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '='))
        {
            return Err(YoujuError::msg("invalid login name"));
        }
        normalize_address(&format!("{login}@{default_domain}"))
    }
}

/// Filesystem-safe mailbox directory name.
pub fn mailbox_key(address: &str) -> String {
    hex::encode(address.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_strips_brackets() {
        assert_eq!(
            normalize_address(" <Alice@Example.LOCAL> ").unwrap(),
            "alice@example.local"
        );
    }

    #[test]
    fn rejects_missing_at() {
        assert!(normalize_address("alice").is_err());
    }

    #[test]
    fn resolve_bare_login() {
        assert_eq!(
            resolve_login("Bob", "example.local").unwrap(),
            "bob@example.local"
        );
    }

    #[test]
    fn mailbox_key_is_hex() {
        let key = mailbox_key("alice@example.local");
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!key.contains('@'));
    }
}
