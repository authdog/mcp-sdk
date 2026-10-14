use crate::errors::{AuthdogError, InsufficientScopeError};
use std::collections::HashSet;

/// Fail with an insufficient-scope error unless every required scope was
/// granted. Comparison is exact and case sensitive; a longer scope never
/// satisfies a shorter one. Missing scopes are listed in required order and
/// deduplicated.
pub fn require_scopes<G, R>(granted: &[G], required: &[R]) -> Result<(), AuthdogError>
where
    G: AsRef<str>,
    R: AsRef<str>,
{
    let granted: HashSet<&str> = granted.iter().map(|s| s.as_ref()).collect();
    let mut seen = HashSet::new();
    let mut wanted: Vec<String> = Vec::new();
    for scope in required {
        if seen.insert(scope.as_ref()) {
            wanted.push(scope.as_ref().to_string());
        }
    }
    let missing: Vec<String> = wanted
        .iter()
        .filter(|s| !granted.contains(s.as_str()))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(InsufficientScopeError::new(missing, wanted).into())
    }
}
