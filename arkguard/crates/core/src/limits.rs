use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    pub snapshots: u32,
    pub vault_gb: u32,
    pub vault_days: u32,
    pub log_days: u32,
}

pub const LIMITS: Limits = Limits {
    snapshots: 100_000,
    vault_gb: 100,
    vault_days: 365,
    log_days: 365,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_4_one_set_of_limits_for_everyone_at_the_full_values() {
        assert_eq!(
            LIMITS,
            Limits {
                snapshots: 100_000,
                vault_gb: 100,
                vault_days: 365,
                log_days: 365,
            }
        );
    }
}
