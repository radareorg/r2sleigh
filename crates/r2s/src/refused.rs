//! The engine's typed refusal as r2s prints it: the one place a [`r2engine::Refusal`] becomes text
//! (ROADMAP D777).

/// What r2s prints for a request the engine refused: the reason its record states.
pub fn spelled(refusal: r2engine::Refusal) -> String {
    refusal.to_string()
}
