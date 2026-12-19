//! The workers alone reads run on (D695): one owner of the width's range and default for the shell
//! (`anal.threads`) and the radare2 plugin (`r2s.threads`).

/// The most workers a width may ask for.
pub const MOST: usize = 4096;

/// The width `value` states for `key`: at least one worker, and no more than [`MOST`].
pub fn parse(key: &str, value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(width @ 1..=MOST) => Ok(width),
        _ => Err(format!("{key} takes 1 to {MOST}, not '{value}'")),
    }
}

/// `R2S_THREADS` where set, else r2engine's default for the cores the system reports (OR3, D784);
/// a set value that is no text is refused.
pub fn default() -> Result<usize, String> {
    match std::env::var("R2S_THREADS") {
        Ok(value) => parse("R2S_THREADS", &value),
        Err(std::env::VarError::NotPresent) => Ok(r2engine::pool::default_width(
            std::thread::available_parallelism().ok(),
        )),
        Err(std::env::VarError::NotUnicode(value)) => {
            Err(format!("R2S_THREADS takes 1 to {MOST}, not {value:?}"))
        }
    }
}

/// What to say when the system refused `key`'s `width` workers (`why`), so one thread read.
pub fn refused(key: &str, width: usize, why: &dyn std::fmt::Display) -> String {
    format!("{key}={width}: the workers did not start ({why}); one thread read")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every default is a width [`parse`] takes, so radare2's `r2s.threads` setter never refuses it.
    #[test]
    fn every_default_is_a_width_parse_takes() {
        let reported = [0, 1, 64, MOST, MOST + 1, usize::MAX].map(std::num::NonZeroUsize::new);
        let widths = reported
            .into_iter()
            .map(r2engine::pool::default_width)
            .chain(default().ok());
        for width in widths {
            assert_eq!(parse("r2s.threads", &width.to_string()), Ok(width));
        }
    }
}
