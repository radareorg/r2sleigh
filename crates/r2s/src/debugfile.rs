//! Finds the separate debug file of the program being opened, in local directories only
//! (doc/adr-debug-files.md, "Search"). r2image proves each one; nothing here judges.

use std::path::{Path, PathBuf};

use r2image::{Companion, CompanionRefusal, DebugLink, Opening};

/// Where to look, as `bin.dbginfo` and `dir.debuglink` state it when the program opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Search {
    pub enabled: bool,
    /// Directories separated by `:`, each laid out as `/usr/lib/debug` or holding files flat.
    pub roots: String,
}

impl Default for Search {
    fn default() -> Self {
        Self {
            enabled: true,
            roots: "/usr/lib/debug".to_owned(),
        }
    }
}

pub(crate) const ENABLED: &str = "bin.dbginfo";
pub(crate) const ROOTS: &str = "dir.debuglink";

impl Search {
    /// Take a `-e` setting read before the program opens; false where it is another key's.
    pub(crate) fn take(&mut self, setting: &str) -> Result<bool, String> {
        let Some((name, value)) = setting.split_once('=') else {
            return Ok(false);
        };
        let value = value.trim();
        match name.trim() {
            ENABLED => self.enabled = crate::config::boolean(ENABLED, value)?,
            ROOTS => value.clone_into(&mut self.roots),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn roots(&self) -> impl Iterator<Item = &Path> {
        (self.roots.split(':').filter(|root| !root.is_empty())).map(Path::new)
    }
}

/// What the search came to, as `i` and `idl` print it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Found {
    /// What `.gnu_debuglink` states.
    pub link: Option<DebugLink>,
    pub used: Option<(PathBuf, Companion)>,
    /// Each file that was there and is not the program's, or the link itself, and why.
    pub refused: Vec<(String, CompanionRefusal)>,
}

impl Found {
    /// The file taken is refused after all.
    pub(crate) fn drop_used(&mut self, why: CompanionRefusal) {
        if let Some((path, _)) = self.used.take() {
            self.refused.push((path.display().to_string(), why));
        }
    }
}

/// Offer `opening` each file that may be its debug file, until one with DWARF is taken. One file lookup a
/// candidate: two for each root and name, and two for each name beside the program.
pub(crate) fn attach(opening: &mut Opening, program: &Path, search: &Search) -> Found {
    let mut found = Found::default();
    let Some(wanted) = opening.wanted() else {
        return found;
    };
    let mut names = Vec::new();
    match wanted.link {
        Some(Ok(link)) => {
            names.push(link.name.clone());
            found.link = Some(link);
        }
        Some(Err(why)) => found
            .refused
            .push((".gnu_debuglink".to_owned(), CompanionRefusal::Unread(why))),
        None => {}
    }
    if !search.enabled {
        found.refused.clear();
        return found;
    }
    if wanted.relocatable {
        let program = program.display().to_string();
        found.refused.push((program, CompanionRefusal::Relocatable));
        return found;
    }
    if let Some(name) = program.file_name().and_then(|name| name.to_str()) {
        names.extend([format!("{name}.debug"), name.to_owned()]);
    }
    let itself = program.canonicalize().ok();
    let mut seen: Vec<PathBuf> = itself.iter().cloned().collect();
    for path in candidates(program, itself.as_deref(), wanted.build_id, &names, search) {
        let file = match openable(&path, &mut seen) {
            None => continue,
            Some(Ok(file)) => file,
            Some(Err(why)) => {
                let shown = path.display().to_string();
                found.refused.push((shown, CompanionRefusal::Unread(why)));
                continue;
            }
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match opening.offer(&name, &file) {
            Ok(taken) => {
                // One with symbols alone gives way to one with DWARF.
                found.drop_used(CompanionRefusal::Another);
                found.used = Some((path, taken));
                if taken.dwarf {
                    break;
                }
            }
            Err(why) => found.refused.push((path.display().to_string(), why)),
        }
    }
    found
}

/// The file at `path` opened, or why it is not; `None` where nothing is there or it was `seen`. The
/// type is judged first: opening a FIFO waits for its writer.
fn openable(path: &Path, seen: &mut Vec<PathBuf>) -> Option<Result<std::fs::File, String>> {
    let real = match path.canonicalize() {
        Ok(real) => real,
        Err(error) => {
            let absent = [
                std::io::ErrorKind::NotFound,
                std::io::ErrorKind::NotADirectory,
            ];
            return (!absent.contains(&error.kind())).then(|| Err(error.to_string()));
        }
    };
    if seen.contains(&real) {
        return None;
    }
    let regular = real.is_file();
    seen.push(real);
    if !regular {
        return Some(Err("it is no regular file".to_owned()));
    }
    Some(std::fs::File::open(path).map_err(|error| error.to_string()))
}

/// Every path to try, in GDB's order: the build ID under each root, each name beside the program
/// and in its `.debug`, then under each root, by the program's own directory and flat.
fn candidates(
    program: &Path,
    itself: Option<&Path>,
    build_id: Option<String>,
    names: &[String],
    search: &Search,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    // `ab/cdef.debug`: the first byte names the directory.
    if let Some((first, rest)) = (build_id.as_deref()).and_then(|id| id.split_at_checked(2))
        && !rest.is_empty()
    {
        let file = format!(".build-id/{first}/{rest}.debug");
        paths.extend(search.roots().map(|root| root.join(&file)));
    }
    let beside = program.parent().unwrap_or(Path::new(""));
    let real = itself.and_then(Path::parent);
    for directory in std::iter::once(beside).chain(real) {
        for name in names {
            paths.push(directory.join(name));
            paths.push(directory.join(".debug").join(name));
        }
    }
    for root in search.roots() {
        for name in names {
            if let Some(directory) = real.and_then(|real| real.strip_prefix("/").ok()) {
                paths.push(root.join(directory).join(name));
            }
            paths.push(root.join(name));
        }
    }
    paths
}
