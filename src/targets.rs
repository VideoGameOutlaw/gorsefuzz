//! The benchmark targets shipped with the repository.

pub struct Target {
    pub name: &'static str,
    pub source: &'static str,
    /// Number of distinct planted bugs.
    pub bugs: usize,
}

pub const TARGETS: [Target; 6] = [
    Target {
        name: "maze",
        source: include_str!("../targets/maze.gorse"),
        bugs: 1,
    },
    Target {
        name: "checksums",
        source: include_str!("../targets/checksums.gorse"),
        bugs: 1,
    },
    Target {
        name: "chunks",
        source: include_str!("../targets/chunks.gorse"),
        bugs: 1,
    },
    Target {
        name: "json",
        source: include_str!("../targets/json.gorse"),
        bugs: 1,
    },
    Target {
        name: "regex",
        source: include_str!("../targets/regex.gorse"),
        bugs: 1,
    },
    Target {
        name: "lava",
        source: include_str!("../targets/lava.gorse"),
        bugs: 4,
    },
];

pub fn by_name(name: &str) -> Option<&'static Target> {
    TARGETS.iter().find(|t| t.name == name)
}
