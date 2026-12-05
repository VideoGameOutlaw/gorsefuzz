//! The command line: errors are messages with a failing exit status, never
//! panics; files are read and written robustly; a run with one worker and an
//! execution limit prints the same crashes and leaves the same files twice.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A scratch directory that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("gorsefuzz-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gorsefuzz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gorsefuzz"))
        .args(args)
        .output()
        .expect("the binary runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// File names in a directory, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn bad_command_lines_are_errors_not_panics() {
    let s = Scratch::new("badargs");
    let broken = s.path("broken.gorse");
    fs::write(&broken, "fn main(input) {\n  return input[;\n}\n").unwrap();
    let not_utf8 = s.path("binary.gorse");
    fs::write(&not_utf8, [0xff, 0xfe, 0x00, 0x80]).unwrap();
    let ok_input = s.path("ok");
    fs::write(&ok_input, b"[1, 2]").unwrap();
    let (broken, not_utf8, ok_input) = (
        broken.to_str().unwrap(),
        not_utf8.to_str().unwrap(),
        ok_input.to_str().unwrap(),
    );
    let missing = s.path("missing");
    let missing = missing.to_str().unwrap();
    let cases: [(&[&str], &str); 21] = [
        (&[], "usage:"),
        (&["frobnicate"], "usage:"),
        (&["run"], "usage:"),
        (&["run", "maze", "json"], "usage:"),
        (&["run", "no-such-target"], "no-such-target"),
        (&["run", broken], "line 2"),
        (&["run", not_utf8], "binary.gorse"),
        // A mistyped option must not start a 60 second run with defaults.
        (&["run", "maze", "--exec", "100"], "unknown option --exec"),
        (&["run", "maze", "--execs"], "--execs needs a value"),
        (&["run", "maze", "--execs", "many"], "not a number"),
        (&["run", "maze", "--seed", "-1"], "not a number"),
        (&["run", "maze", "--workers", "1.5"], "not a number"),
        (&["run", "maze", "--schedule", "greedy"], "unknown schedule"),
        (&["run", "maze", "--time", "-5s"], "bad duration"),
        (&["run", "maze", "--time", "nan"], "bad duration"),
        (&["run", "maze", "--time", "1e30h"], "bad duration"),
        (&["tmin", "json"], "usage:"),
        (&["tmin", "json", missing], "missing"),
        (&["tmin", "json", ok_input], "does not crash"),
        (&["cmin", "json", missing], "missing"),
        (&["bench", "--seeds", "0"], "at least 1"),
    ];
    for (args, want) in cases {
        let out = gorsefuzz(args);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
        assert!(err.contains(want), "{args:?}: {err}");
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(names(&s.0), ["binary.gorse", "broken.gorse", "ok"]);
}

#[test]
fn a_run_writes_its_corpus_and_crashes_and_replays_exactly() {
    let s = Scratch::new("replay");
    let run = |name: &str| {
        let corpus = s.path(name).join("corpus");
        let out = gorsefuzz(&[
            "run",
            "maze",
            "--seed",
            "1",
            "--workers",
            "1",
            "--execs",
            "5000",
            "--corpus",
            corpus.to_str().unwrap(),
        ]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        // Everything but the summary line, which has the elapsed time in it.
        let report: Vec<String> = text(&out.stdout)
            .lines()
            .filter(|l| !l.starts_with("execs "))
            .map(String::from)
            .collect();
        (report, corpus)
    };
    let (first, corpus_a) = run("a");
    let (second, corpus_b) = run("b");
    assert_eq!(first, second);
    assert!(
        first[0].contains("assertion failed at line 14"),
        "{first:?}"
    );
    assert_eq!(names(&corpus_a), names(&corpus_b));
    assert!(names(&corpus_a).len() >= 5);
    // The crash and its minimized form are next to the corpus, complete, and
    // no temporary file is left behind.
    let crashes = corpus_a.with_file_name("crashes");
    let files = names(&crashes);
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(files[0].starts_with("crash-") && files[1] == format!("{}.min", files[0]));
    assert_eq!(
        fs::read(crashes.join(&files[0])).unwrap(),
        fs::read(corpus_b.with_file_name("crashes").join(&files[0])).unwrap()
    );
    // The saved crash reproduces: tmin accepts it and arrives at the same
    // minimized input the run printed.
    let saved = crashes.join(&files[0]);
    let again = s.path("again.min");
    let out = gorsefuzz(&[
        "tmin",
        "maze",
        saved.to_str().unwrap(),
        "-o",
        again.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let min = fs::read(crashes.join(&files[1])).unwrap();
    assert_eq!(fs::read(&again).unwrap(), min);
    // Every byte the maze reads is fixed; byte 7 is the only one it ignores,
    // and the 16-byte length check keeps tmin from removing it.
    let mut want = b"Gonk\xBE\xEFZ?\x00\x14\x68\x4D\x11\x7A\x42\x99".to_vec();
    want[7] = min[7];
    assert_eq!(min, want);
    // A second run over the corpus the first one left starts from its
    // entries and adds no duplicate files.
    let before = names(&corpus_a);
    let out = gorsefuzz(&[
        "run",
        "maze",
        "--workers",
        "1",
        "--execs",
        "200",
        "--corpus",
        corpus_a.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    assert!(
        text(&out.stderr).contains(&format!("{} seeds", before.len())),
        "{}",
        text(&out.stderr)
    );
    assert!(names(&corpus_a).len() >= before.len());
    assert!(names(&corpus_a).iter().all(|n| n.starts_with("id-")));
}

#[test]
fn odd_seed_files_are_handled() {
    let s = Scratch::new("seeds");
    let corpus = s.path("my corpus");
    fs::create_dir_all(corpus.join("a subdirectory")).unwrap();
    fs::write(corpus.join("a subdirectory").join("nested"), b"[9]").unwrap();
    fs::write(corpus.join("empty"), b"").unwrap();
    fs::write(
        corpus.join("with space and \u{e9}\u{4e2d}.json"),
        b"{\"a\": [1]}",
    )
    .unwrap();
    fs::write(corpus.join("-starts-with-dash"), b"[true, false]").unwrap();
    fs::write(corpus.join("binary\u{1}"), [0u8, 255, 10, 13, 0]).unwrap();
    fs::write(corpus.join("huge"), vec![b' '; 100_000]).unwrap();
    // Hidden files are not seeds: here, one a writer was interrupted in.
    fs::write(corpus.join(".DS_Store"), b"junk").unwrap();
    fs::write(corpus.join(".id-0123.tmp-99"), b"{\"par").unwrap();
    let out = gorsefuzz(&[
        "run",
        "json",
        "--workers",
        "2",
        "--execs",
        "4000",
        "--corpus",
        corpus.to_str().unwrap(),
    ]);
    let err = text(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("5 seeds"), "{err}");
    assert!(err.contains("only the first 4096 are used"), "{err}");
    // The user's files are untouched and the new entries sit next to them.
    assert_eq!(fs::read(corpus.join("huge")).unwrap().len(), 100_000);
    assert_eq!(fs::read(corpus.join(".DS_Store")).unwrap(), b"junk");
    assert_eq!(
        fs::read(corpus.join("a subdirectory").join("nested")).unwrap(),
        b"[9]"
    );
    let all = names(&corpus);
    let added = all.iter().filter(|n| n.starts_with("id-")).count();
    assert!(added > 10, "{all:?}");
    assert_eq!(all.iter().filter(|n| n.contains(".tmp-")).count(), 1);
    // No saved entry is longer than the fuzzer's input limit.
    for n in all.iter().filter(|n| n.starts_with("id-")) {
        assert!(fs::metadata(corpus.join(n)).unwrap().len() <= 4096);
    }

    // cmin with a trailing slash writes next to the corpus, not into it, and
    // the smaller corpus has the same coverage.
    let with_slash = format!("{}/", corpus.to_str().unwrap());
    let out = gorsefuzz(&["cmin", "json", &with_slash]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let min = s.path("my corpus.min");
    assert!(min.is_dir(), "{}", text(&out.stdout));
    assert!(names(&min).len() < names(&corpus).len() - 3);
    let summary = |dir: &Path| {
        let out = gorsefuzz(&["show-coverage", "json", dir.to_str().unwrap()]);
        assert!(out.status.success());
        let last = text(&out.stdout).lines().last().unwrap().to_string();
        // "N inputs, B/T blocks, E edges"
        last.split_once(", ").unwrap().1.to_string()
    };
    assert_eq!(summary(&corpus), summary(&min));
    assert!(summary(&min).ends_with(" edges"));
}
