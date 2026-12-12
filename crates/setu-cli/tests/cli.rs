use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn setu(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_setu"))
        .args(args)
        .output()
        .unwrap()
}

fn s(p: &Path) -> &std::ffi::OsStr {
    p.as_os_str()
}

fn pack_dir() -> PathBuf {
    let packs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut found: Vec<PathBuf> = std::fs::read_dir(packs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("fixtures/expected_queries.tsv").is_file())
        .collect();
    found.sort();
    found.remove(0)
}

struct Built {
    _tmp: tempfile::TempDir,
    seg: PathBuf,
}

fn build() -> Built {
    let tmp = tempfile::tempdir().unwrap();
    let pack = pack_dir();
    let key = tmp.path().join("dev.key");
    let out = tmp.path().join("out");
    let o = setu(&["keygen".as_ref(), "--out".as_ref(), s(&key)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let input = pack.join("fixtures/input");
    let o = setu(&[
        "compile".as_ref(),
        "--pack".as_ref(),
        s(&pack),
        "--input".as_ref(),
        s(&input),
        "--out".as_ref(),
        s(&out),
        "--key".as_ref(),
        s(&key),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let seg = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir() && p.file_name().unwrap().len() == 64)
        .expect("segment directory");
    Built { _tmp: tmp, seg }
}

/// First row of the expected table: (entity IRI, predicate name).
fn first_case() -> (String, String) {
    let table = std::fs::read_to_string(pack_dir().join("fixtures/expected_queries.tsv")).unwrap();
    let f: Vec<&str> = table
        .lines()
        .find(|l| !l.starts_with('#'))
        .unwrap()
        .split('\t')
        .collect();
    (f[0].to_owned(), f[1].to_owned())
}

fn query(b: &Built, from: &str, pred: &str, at: &str, depth: &str) -> Output {
    let pack = pack_dir();
    setu(&[
        "query".as_ref(),
        "--segment".as_ref(),
        s(&b.seg),
        "--pack".as_ref(),
        s(&pack),
        "--from".as_ref(),
        from.as_ref(),
        "--pred".as_ref(),
        pred.as_ref(),
        "--at".as_ref(),
        at.as_ref(),
        "--depth".as_ref(),
        depth.as_ref(),
    ])
}

/// Chains as "a>b>c" strings (IRIs only), sorted.
fn chains(stdout: &str) -> Vec<String> {
    let mut v: Vec<String> = stdout
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let (_, path) = l.split_once(' ').unwrap();
            path.split(" -> ")
                .map(|n| n.split(" (").next().unwrap())
                .collect::<Vec<_>>()
                .join(">")
        })
        .collect();
    v.sort();
    v
}

#[test]
fn smoke_keygen_compile_inspect_query() {
    let b = build();
    let o = setu(&["inspect".as_ref(), s(&b.seg)]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        text.contains("rows 14") && text.contains("verified"),
        "{text}"
    );
    let (_, pred) = first_case();
    let o = query(&b, "Alder Ridge Capital Corp", &pred, "2024-06-30", "10");
    assert!(o.status.success());
    assert_eq!(chains(&String::from_utf8_lossy(&o.stdout)).len(), 3);
}

#[test]
fn query_results_match_hand_written_table() {
    let b = build();
    let table = std::fs::read_to_string(pack_dir().join("fixtures/expected_queries.tsv")).unwrap();
    let mut n = 0;
    for line in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        let o = query(&b, f[0], f[1], f[2], f[3]);
        assert!(
            o.status.success(),
            "{line}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let got = chains(&String::from_utf8_lossy(&o.stdout)).join(";");
        assert_eq!(got, f[4], "{line}");
        n += 1;
    }
    assert!(n >= 8);
}

#[test]
fn bad_inputs_fail_cleanly() {
    let b = build();
    let (_, p) = first_case();
    for (from, pred, at) in [
        ("Nobody", p.as_str(), "2024-01-01"),
        ("Alder Ridge Capital Corp", "no_such_pred", "2024-01-01"),
        ("Alder Ridge Capital Corp", p.as_str(), "2024-13-01"),
    ] {
        let o = query(&b, from, pred, at, "3");
        assert_eq!(o.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&o.stderr).starts_with("error:"));
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let t = to.join(p.file_name().unwrap());
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

#[test]
fn corrupt_segment_fails_query_cleanly() {
    let b = build();
    let base = b.seg.parent().unwrap().to_path_buf();
    let mut names: Vec<_> = std::fs::read_dir(&b.seg)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert!(names.len() > 5);
    let mut cases = 0;
    for name in names {
        for truncate in [false, true] {
            // Fresh copy per case, keeping the id-named directory.
            let work = tempfile::tempdir().unwrap();
            for f in ["dict.bin", "names.tsv", "trusted.pub"] {
                std::fs::copy(base.join(f), work.path().join(f)).unwrap();
            }
            let seg = work.path().join(b.seg.file_name().unwrap());
            copy_dir(&b.seg, &seg);
            let target = seg.join(&name);
            let mut bytes = std::fs::read(&target).unwrap();
            if truncate {
                bytes.truncate(bytes.len() / 2);
            } else {
                let i = bytes.len() / 2;
                bytes[i] ^= 0x40;
            }
            std::fs::write(&target, bytes).unwrap();
            let bad = Built { _tmp: work, seg };
            let (iri, pred) = first_case();
            let o = query(&bad, &iri, &pred, "2024-06-30", "5");
            assert_eq!(o.status.code(), Some(1), "{name:?} truncate={truncate}");
            assert!(String::from_utf8_lossy(&o.stderr).starts_with("error:"));
            assert!(o.stdout.is_empty());
            cases += 1;
        }
    }
    assert!(cases > 10);
}
