use super::*;

const NOW: u64 = 1_800_000_000;
const TTL: u64 = 900;

fn sub(id: &str) -> Whom {
    Whom::Sub(id.into())
}

fn mounts(text: &[&str]) -> Option<Vec<MountPattern>> {
    Some(text.iter().map(|m| m.parse().unwrap()).collect())
}

fn signed(issued: Option<u64>, mark: Mark) -> Signed<'static> {
    Signed {
        sub: Some("u1"),
        jti: Some("t1"),
        issued,
        mark,
    }
}

#[test]
fn a_token_is_good_again_if_it_was_signed_later() {
    let all = Revoked::default();
    let before = all.mark();
    assert!(!all.refuses(signed(None, before), "/a", NOW, TTL));
    all.add(sub("u1"), None, NOW).unwrap();
    let refused = |issued, now| all.refuses(signed(issued, all.mark()), "/a", now, TTL);
    for (issued, is) in [(NOW - 1, true), (NOW, true), (NOW + 1, false)] {
        assert_eq!(refused(Some(issued), NOW), is, "{issued}");
    }
    // Without `iat`: until an old one has run out, as `max_ttl` is then.
    assert!(refused(None, NOW + TTL + 2 * LEEWAY - 1));
    assert!(!refused(None, NOW + TTL + 2 * LEEWAY));
    assert!(all.refuses(
        signed(None, all.mark()),
        "/a",
        NOW + TTL + 2 * LEEWAY,
        2 * TTL
    ));
    // Who was here before goes in any case.
    assert!(all.refuses(signed(Some(NOW + 30), before), "/a", NOW, TTL));
    assert!(all.ends("u1", "/a", before) && !all.ends("u2", "/a", before));
    assert!(!all.ends("u1", "/a", all.mark()));
}

#[test]
fn a_jti_is_refused_for_good_and_is_no_sub() {
    let all = Revoked::default();
    let before = all.mark();
    all.add(Whom::Token("t1".into()), None, NOW).unwrap();
    assert!(all.refuses(signed(Some(NOW + 5), all.mark()), "/a", NOW + 5, TTL));
    assert!(!all.ends("t1", "/a", before));
    let other = Signed {
        sub: Some("t1"),
        jti: None,
        ..signed(None, before)
    };
    assert!(!all.refuses(other, "/a", NOW, TTL));
}

#[test]
fn it_is_for_the_mounts_of_whoever_asked() {
    let all = Revoked::default();
    let before = all.mark();
    let (first, _) = all.add(sub("u1"), mounts(&["/a/*"]), NOW).unwrap();
    assert!(all.ends("u1", "/a/x", before) && !all.ends("u1", "/b", before));
    assert!(first.is_for("/a/x") && !first.is_for("/a"));
    // Another station's stays beside it; a wider one takes its place.
    let (_, gone) = all.add(sub("u1"), mounts(&["/b"]), NOW + 1).unwrap();
    assert!(gone.is_empty() && all.len() == 2);
    assert!(!all.refuses(signed(Some(NOW + 1), all.mark()), "/a/x", NOW + 1, TTL));
    let (_, gone) = all.add(sub("u1"), None, NOW + 2).unwrap();
    assert_eq!((gone.len(), all.len()), (2, 1));
    // One for less adds to it: the time is another.
    all.add(sub("u1"), mounts(&["/b"]), NOW + 3).unwrap();
    assert!(all.refuses(signed(Some(NOW + 3), all.mark()), "/b", NOW + 3, TTL));
    assert!(!all.refuses(signed(Some(NOW + 3), all.mark()), "/c", NOW + 3, TTL));
}

#[test]
fn a_clock_that_is_set_back_opens_nothing() {
    let all = Revoked::default();
    all.add(sub("u1"), None, NOW).unwrap();
    let (r, _) = all.add(sub("u1"), None, NOW - 500).unwrap();
    assert_eq!(r.until(), NOW + keep());
}

#[test]
fn there_is_room_again_when_old_ones_run_out() {
    let all = Revoked::default();
    for i in 0..MAX_REVOKED {
        all.add(sub(&format!("u{i}")), None, NOW).unwrap();
    }
    assert_eq!(all.add(sub("new"), None, NOW).unwrap_err(), Full);
    assert_eq!(all.len(), MAX_REVOKED);
    // The same one again needs no room.
    assert_eq!(all.add(sub("u5"), None, NOW + 1).unwrap().1.len(), 1);
    let (_, gone) = all.add(sub("new"), None, NOW + keep()).unwrap();
    assert_eq!((gone.len(), all.len()), (MAX_REVOKED - 1, 2));
}

#[test]
fn a_record_is_read_as_it_was_written() {
    for (whom, mounts) in [
        (sub("u \u{21b} 1"), None),
        (sub("u1"), mounts(&["/a/*", "/b"])),
        (Whom::Token("t1".into()), mounts(&["/*"])),
    ] {
        let (r, _) = Revoked::default().add(whom, mounts, NOW).unwrap();
        assert!(!r.is_saved());
        let record = r.to_record().unwrap();
        let read = Revocation::from_record(&r.key(), &record).unwrap();
        assert_eq!((read.whom(), read.mounts()), (r.whom(), r.mounts()));
        assert_eq!((read.until(), read.mark), (r.until(), Mark(0)));
        assert!(read.is_saved());
        assert!(Revocation::from_record("another", &record).is_err());
    }
    for bad in [
        "",
        "{}",
        r#"{"v":1,"at":1}"#,
        r#"{"v":1,"sub":"a","jti":"a","at":1}"#,
        r#"{"v":2,"sub":"a","at":1}"#,
        r#"{"v":1,"sub":"","at":1}"#,
        r#"{"v":1,"sub":"a","mounts":["x"],"at":1}"#,
        r#"{"v":1,"sub":"a","at":1,"only":"/a"}"#,
    ] {
        assert!(
            Revocation::from_record("sub\0a\0", bad.as_bytes()).is_err(),
            "{bad}"
        );
    }
}

/// From one thread it is revoked, while others come: nobody who came before is left.
#[test]
fn whoever_comes_at_that_moment_is_told_too() {
    let all = Revoked::default();
    for round in 0..200 {
        let user = format!("u{round}");
        std::thread::scope(|s| {
            let come = s.spawn(|| {
                let mark = all.mark();
                let now = all.ends(&user, "/a", mark);
                (mark, now)
            });
            let (r, _) = all.add(sub(&user), None, NOW).unwrap();
            let (mark, _) = come.join().unwrap();
            assert_eq!(all.ends(&user, "/a", mark), mark < r.mark);
        });
    }
}
