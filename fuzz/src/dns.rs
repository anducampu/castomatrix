//! DNS answers: names that are read are valid, what is read takes no more memory than was sent, and
//! nobody without the secret can sign.

use cmx_dns::{Algorithm, Data, Key, Message, Name};

pub fn run(data: &[u8]) {
    let Ok(m) = Message::parse(data) else {
        return;
    };
    let all = m.answers.iter().chain(&m.authority);
    // The smallest record has eleven bytes.
    assert!(all.clone().count() <= data.len() / 11);
    for r in all {
        check(&r.name);
        match &r.data {
            Data::Ns(n) | Data::Cname(n) => check(n),
            Data::Txt(t) => assert!(t.len() < data.len()),
            Data::Address(_) | Data::Soa | Data::Other(_) => {}
        }
    }
    if let Some((name, _)) = &m.question {
        check(name);
    }
    let name = Name::parse("cmx").expect("a name");
    let key = Key::new(name, Algorithm::Sha256, b"the fuzzer doesn't know this");
    assert!(key.verify(data, &m, b"request", 1_798_000_000).is_err());
}

fn check(name: &Name) {
    assert!(name.as_wire().len() <= 255 && name.as_wire().ends_with(&[0]));
    let text = name.to_string();
    assert!(text.bytes().all(|b| b.is_ascii_graphic()));
    // Where the text is a name for us, it is the same one.
    if let Ok(again) = Name::parse(&text) {
        assert_eq!(again, *name);
    }
    if let Some(parent) = name.parent() {
        assert!(name.is_in(&parent) && !parent.is_in(name));
    }
}
