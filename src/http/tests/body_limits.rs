//! Every request names the largest body it accepts (#131).

use super::*;

/// Serves a body of exactly the feed limit at `/fits` and one byte more elsewhere.
fn server() -> test_server::Server {
    let limit = BodyLimit::FEED.bytes() as usize;
    test_server::start(move |path| {
        let len = if path == "/fits" { limit } else { limit + 1 };
        (200, vec![], "a".repeat(len))
    })
}

fn get(base: &str, path: &str, limit: BodyLimit) -> Result<Resp> {
    Http::new(5)
        .unwrap()
        .get(&format!("{base}{path}"), &[], None, limit)
}

#[test]
fn body_up_to_the_limit_is_accepted_and_a_larger_one_is_an_error() {
    let srv = server();
    let body = get(&srv.base, "/fits", BodyLimit::FEED).unwrap().body;
    assert_eq!(body.len() as u64, BodyLimit::FEED.bytes());

    let err = get(&srv.base, "/over", BodyLimit::FEED).err().unwrap();
    let want = format!("larger than {} bytes", BodyLimit::FEED.bytes());
    assert!(format!("{err:#}").contains(&want), "{err:#}");
}

#[test]
fn the_limit_belongs_to_the_request() {
    let srv = server();
    assert!(get(&srv.base, "/over", BodyLimit::DOCUMENT).is_ok());
}
