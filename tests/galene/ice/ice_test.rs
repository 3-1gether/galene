// Port of galene/ice/ice_test.go. Do not modify: see tests/galene/README.md.

use super::*;

#[test]
fn test_password() {
    let s = FileServer {
        urls: Some(vec!["turn:turn.example.org".into()]),
        username: Some("jch".into()),
        credential: Some("secret".into()),
        ..Default::default()
    };

    let ss = Server {
        urls: Some(vec!["turn:turn.example.org".into()]),
        username: "jch".into(),
        credential: Some("secret".into()),
        ..Default::default()
    };

    let sss = get_server(s);

    if sss.as_ref() != Ok(&ss) {
        panic!("Got {sss:?}, expected {ss:?}");
    }
}

#[test]
fn test_hmac() {
    let s = FileServer {
        urls: Some(vec!["turn:turn.example.org".into()]),
        username: Some("jch".into()),
        credential: Some("secret".into()),
        credential_type: Some("hmac-sha1".into()),
    };

    let mut ss = Server {
        urls: Some(vec!["turn:turn.example.org".into()]),
        ..Default::default()
    };

    // Go's getServer takes its argument by value
    let (sss, err) = match get_server(s.clone()) {
        Ok(sss) => (sss, None),
        Err(e) => (Server::default(), Some(e)),
    };

    if !sss
        .username
        .ends_with(&format!(":{}", s.username.as_deref().unwrap_or_default()))
    {
        panic!("username is {}", ss.username);
    }
    ss.username = sss.username.clone();

    let Some(Value::String(credential)) = &s.credential else {
        panic!("credential is not a string");
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, credential.as_bytes());
    let mac = hmac::sign(&key, sss.username.as_bytes());
    ss.credential = Some(Value::String(STANDARD.encode(mac.as_ref())));

    if err.is_some() || sss != ss {
        panic!("Got {sss:?}, expected {ss:?}");
    }
}

#[tokio::test]
async fn test_ice_configuration() {
    // ICEFilename = "/tmp/no/such/file"; turnserver.Address = ""
    let ice = IceConfig::with_filename(Path::new("/tmp/no/such/file"), "", false);

    // Go checks conf != nil; an Arc is never null.
    let conf = ice.configuration().await;
    let conf2 = ice.configuration().await;
    if !Arc::ptr_eq(&conf2, &conf) {
        panic!("conf2 != conf");
    }

    if !conf.servers.is_empty() {
        panic!("len(ICEServers) = {}", conf.servers.len());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_relay_test() {
    // ICEFilename = "/tmp/no/such/file"; turnserver.Address = ""
    let ice = IceConfig::with_filename(Path::new("/tmp/no/such/file"), "", false);

    let r = ice.relay_test(Duration::from_millis(200)).await;
    if !matches!(&r, Err(e) if e.kind() == io::ErrorKind::TimedOut) {
        panic!("Relay test returned {r:?}");
    }
}
