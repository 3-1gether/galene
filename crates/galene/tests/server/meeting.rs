//! People in a meeting: who gets in, who is there, and what they say to each other.

use serde_json::{Value, json};

use crate::common::participant::Participant;
use crate::common::server::{Files, Server};

/// Alice, who moderates, and Bob, in the same meeting.
async fn alice_and_bob(server: &Server) -> (Participant, Participant) {
    let alice = Participant::join(server, "meeting", "alice", "wonderland").await;
    let bob = Participant::join(server, "meeting", "bob", "hello").await;
    alice
        .receives(&json!({"type": "user", "kind": "add", "id": "bob"}))
        .await;
    (alice, bob)
}

/// What somebody is told whose attempt to join fails.
async fn refused(who: &Participant, group: &str, username: &str, password: &str) -> Value {
    who.ask_to_join(group, username, password);
    let mut answer = who
        .receives(&json!({"type": "joined", "kind": "fail", "group": group}))
        .await;
    answer["value"].take()
}

#[tokio::test(flavor = "multi_thread")]
async fn everybody_sees_who_comes_and_goes() {
    let server = Server::start(Files::meeting(json!({"displayName": "The meeting"})));
    let alice = Participant::connect(&server, "alice").await;
    alice.send(&json!({
        "type": "join", "kind": "join", "group": "meeting",
        "username": "alice", "password": "wonderland", "data": {"raisehand": true},
    }));
    let joined = alice
        .receives(&json!({"type": "joined", "kind": "join", "username": "alice"}))
        .await;
    assert_eq!(joined["status"]["displayName"], "The meeting");
    let may: Vec<_> = joined["permissions"].as_array().unwrap().iter().collect();
    assert!(may.contains(&&json!("op")), "{may:?}");
    assert!(may.contains(&&json!("present")), "{may:?}");

    let bob = Participant::join(&server, "meeting", "bob", "hello").await;
    // Bob sees who is there already, hand raised, and himself.
    let there = bob
        .receives(&json!({"type": "user", "kind": "add", "username": "alice"}))
        .await;
    assert_eq!(there["data"], json!({"raisehand": true}));
    bob.receives(&json!({"type": "user", "kind": "add", "username": "bob"}))
        .await;
    alice
        .receives(&json!({"type": "user", "kind": "add", "username": "bob"}))
        .await;

    // He lowers and raises his own hand.
    bob.user_action("setdata", "bob", &json!({"raisehand": true}));
    let raised =
        json!({"type": "user", "kind": "change", "id": "bob", "data": {"raisehand": true}});
    alice.receives(&raised).await;
    bob.user_action("setdata", "bob", &json!({"raisehand": null}));
    let lowered = alice
        .receives(&json!({"type": "user", "kind": "change", "id": "bob"}))
        .await;
    assert!(lowered["data"]["raisehand"].is_null(), "{lowered}");

    bob.send(&json!({"type": "join", "kind": "leave", "group": "meeting"}));
    bob.receives(&json!({"type": "joined", "kind": "leave", "group": "meeting"}))
        .await;
    alice
        .receives(&json!({"type": "user", "kind": "delete", "id": "bob"}))
        .await;
    // He may come back by the same page.
    bob.ask_to_join("meeting", "bob", "hello");
    bob.receives(&json!({"type": "joined", "kind": "join"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_may_not_join_is_told_why() {
    let files = Files::meeting(json!({}));
    files.group(
        "tomorrow",
        &json!({"not-before": "2999-01-01T00:00:00Z", "wildcard-user": {"password": "hello"}}),
    );
    files.group(
        "yesterday",
        &json!({"expires": "2001-01-01T00:00:00Z", "wildcard-user": {"password": "hello"}}),
    );
    files.group(
        "moved",
        &json!({
            "redirect": "https://example.org/group/new/", "wildcard-user": {"password": "hello"},
        }),
    );
    files.group(
        "small",
        &json!({
            "max-clients": 1,
            "users": {"alice": {"password": "wonderland", "permissions": "op"}},
            "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"},
        }),
    );
    files.group(
        "guided",
        &json!({
            "autokick": true,
            "users": {"alice": {"password": "wonderland", "permissions": "op"}},
            "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"},
        }),
    );
    let server = Server::start(files);
    let bob = Participant::connect(&server, "bob").await;

    assert_eq!(
        refused(&bob, "meeting", "bob", "guess").await,
        "not authorised"
    );
    assert_eq!(
        refused(&bob, "meeting", "alice", "hello").await,
        "not authorised"
    );
    assert_eq!(
        refused(&bob, "nowhere", "bob", "hello").await,
        "group does not exist"
    );
    assert_eq!(
        refused(&bob, "../secret", "bob", "hello").await,
        "illegal group name"
    );
    assert_eq!(
        refused(&bob, "tomorrow", "bob", "hello").await,
        "this group is not open yet"
    );
    assert_eq!(
        refused(&bob, "yesterday", "bob", "hello").await,
        "this group is closed"
    );
    assert_eq!(
        refused(&bob, "guided", "bob", "").await,
        "there are no operators in this group"
    );
    bob.ask_to_join("moved", "bob", "hello");
    bob.receives(&json!({
        "type": "joined", "kind": "redirect", "value": "https://example.org/group/new/",
    }))
    .await;

    // With one place, the second comer finds it full, unless they moderate.
    let _carol = Participant::join(&server, "small", "carol", "").await;
    assert_eq!(refused(&bob, "small", "bob", "").await, "too many users");
    let _alice = Participant::join(&server, "small", "alice", "wonderland").await;

    // None of that keeps him from the meeting he is invited to.
    bob.ask_to_join("meeting", "bob", "hello");
    bob.receives(&json!({"type": "joined", "kind": "join", "group": "meeting"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_belongs_to_one_person_at_a_time() {
    let files = Files::meeting(json!({"max-clients-per-user": 1}));
    let server = Server::start(files);
    let _bob = Participant::join(&server, "meeting", "bob", "hello").await;

    let phone = Participant::connect(&server, "bobs-phone").await;
    let answer = refused(&phone, "meeting", "bob", "hello").await;
    assert_eq!(answer, "too many connections");

    // Somebody without a name isn't anybody in particular.
    for id in ["1", "2"] {
        let nameless = Participant::connect(&server, id).await;
        nameless.ask_to_join("meeting", "", "hello");
        nameless
            .receives(&json!({"type": "joined", "kind": "join"}))
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conversation() {
    let server = Server::start(Files::meeting(json!({})));
    let (alice, bob) = alice_and_bob(&server).await;

    bob.chat("hello everybody");
    let said = json!({
        "type": "chat", "source": "bob", "username": "bob", "value": "hello everybody",
    });
    let heard = alice.receives(&said).await;
    assert!(heard["time"].as_str().unwrap().contains('T'), "{heard}");
    assert!(heard["privileged"].is_null(), "{heard}");
    bob.receives(&said).await;

    // What alice says comes from a moderator, and she doesn't need to hear it herself.
    alice.send(&json!({
        "type": "chat", "kind": "me", "source": "alice", "username": "alice",
        "noecho": true, "value": "waves",
    }));
    bob.receives(&json!({"type": "chat", "kind": "me", "privileged": true, "value": "waves"}))
        .await;
    assert!(
        !alice.has_received(&json!({"value": "waves"})).await,
        "an echo"
    );

    // A word in private is between the two of them.
    let carol = Participant::join(&server, "meeting", "carol", "hello").await;
    bob.send(&json!({"type": "chat", "source": "bob", "dest": "alice", "value": "a secret"}));
    alice
        .receives(&json!({"type": "chat", "dest": "alice", "value": "a secret"}))
        .await;
    bob.send(&json!({"type": "chat", "source": "bob", "dest": "nobody", "value": "anybody?"}));
    bob.receives(&json!({"type": "usermessage", "kind": "error", "value": "user unknown"}))
        .await;
    bob.catch_up().await;
    assert!(
        !carol.has_received(&json!({"value": "a secret"})).await,
        "she overheard it"
    );

    // Who comes late reads what was said to everybody.
    let past = json!({"type": "chathistory", "username": "bob", "value": "hello everybody"});
    assert!(carol.has_received(&past).await, "no history");

    // A program tells another something that isn't shown.
    bob.send(&json!({
        "type": "usermessage", "kind": "filetransfer", "source": "bob", "username": "bob",
        "dest": "carol", "value": {"type": "invite"},
    }));
    carol
        .receives(&json!({"type": "usermessage", "kind": "filetransfer", "source": "bob"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_clears_the_chat() {
    let server = Server::start(Files::meeting(json!({})));
    let (alice, bob) = alice_and_bob(&server).await;
    for (id, text) in [("m1", "first"), ("m2", "second"), ("m3", "third")] {
        bob.send(&json!({"type": "chat", "id": id, "source": "bob", "value": text}));
        alice
            .receives(&json!({"type": "chat", "value": text}))
            .await;
    }
    alice.chat("fourth");
    alice
        .receives(&json!({"type": "chat", "value": "fourth"}))
        .await;
    let remembers = async |id: &str| {
        let late = Participant::join(&server, "meeting", id, "hello").await;
        let mut texts = vec![];
        for text in ["first", "second", "third", "fourth"] {
            if late
                .has_received(&json!({"type": "chathistory", "value": text}))
                .await
            {
                texts.push(text);
            }
        }
        texts
    };
    assert_eq!(
        remembers("l1").await,
        ["first", "second", "third", "fourth"]
    );

    // Bob may not; alice may clear one message, all of one person's, and everything.
    bob.group_action("clearchat", &Value::Null);
    let no = json!({"type": "usermessage", "kind": "error", "value": "not authorised"});
    bob.receives(&no).await;
    let cleared = json!({"type": "usermessage", "kind": "clearchat"});
    alice.group_action("clearchat", &json!({"id": "m2", "userId": "bob"}));
    let one = bob.receives(&cleared).await;
    assert_eq!(one["value"], json!({"id": "m2", "userId": "bob"}));
    assert_eq!(remembers("l2").await, ["first", "third", "fourth"]);
    alice.group_action("clearchat", &json!({"userId": "bob"}));
    bob.receives(&cleared).await;
    assert_eq!(remembers("l3").await, ["fourth"]);
    alice.group_action("clearchat", &Value::Null);
    bob.receives(&cleared).await;
    assert!(
        remembers("l4").await.is_empty(),
        "not everything is cleared"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn listeners_and_captioners_do_only_that() {
    let files = Files::meeting(json!({
        "users": {
            "alice": {"password": "wonderland", "permissions": "op"},
            "olga": {"password": "o", "permissions": "observe"},
            "max": {"password": "m", "permissions": "message"},
            "cap": {"password": "c", "permissions": "caption"},
        },
    }));
    let server = Server::start(files);
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let olga = Participant::join(&server, "meeting", "olga", "o").await;
    let max = Participant::join(&server, "meeting", "max", "m").await;
    let cap = Participant::join(&server, "meeting", "cap", "c").await;
    let not_authorised = json!({"type": "usermessage", "kind": "error", "value": "not authorised"});

    olga.chat("may I?");
    olga.receives(&not_authorised).await;
    max.chat("I may");
    alice
        .receives(&json!({"type": "chat", "value": "I may"}))
        .await;
    let caption = |id| json!({"type": "chat", "kind": "caption", "source": id, "value": "[music]"});
    max.send(&caption("max"));
    max.receives(&not_authorised).await;
    cap.send(&caption("cap"));
    olga.receives(&json!({"type": "chat", "kind": "caption", "value": "[music]"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_moderates() {
    let server = Server::start(Files::meeting(json!({})));
    let (alice, bob) = alice_and_bob(&server).await;
    let not_authorised = json!({"type": "usermessage", "kind": "error", "value": "not authorised"});

    // What only she may do.
    for kind in [
        "op",
        "unop",
        "present",
        "unpresent",
        "shutup",
        "unshutup",
        "kick",
        "identify",
    ] {
        bob.user_action(kind, "alice", &Value::Null);
        bob.receives(&not_authorised).await;
    }
    for kind in [
        "lock",
        "unlock",
        "record",
        "unrecord",
        "subgroups",
        "setdata",
    ] {
        bob.group_action(kind, &Value::Null);
        bob.receives(&not_authorised).await;
    }

    // She asks everybody to be quiet, which their pages do. They know it is her who asks: what
    // doesn't come from a moderator they don't do.
    for who in [&bob, &alice] {
        who.send(&json!({"type": "usermessage", "kind": "mute", "source": who.id, "dest": ""}));
    }
    let from_bob = alice
        .receives(&json!({"type": "usermessage", "kind": "mute", "source": "bob"}))
        .await;
    assert!(from_bob["privileged"].is_null(), "{from_bob}");
    bob.receives(&json!({
        "type": "usermessage", "kind": "mute", "source": "alice", "privileged": true,
    }))
    .await;

    // Bob talks too much, and then apologises.
    let permissions = async |kind: &str| {
        alice.user_action(kind, "bob", &Value::Null);
        let changed = bob
            .receives(&json!({"type": "joined", "kind": "change"}))
            .await;
        let seen = alice
            .receives(&json!({"type": "user", "kind": "change", "id": "bob"}))
            .await;
        assert_eq!(seen["permissions"], changed["permissions"]);
        let all = changed["permissions"].as_array().unwrap().clone();
        move |name: &str| all.contains(&json!(name))
    };
    assert!(!permissions("shutup").await("message"), "he may still talk");
    bob.chat("but");
    bob.receives(&not_authorised).await;
    assert!(
        permissions("unshutup").await("message"),
        "he may not talk again"
    );
    // He helps her for a while.
    assert!(permissions("op").await("op"), "he isn't a moderator");
    bob.group_action("lock", &json!("one moment, please"));
    bob.receives(&json!({"type": "joined", "kind": "change", "status": {"locked": true}}))
        .await;
    assert!(!permissions("unop").await("op"), "he is still a moderator");
    let carol = Participant::connect(&server, "carol").await;
    assert_eq!(
        refused(&carol, "meeting", "carol", "hello").await,
        "one moment, please"
    );
    alice.group_action("unlock", &Value::Null);
    let open = bob
        .receives(&json!({"type": "joined", "kind": "change"}))
        .await;
    assert!(open["status"]["locked"].is_null(), "{open}");
    carol.ask_to_join("meeting", "carol", "hello");
    carol
        .receives(&json!({"type": "joined", "kind": "join"}))
        .await;

    // Something about the whole group, which everybody's page shows.
    alice.group_action("setdata", &json!({"topic": "gardening", "old": 1}));
    alice.group_action("setdata", &json!({"old": null}));
    let changed = json!({"type": "joined", "kind": "change", "data": {"topic": "gardening"}});
    bob.receives(&changed).await;
    assert_eq!(
        bob.receives(&changed).await["data"],
        json!({"topic": "gardening"})
    );

    // Where does bob come from? He is told that she knows.
    alice.user_action("identify", "bob", &Value::Null);
    let identity = alice
        .receives(&json!({"type": "usermessage", "kind": "userinfo", "value": {"id": "bob"}}))
        .await;
    let address = identity["value"]["address"].as_str().unwrap();
    assert!(address.starts_with("127.0.0.1"), "{identity}");
    let warning = bob
        .receives(&json!({"type": "usermessage", "kind": "warning"}))
        .await;
    assert!(
        warning["value"].as_str().unwrap().contains("alice"),
        "{warning}"
    );

    alice.user_action("kick", "nobody", &json!("out!"));
    alice
        .receives(&json!({"type": "usermessage", "kind": "error", "value": "no such user"}))
        .await;
    for (who, words, told) in [
        (&bob, json!("that's enough"), "that's enough"),
        (&carol, Value::Null, "you have been kicked out"),
    ] {
        alice.user_action("kick", &who.id, &words);
        who.receives(&json!({"type": "usermessage", "kind": "kicked", "value": told}))
            .await;
        who.is_disconnected().await;
        alice
            .receives(&json!({"type": "user", "kind": "delete", "id": who.id}))
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_meeting_that_needs_its_moderator() {
    let files = Files::meeting(json!({"autolock": true, "autokick": true}));
    let server = Server::start(files);
    let bob = Participant::connect(&server, "bob").await;
    refused(&bob, "meeting", "bob", "hello").await;

    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    alice.group_action("unlock", &Value::Null);
    alice.catch_up().await;
    bob.ask_to_join("meeting", "bob", "hello");
    bob.receives(&json!({"type": "joined", "kind": "join"}))
        .await;

    // Without her, everybody is sent home, and the door is locked again.
    drop(alice);
    bob.receives(&json!({
        "type": "usermessage", "kind": "kicked", "value": "there are no operators in this group",
    }))
    .await;
    let carol = Participant::connect(&server, "carol").await;
    refused(&carol, "meeting", "carol", "hello").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitations_by_link() {
    let files = Files::meeting(json!({}));
    let mut server = Server::start(files);
    let (alice, bob) = alice_and_bob(&server).await;
    let invitation = json!({
        "group": "meeting", "username": "guest", "permissions": ["present"],
        "expires": "2999-01-01T00:00:00Z",
    });
    bob.group_action("maketoken", &invitation);
    bob.receives(&json!({
        "type": "usermessage", "kind": "token", "error": "not-authorised",
    }))
    .await;
    alice.group_action("maketoken", &invitation);
    let made = alice
        .receives(&json!({"type": "usermessage", "kind": "token"}))
        .await;
    let token = made["value"]["token"].as_str().unwrap().to_owned();

    // The link has the token in it, and nobody asks for a password.
    let by_link = json!({"type": "join", "kind": "join", "group": "meeting", "token": token});
    let guest = Participant::connect(&server, "guest-1").await;
    guest.send(&by_link);
    guest
        .receives(&json!({"type": "joined", "kind": "join", "username": "guest"}))
        .await;

    // One that never ends she can't make, nor one for another group or in her own name.
    for mistake in [
        json!({"expires": null}),
        json!({"group": "other"}),
        json!({"username": "alice"}),
        json!({"permissions": ["admin"]}),
        json!({"token": "easy"}),
    ] {
        let mut wrong = invitation.clone();
        for (field, value) in mistake.as_object().unwrap() {
            wrong[field] = value.clone();
        }
        alice.group_action("maketoken", &wrong);
        let refused = alice
            .receives(&json!({"type": "usermessage", "kind": "token"}))
            .await;
        assert!(refused["error"].is_string(), "{mistake}: {refused}");
    }

    // Whoever an invitation doesn't name must say who they are, and not be alice.
    alice.group_action(
        "maketoken",
        &json!({"group": "meeting", "permissions": ["present"], "expires": "2999-01-01T00:00:00Z"}),
    );
    let open = alice
        .receives(&json!({"type": "usermessage", "kind": "token"}))
        .await;
    let somebody = Participant::connect(&server, "somebody").await;
    let mut join = json!({
        "type": "join", "kind": "join", "group": "meeting", "token": open["value"]["token"],
    });
    let fails = |error| json!({"type": "joined", "kind": "fail", "error": error});
    somebody.send(&join);
    somebody.receives(&fails("need-username")).await;
    join["username"] = json!("alice");
    somebody.send(&join);
    somebody.receives(&fails("duplicate-username")).await;
    join["username"] = json!("dave");
    somebody.send(&join);
    somebody
        .receives(&json!({"type": "joined", "kind": "join", "username": "dave"}))
        .await;
    alice.group_action("listtokens", &Value::Null);
    let list = alice
        .receives(&json!({"type": "usermessage", "kind": "tokenlist"}))
        .await;
    let list = list["value"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{list:?}");
    assert!(
        list.iter().any(|t| t["token"] == token.as_str()),
        "{list:?}"
    );

    // It still works after a restart, until alice makes it expire.
    assert!(server.stop().success(), "{}", server.log());
    let server = Server::start(server.into_files());
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let guest = Participant::connect(&server, "guest-2").await;
    guest.send(&by_link);
    guest
        .receives(&json!({"type": "joined", "kind": "join"}))
        .await;
    let expired = json!({"token": token, "expires": "2001-01-01T00:00:00Z"});
    alice.group_action("edittoken", &expired);
    alice
        .receives(&json!({"type": "usermessage", "kind": "token", "value": {"token": token}}))
        .await;
    let guest = Participant::connect(&server, "guest-3").await;
    guest.send(&by_link);
    guest
        .receives(&json!({"type": "joined", "kind": "fail"}))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_of_two() {
    let server = Server::start(Files::meeting(json!({"auto-subgroups": true})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let _bob = Participant::join(&server, "meeting/one", "bob", "hello").await;
    let _carol = Participant::join(&server, "meeting/two", "carol", "hello").await;

    alice.group_action("subgroups", &Value::Null);
    let list = alice
        .receives(&json!({"type": "usermessage", "kind": "subgrouplist"}))
        .await;
    let list = list["value"].as_array().unwrap();
    for name in ["meeting/one", "meeting/two"] {
        assert!(
            list.contains(&json!({"name": name, "clientCount": 1})),
            "{list:?}"
        );
    }
}

/// Invitations as an authorisation server of the operator's writes them (JWT, signed with the key
/// in the group's `authKeys`), for the page of the group `meeting` until 2999.
#[tokio::test(flavor = "multi_thread")]
async fn invitations_by_another_server() {
    const JOHN: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqb2huIiwiYXVkIjoiaHR0cHM6Ly9sb2N",
        "hbGhvc3QvZ3JvdXAvbWVldGluZy8iLCJleHAiOjMyNDcyMTQ0MDAwLCJwZXJtaXNzaW9ucyI6WyJwcmV",
        "zZW50Il19.qVS7N_uZDfk-_afN9XvQB1_W5vDxKCp7Hnvc9LC7Iq8",
    );
    let server = Server::start(Files::meeting(json!({
        "authServer": "https://auth.example.org",
        "authKeys": [{
            "kty": "oct", "alg": "HS256", "k": "MYz3IfCq4Yq-UmPdNqWEOdPl4C_m9imHHs9uveDUJGQ",
        }],
    })));
    let john = Participant::connect(&server, "john").await;
    let with =
        |token: &str| json!({"type": "join", "kind": "join", "group": "meeting", "token": token});
    let mut forged = JOHN.to_owned();
    forged.replace_range(forged.len() - 9..forged.len() - 1, "forgery_");
    john.send(&with(&forged));
    john.receives(&json!({"type": "joined", "kind": "fail", "value": "not authorised"}))
        .await;
    john.send(&with(JOHN));
    let joined = john
        .receives(&json!({"type": "joined", "kind": "join", "username": "john"}))
        .await;
    assert_eq!(joined["permissions"], json!(["present"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_breaks_the_rules_is_sent_away() {
    let server = Server::start(Files::meeting(json!({})));
    let alice = Participant::join(&server, "meeting", "alice", "wonderland").await;
    let origin = server.url("");
    let newcomer = async || {
        Participant::connect_from(&server, "mallory", &origin)
            .await
            .unwrap()
    };
    let handshake = json!({"type": "handshake", "version": ["2"], "id": "mallory"});
    let join = json!({
        "type": "join", "kind": "join", "group": "meeting", "username": "mallory",
        "password": "hello",
    });
    let messages = [
        // Before anything else.
        vec![join.clone()],
        vec![json!({"type": "no such thing"})],
        // The id of somebody who is there.
        vec![
            json!({"type": "handshake", "version": ["2"], "id": "alice"}),
            join.clone(),
        ],
        vec![handshake.clone(), join.clone(), join.clone()],
        // In somebody else's name.
        vec![
            handshake.clone(),
            join.clone(),
            json!({"type": "chat", "source": "alice", "value": "I'm alice"}),
        ],
        vec![
            handshake.clone(),
            join.clone(),
            json!({"type": "chat", "source": "mallory", "username": "alice", "value": "me too"}),
        ],
        vec![
            handshake.clone(),
            join.clone(),
            json!({"type": "no such thing"}),
        ],
        vec![
            handshake.clone(),
            join.clone(),
            json!({"type": "offer", "id": "", "sdp": ""}),
        ],
        vec![
            handshake.clone(),
            join,
            json!({"type": "request", "request": 7}),
        ],
    ];
    for sent in messages {
        let mallory = newcomer().await;
        for message in &sent {
            mallory.send(message);
        }
        mallory.is_disconnected().await;
    }
    let mallory = newcomer().await;
    mallory.send_text("not even JSON");
    mallory.is_disconnected().await;

    // One that speaks a later version of the protocol is warned, and may try.
    let future = newcomer().await;
    future.send(&json!({"type": "handshake", "version": ["42"], "id": "future"}));
    future
        .receives(&json!({"type": "usermessage", "kind": "warning"}))
        .await;

    // Nobody else notices any of it.
    let said = json!({"type": "chat"});
    assert!(
        !alice.has_received(&said).await,
        "somebody spoke in her name"
    );

    // Pages of other sites can't use the visitor's browser to join.
    let elsewhere = Participant::connect_from(&server, "x", "https://example.org").await;
    assert!(elsewhere.is_err(), "it was let in");
}

#[tokio::test(flavor = "multi_thread")]
async fn too_much_about_oneself_is_refused() {
    let server = Server::start(Files::meeting(json!({})));
    let (alice, bob) = alice_and_bob(&server).await;
    bob.user_action("setdata", "bob", &json!({"photo": "x".repeat(5000)}));
    bob.receives(&json!({"type": "usermessage", "kind": "error"}))
        .await;
    bob.user_action("setdata", "alice", &json!({"raisehand": true}));
    bob.receives(&json!({"type": "usermessage", "kind": "error"}))
        .await;
    let changed = json!({"type": "user", "kind": "change"});
    assert!(!alice.has_received(&changed).await, "it was passed on");
}
