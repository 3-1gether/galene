// Port of galene/unbounded/unbounded_test.go. Do not modify: see tests/galene/README.md.
//
// Galène's unbounded.Channel is tokio's unbounded mpsc channel here (the client's action
// queue): `<-ch.Ch` followed by `ch.Get()` is `recv_many`, which waits until the channel
// is non-empty and then takes everything in it.

use std::time::Duration;

use tokio::sync::mpsc;

/// ch.Get() when the channel may be empty.
fn get<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> Vec<T> {
    let mut vs = vec![];
    while let Ok(v) = rx.try_recv() {
        vs.push(v);
    }
    vs
}

#[tokio::test]
async fn test_unbounded() {
    let (tx, mut rx) = mpsc::unbounded_channel::<i32>();

    let tx1 = tx.clone();
    std::thread::spawn(move || {
        for i in 0..1000 {
            tx1.send(i).unwrap();
        }
    });

    let mut n = 0;
    while n < 1000 {
        let mut vs = vec![];
        rx.recv_many(&mut vs, usize::MAX).await;
        for v in vs {
            assert_eq!(n, v, "Expected {n}, got {v}");
            n += 1;
        }
    }

    std::thread::spawn(move || {
        for i in 0..1000 {
            tx.send(i).unwrap();
            std::thread::sleep(Duration::from_micros(1));
        }
    });

    n = 0;
    while n < 1000 {
        let mut vs = vec![];
        rx.recv_many(&mut vs, usize::MAX).await;
        for v in vs {
            assert_eq!(n, v, "Expected {n}, got {v}");
            n += 1;
        }
    }

    let vs = get(&mut rx);
    assert!(vs.is_empty(), "Channel is not empty ({})", vs.len());
}
