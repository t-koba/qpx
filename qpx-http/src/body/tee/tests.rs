use crate::body::tee::*;
use crate::body::to_bytes;
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn mirror_streaming_tee_body_replays_source_to_primary_and_mirror() {
    let (mut primary, mut mirrors) = tee_body(Body::from("abcdef"), vec![None], 4);
    let mirror = mirrors.pop().expect("mirror");

    let primary_bytes = to_bytes(&mut primary).await.expect("primary");
    let mirror_bytes = to_bytes(mirror).await.expect("mirror");

    assert_eq!(primary_bytes.as_ref(), b"abcdef");
    assert_eq!(mirror_bytes.as_ref(), b"abcdef");
}

#[tokio::test]
async fn mirror_limit_drops_mirror_without_blocking_primary() {
    let (mut primary, mut mirrors) = tee_body(Body::from("abcdef"), vec![Some(3)], 1);
    let mut mirror = mirrors.pop().expect("mirror");

    let primary_bytes = timeout(Duration::from_secs(1), to_bytes(&mut primary))
        .await
        .expect("primary timeout")
        .expect("primary");
    assert_eq!(primary_bytes.as_ref(), b"abcdef");
    assert!(to_bytes(&mut mirror).await.is_err());
}

#[tokio::test]
async fn lossy_mirror_drops_full_mirror_without_blocking_primary() {
    let source = Body::replay_chunks(
        vec![
            Bytes::from_static(b"ab"),
            Bytes::from_static(b"cd"),
            Bytes::from_static(b"ef"),
        ],
        None,
    );
    let (mut primary, mut mirrors) = tee_body_lossy(source, vec![None], 1);
    let mut mirror = mirrors.pop().expect("mirror");

    let primary_bytes = timeout(Duration::from_secs(1), to_bytes(&mut primary))
        .await
        .expect("primary timeout")
        .expect("primary");
    assert_eq!(primary_bytes.as_ref(), b"abcdef");
    assert!(to_bytes(&mut mirror).await.is_err());
}

#[tokio::test]
async fn lossy_tee_releases_idle_source_when_primary_drops() {
    let (mut source_sender, source) = Body::channel_with_capacity(1);
    let (mut primary, mut mirrors) = tee_body_lossy(source, vec![None], 1);
    let mut mirror = mirrors.pop().expect("mirror");

    source_sender
        .send_data(Bytes::from_static(b"x"))
        .await
        .expect("source data");
    assert_eq!(
        primary
            .data()
            .await
            .expect("primary data")
            .expect("primary chunk"),
        Bytes::from_static(b"x")
    );
    assert_eq!(
        mirror
            .data()
            .await
            .expect("mirror data")
            .expect("mirror chunk"),
        Bytes::from_static(b"x")
    );

    drop(primary);

    timeout(Duration::from_secs(1), source_sender.closed())
        .await
        .expect("tee task should release idle source after primary drop");
    assert!(mirror.data().await.expect("mirror error").is_err());
}

#[tokio::test]
async fn backpressure_mirror_waits_for_reader_instead_of_dropping() {
    let source = Body::replay_chunks(
        vec![
            Bytes::from_static(b"ab"),
            Bytes::from_static(b"cd"),
            Bytes::from_static(b"ef"),
        ],
        None,
    );
    let (mut primary, mut mirrors) =
        tee_body_with_backpressure(source, vec![None], 1, Duration::from_secs(1));
    let mut mirror = mirrors.pop().expect("mirror");
    let mirror_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        to_bytes(&mut mirror).await
    });

    let primary_bytes = timeout(Duration::from_secs(1), to_bytes(&mut primary))
        .await
        .expect("primary timeout")
        .expect("primary");
    let mirror_bytes = mirror_task
        .await
        .expect("mirror task")
        .expect("mirror should stay active");

    assert_eq!(primary_bytes.as_ref(), b"abcdef");
    assert_eq!(mirror_bytes.as_ref(), b"abcdef");
}
