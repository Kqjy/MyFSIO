use super::*;

#[tokio::test]
async fn recovery_discards_staged_sidecars_without_a_destination() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-legacy").await.unwrap();
    put_listing_object(&backend, "rec-legacy", "obj.bin", b"v1").await;

    let tmp_dir = backend.tmp_dir();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let staged = tmp_dir.join("legacy.sidecar-stage");
    std::fs::write(
        &staged,
        serde_json::json!({
            "metadata": {"__etag__": "\"deadbeef\"", "__size__": "2"},
            "__entry_name__": "obj.bin"
        })
        .to_string(),
    )
    .unwrap();

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(recovery.discarded, 1);
    assert!(recovery.published.is_empty());
    assert!(!staged.exists());
    let meta = backend
        .get_object_metadata("rec-legacy", "obj.bin")
        .await
        .unwrap();
    assert!(
        meta.get("__etag__").is_some_and(|e| e != "\"deadbeef\""),
        "a destination-less staged sidecar must never be published"
    );
}

#[tokio::test]
async fn recovery_hashes_indistinguishable_overwrites_to_the_surviving_write() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-hash").await.unwrap();
    put_listing_object(&backend, "rec-hash", "obj.bin", b"v1").await;
    let before = backend
        .get_object_metadata("rec-hash", "obj.bin")
        .await
        .unwrap();
    let live = backend.object_live_path("rec-hash", "obj.bin");
    let live_len = std::fs::metadata(&live).unwrap().len();
    let mtime = before.get("__last_modified__").cloned().unwrap();

    let staged = write_crafted_stage(
        &backend,
        "collision-lost",
        "rec-hash",
        "obj.bin",
        "0000000000000000000000000000feed",
        live_len,
        &mtime,
        &[],
    );
    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.discarded, 1,
        "when the live data hashes to the published object, the staged commit lost"
    );
    assert!(recovery.published.is_empty());
    assert_eq!(recovery.poisoned, 0);
    assert!(!staged.exists());
    let after = backend
        .get_object_metadata("rec-hash", "obj.bin")
        .await
        .unwrap();
    assert_eq!(after.get("__etag__"), before.get("__etag__"));

    let real_etag = before.get("__etag__").cloned().unwrap();
    write_crafted_stage(
        &backend,
        "collision-won",
        "rec-hash",
        "obj.bin",
        &real_etag,
        live_len,
        &mtime,
        &[("x-amz-meta-recovered", "yes")],
    );
    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.published.len(),
        1,
        "when the live data hashes to the staged commit, its sidecar must be published"
    );
    let after = backend
        .get_object_metadata("rec-hash", "obj.bin")
        .await
        .unwrap();
    assert_eq!(
        after.get("x-amz-meta-recovered").map(String::as_str),
        Some("yes")
    );
}

#[tokio::test]
async fn recovery_poisons_unattributable_commits_so_reads_fail_closed() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-poison").await.unwrap();
    put_listing_object(&backend, "rec-poison", "obj.bin", b"v1").await;
    let before = backend
        .get_object_metadata("rec-poison", "obj.bin")
        .await
        .unwrap();
    let live = backend.object_live_path("rec-poison", "obj.bin");
    let live_len = std::fs::metadata(&live).unwrap().len();
    let mtime = before.get("__last_modified__").cloned().unwrap();

    let staged = write_crafted_stage(
        &backend,
        "torn",
        "rec-poison",
        "obj.bin",
        "0000000000000000000000000000feed",
        live_len + 7,
        &mtime,
        &[],
    );
    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.poisoned, 1,
        "a commit that cannot be attributed to either write must be poisoned"
    );
    assert!(recovery.published.is_empty());
    assert!(
        staged.exists(),
        "the poisoned commit's staged sidecar must remain for inspection"
    );
    let after = backend.read_metadata_sync("rec-poison", "obj.bin");
    assert_eq!(
        after.get(META_KEY_CORRUPTED).map(String::as_str),
        Some("true"),
        "the object must be marked corrupted so reads fail closed"
    );
}

#[tokio::test]
async fn recovery_publishes_same_etag_commits_with_differing_metadata() {
    let _fp = failpoint_test_guard();
    let (_dir, backend) = create_test_backend();
    let backend = std::sync::Arc::new(backend);
    backend.create_bucket("rec-samect").await.unwrap();
    put_listing_object(&backend, "rec-samect", "obj.bin", b"same-bytes").await;
    let before = backend
        .get_object_metadata("rec-samect", "obj.bin")
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    crate::failpoints::set(
        &backend.root,
        "put:before-publish-sidecar",
        crate::failpoints::FailAction::Panic,
    );
    let crashed = backend.clone();
    let join = tokio::spawn(async move {
        let stream: AsyncReadStream = Box::pin(std::io::Cursor::new(b"same-bytes".to_vec()));
        crashed
            .put_object("rec-samect", "obj.bin", stream, None)
            .await
    })
    .await;
    crate::failpoints::clear(&backend.root, "put:before-publish-sidecar");
    assert!(join.unwrap_err().is_panic());

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.published.len(),
        1,
        "a same-content overwrite carries new commit metadata (for encrypted objects the \
         data key and nonce) and must be published, not discarded on etag equality"
    );
    let after = backend
        .get_object_metadata("rec-samect", "obj.bin")
        .await
        .unwrap();
    assert_eq!(after.get("__etag__"), before.get("__etag__"));
    assert_ne!(
        after.get("__last_modified__"),
        before.get("__last_modified__"),
        "the recovered metadata must be the staged commit's, not the previous write's"
    );
}

#[tokio::test]
async fn recovery_releases_segments_replaced_by_an_interrupted_overwrite() {
    let _fp = failpoint_test_guard();
    let (_dir, backend) = create_test_backend();
    let backend = std::sync::Arc::new(backend);
    backend.create_bucket("rec-seg").await.unwrap();

    let upload_id = backend
        .initiate_multipart("rec-seg", "obj.bin", None)
        .await
        .unwrap();
    let part1: AsyncReadStream = Box::pin(std::io::Cursor::new(vec![b'A'; 3072]));
    backend
        .upload_part("rec-seg", &upload_id, 1, part1)
        .await
        .unwrap();
    let part2: AsyncReadStream = Box::pin(std::io::Cursor::new(vec![b'B'; 3072]));
    backend
        .upload_part("rec-seg", &upload_id, 2, part2)
        .await
        .unwrap();
    let parts = vec![
        PartInfo {
            part_number: 1,
            etag: String::new(),
        },
        PartInfo {
            part_number: 2,
            etag: String::new(),
        },
    ];
    backend
        .complete_multipart("rec-seg", &upload_id, &parts)
        .await
        .unwrap();
    let segment_dir = backend.segments_bucket_root("rec-seg").join(&upload_id);
    assert!(segment_dir.is_dir());

    crate::failpoints::set(
        &backend.root,
        "put:before-publish-sidecar",
        crate::failpoints::FailAction::Panic,
    );
    let crashed = backend.clone();
    let join = tokio::spawn(async move {
        let stream: AsyncReadStream = Box::pin(std::io::Cursor::new(b"plain-v2".to_vec()));
        crashed.put_object("rec-seg", "obj.bin", stream, None).await
    })
    .await;
    crate::failpoints::clear(&backend.root, "put:before-publish-sidecar");
    assert!(join.unwrap_err().is_panic());

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(recovery.published.len(), 1);
    assert!(
        !segment_dir.exists(),
        "recovery must replay the release of the replaced segment directory"
    );
    let (_, mut stream) = backend.get_object("rec-seg", "obj.bin").await.unwrap();
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"plain-v2");
}

#[tokio::test]
async fn recovery_attributes_undigestable_commits_only_when_identities_differ() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-enc").await.unwrap();
    put_listing_object(&backend, "rec-enc", "attributed.bin", b"ciphertext-a").await;
    put_listing_object(&backend, "rec-enc", "collided.bin", b"ciphertext-b").await;
    put_listing_object(&backend, "rec-enc", "unknown.bin", b"ciphertext-c").await;

    let (len_a, ns_a, mtime_a) = live_ns(&backend, "rec-enc", "attributed.bin");
    alter_recorded_commit_ns(&backend, "rec-enc", "attributed.bin", Some(ns_a - 777));
    write_crafted_stage(
        &backend,
        "enc-attributed",
        "rec-enc",
        "attributed.bin",
        "0000000000000000000000000000cafe",
        len_a,
        &mtime_a,
        &[
            ("x-amz-server-side-encryption", "AES256"),
            (META_KEY_COMMIT_MTIME_NS, &ns_a.to_string()),
        ],
    );

    let (len_b, ns_b, mtime_b) = live_ns(&backend, "rec-enc", "collided.bin");
    write_crafted_stage(
        &backend,
        "enc-collided",
        "rec-enc",
        "collided.bin",
        "0000000000000000000000000000cafe",
        len_b,
        &mtime_b,
        &[
            ("x-amz-server-side-encryption", "AES256"),
            (META_KEY_COMMIT_MTIME_NS, &ns_b.to_string()),
        ],
    );

    let (len_c, ns_c, mtime_c) = live_ns(&backend, "rec-enc", "unknown.bin");
    alter_recorded_commit_ns(&backend, "rec-enc", "unknown.bin", None);
    write_crafted_stage(
        &backend,
        "enc-unknown",
        "rec-enc",
        "unknown.bin",
        "0000000000000000000000000000cafe",
        len_c,
        &mtime_c,
        &[
            ("x-amz-server-side-encryption", "AES256"),
            (META_KEY_COMMIT_MTIME_NS, &ns_c.to_string()),
        ],
    );

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.published.len(),
        1,
        "the filesystem identity attributes the live data only when it differs from the \
         previously recorded commit identity"
    );
    assert_eq!(
        recovery.poisoned, 2,
        "a timestamp equal to the previous commit's, or a previous commit with no recorded \
         identity, is ambiguous and the opaque-etag object must be poisoned"
    );
    let after_a = backend.read_metadata_sync("rec-enc", "attributed.bin");
    assert_eq!(
        after_a
            .get("x-amz-server-side-encryption")
            .map(String::as_str),
        Some("AES256")
    );
    assert!(!after_a.contains_key(META_KEY_CORRUPTED));
    let after_b = backend.read_metadata_sync("rec-enc", "collided.bin");
    assert_eq!(
        after_b.get(META_KEY_CORRUPTED).map(String::as_str),
        Some("true")
    );
    let after_c = backend.read_metadata_sync("rec-enc", "unknown.bin");
    assert_eq!(
        after_c.get(META_KEY_CORRUPTED).map(String::as_str),
        Some("true")
    );
    backend
        .finish_recovered_commit_sync(&recovery.published[0].staged_path)
        .unwrap();
}

#[tokio::test]
async fn runtime_publish_failure_poisons_the_object_and_recovery_heals_it() {
    let _fp = failpoint_test_guard();
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("fp-torn").await.unwrap();
    put_listing_object(&backend, "fp-torn", "obj.bin", b"v1").await;
    let before = backend
        .get_object_metadata("fp-torn", "obj.bin")
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    crate::failpoints::set(
        &backend.root,
        "put:before-publish-sidecar",
        crate::failpoints::FailAction::Error(std::io::ErrorKind::StorageFull),
    );
    let stream: AsyncReadStream = Box::pin(std::io::Cursor::new(b"v2-longer".to_vec()));
    let result = backend.put_object("fp-torn", "obj.bin", stream, None).await;
    crate::failpoints::clear(&backend.root, "put:before-publish-sidecar");
    assert!(result.is_err(), "the torn commit must fail the request");

    assert_eq!(
        staged_sidecar_count(&backend),
        1,
        "the commit intent must be retained after a runtime publish failure"
    );
    let poisoned = backend.read_metadata_sync("fp-torn", "obj.bin");
    assert_eq!(
        poisoned.get(META_KEY_CORRUPTED).map(String::as_str),
        Some("true"),
        "the torn object must fail closed instead of serving new bytes under old metadata"
    );

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        recovery.published.len(),
        1,
        "recovery must attribute the live data to the retained intent and heal the object"
    );
    let healed = backend.read_metadata_sync("fp-torn", "obj.bin");
    assert!(!healed.contains_key(META_KEY_CORRUPTED));
    assert_ne!(healed.get("__etag__"), before.get("__etag__"));
    let (_, mut stream) = backend.get_object("fp-torn", "obj.bin").await.unwrap();
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"v2-longer");
    backend
        .finish_recovered_commit_sync(&recovery.published[0].staged_path)
        .unwrap();
    assert_eq!(staged_sidecar_count(&backend), 0);
}

#[tokio::test]
async fn nested_put_converts_parent_file_and_leaves_no_conversion_state() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("conv").await.unwrap();
    put_listing_object(&backend, "conv", "a", b"parent").await;
    put_listing_object(&backend, "conv", "a/b", b"child").await;

    let parent = backend.bucket_path("conv").join("a");
    assert!(parent.is_dir());
    assert_eq!(
        std::fs::read(parent.join(KEY_DATA_MARKER_FILE)).unwrap(),
        b"parent"
    );
    let leftovers: Vec<_> = std::fs::read_dir(backend.tmp_dir())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(KEYDATA_CONVERT_SUFFIX)
        })
        .collect();
    assert!(leftovers.is_empty());
}

#[tokio::test]
async fn recovery_restores_data_stranded_by_an_interrupted_conversion() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("conv-crash").await.unwrap();
    let parent = backend.bucket_path("conv-crash").join("a");
    std::fs::write(&parent, b"parent").unwrap();

    let tmp_dir = backend.tmp_dir();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let staged = tmp_dir.join(format!("x{}", KEYDATA_CONVERT_SUFFIX));
    let intent = tmp_dir.join(format!(
        "x{}{}",
        KEYDATA_CONVERT_SUFFIX, KEYDATA_CONVERT_INTENT_SUFFIX
    ));
    std::fs::write(
        &intent,
        serde_json::json!({"relative": "conv-crash/a"}).to_string(),
    )
    .unwrap();
    std::fs::rename(&parent, &staged).unwrap();
    backend.recover_staged_commits_sync().unwrap();
    assert_eq!(std::fs::read(&parent).unwrap(), b"parent");
    assert!(!staged.exists() && !intent.exists());

    std::fs::write(
        &intent,
        serde_json::json!({"relative": "conv-crash/a"}).to_string(),
    )
    .unwrap();
    std::fs::rename(&parent, &staged).unwrap();
    std::fs::create_dir(&parent).unwrap();
    backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        std::fs::read(parent.join(KEY_DATA_MARKER_FILE)).unwrap(),
        b"parent"
    );
    assert!(!staged.exists() && !intent.exists());

    std::fs::write(
        &intent,
        serde_json::json!({"relative": "conv-crash/a"}).to_string(),
    )
    .unwrap();
    std::fs::write(&staged, b"stale").unwrap();
    backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        std::fs::read(parent.join(KEY_DATA_MARKER_FILE)).unwrap(),
        b"parent"
    );
    assert!(!staged.exists() && !intent.exists());
}

#[tokio::test]
async fn recovery_handles_missing_parents_deleted_buckets_and_foreign_intents() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("conv-edge").await.unwrap();
    let tmp_dir = backend.tmp_dir();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let write_intent = |name: &str, relative: &str, data: &[u8]| {
        std::fs::write(
            tmp_dir.join(format!(
                "{}{}{}",
                name, KEYDATA_CONVERT_SUFFIX, KEYDATA_CONVERT_INTENT_SUFFIX
            )),
            serde_json::json!({"relative": relative}).to_string(),
        )
        .unwrap();
        std::fs::write(
            tmp_dir.join(format!("{}{}", name, KEYDATA_CONVERT_SUFFIX)),
            data,
        )
        .unwrap();
    };
    write_intent("pruned", "conv-edge/x/y", b"deep");
    write_intent("gone", "no-such-bucket/a", b"orphan");
    let foreign = tmp_dir.join("other.intent");
    std::fs::write(&foreign, b"not ours").unwrap();

    backend.recover_staged_commits_sync().unwrap();

    assert_eq!(
        std::fs::read(backend.bucket_path("conv-edge").join("x").join("y")).unwrap(),
        b"deep"
    );
    assert!(!backend.bucket_path("no-such-bucket").exists());
    assert_eq!(std::fs::read(&foreign).unwrap(), b"not ours");
    let leftovers: Vec<_> = std::fs::read_dir(&tmp_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(KEYDATA_CONVERT_SUFFIX)
        })
        .collect();
    assert!(leftovers.is_empty());

    write_intent("escape", "conv-edge/../../etc", b"x");
    assert!(backend.recover_staged_commits_sync().is_err());
}

async fn read_object_bytes(backend: &FsStorageBackend, bucket: &str, key: &str) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let (_, mut stream) = backend.get_object(bucket, key).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    buf
}

async fn put_bytes(backend: &FsStorageBackend, bucket: &str, key: &str, body: &[u8]) {
    let data: AsyncReadStream = Box::pin(std::io::Cursor::new(body.to_vec()));
    backend.put_object(bucket, key, data, None).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parent_conversion_races_with_parent_put_get_and_delete() {
    let (_dir, backend) = create_test_backend();
    let backend = std::sync::Arc::new(backend);
    backend.create_bucket("conv-race").await.unwrap();
    put_bytes(&backend, "conv-race", "a", b"parent").await;

    let mut tasks = Vec::new();
    for i in 0..24 {
        let b = backend.clone();
        tasks.push(tokio::spawn(async move {
            let key = if i % 2 == 0 {
                format!("a/b{}", i)
            } else {
                format!("a/b{}/c", i)
            };
            put_bytes(&b, "conv-race", &key, key.as_bytes()).await;
        }));
        let b = backend.clone();
        tasks.push(tokio::spawn(async move {
            put_bytes(&b, "conv-race", "a", b"parent").await;
            assert_eq!(read_object_bytes(&b, "conv-race", "a").await, b"parent");
        }));
        let b = backend.clone();
        tasks.push(tokio::spawn(async move {
            b.head_object("conv-race", "a").await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(
        read_object_bytes(&backend, "conv-race", "a").await,
        b"parent"
    );
    for i in 0..24 {
        let key = if i % 2 == 0 {
            format!("a/b{}", i)
        } else {
            format!("a/b{}/c", i)
        };
        assert_eq!(
            read_object_bytes(&backend, "conv-race", &key).await,
            key.as_bytes()
        );
    }

    let deleter = {
        let b = backend.clone();
        tokio::spawn(async move { b.delete_object("conv-race", "a").await.unwrap() })
    };
    put_bytes(&backend, "conv-race", "a/z", b"z").await;
    deleter.await.unwrap();
    assert!(backend.head_object("conv-race", "a").await.is_err());
    assert_eq!(read_object_bytes(&backend, "conv-race", "a/z").await, b"z");
}

#[tokio::test]
async fn promoting_an_archived_child_converts_a_file_parent() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("conv-promote").await.unwrap();
    backend.set_versioning("conv-promote", true).await.unwrap();
    put_bytes(&backend, "conv-promote", "a/b", b"child").await;
    let marker = backend.delete_object("conv-promote", "a/b").await.unwrap();
    assert!(marker.is_delete_marker);
    let a_dir = backend.bucket_path("conv-promote").join("a");
    if a_dir.is_dir() && std::fs::read_dir(&a_dir).unwrap().next().is_none() {
        std::fs::remove_dir(&a_dir).unwrap();
    }
    put_bytes(&backend, "conv-promote", "a", b"parent").await;
    assert!(backend.bucket_path("conv-promote").join("a").is_file());

    backend
        .delete_object_version("conv-promote", "a/b", &marker.version_id.unwrap())
        .await
        .unwrap();

    assert!(backend.bucket_path("conv-promote").join("a").is_dir());
    assert_eq!(
        read_object_bytes(&backend, "conv-promote", "a").await,
        b"parent"
    );
    assert_eq!(
        read_object_bytes(&backend, "conv-promote", "a/b").await,
        b"child"
    );
}

#[tokio::test]
async fn recovery_replayed_after_a_second_crash_does_not_poison_opaque_etags() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-replay").await.unwrap();
    put_listing_object(&backend, "rec-replay", "sse.bin", b"ciphertext").await;

    let (len, ns, mtime) = live_ns(&backend, "rec-replay", "sse.bin");
    alter_recorded_commit_ns(&backend, "rec-replay", "sse.bin", Some(ns - 777));
    let staged = write_crafted_stage(
        &backend,
        "sse-replay",
        "rec-replay",
        "sse.bin",
        "0000000000000000000000000000cafe-2",
        len,
        &mtime,
        &[
            ("x-amz-server-side-encryption", "AES256"),
            (META_KEY_COMMIT_MTIME_NS, &ns.to_string()),
        ],
    );

    let first = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(first.published.len(), 1);
    assert!(staged.exists());

    let second = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(
        second.published.len(),
        1,
        "a staged commit whose sidecar was already published must be republished, not poisoned"
    );
    assert_eq!(second.poisoned, 0);
    let after = backend.read_metadata_sync("rec-replay", "sse.bin");
    assert!(!after.contains_key(META_KEY_CORRUPTED));
    assert_eq!(
        after.get("__etag__").map(String::as_str),
        Some("0000000000000000000000000000cafe-2")
    );
    backend
        .finish_recovered_commit_sync(&second.published[0].staged_path)
        .unwrap();
}

#[tokio::test]
async fn recovery_replay_keeps_tags_written_after_the_first_publish() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-tags").await.unwrap();
    put_listing_object(&backend, "rec-tags", "obj.bin", b"payload").await;

    let (len, ns, mtime) = live_ns(&backend, "rec-tags", "obj.bin");
    alter_recorded_commit_ns(&backend, "rec-tags", "obj.bin", Some(ns - 777));
    let staged = write_crafted_stage(
        &backend,
        "tags-replay",
        "rec-tags",
        "obj.bin",
        "0000000000000000000000000000beef-3",
        len,
        &mtime,
        &[(META_KEY_COMMIT_MTIME_NS, &ns.to_string())],
    );

    let first = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(first.published.len(), 1);
    assert!(staged.exists());

    let tags = vec![myfsio_common::types::Tag {
        key: "team".to_string(),
        value: "storage".to_string(),
    }];
    backend
        .set_object_tags("rec-tags", "obj.bin", &tags)
        .await
        .unwrap();

    let second = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(second.published.len(), 1);
    assert_eq!(second.poisoned, 0);
    let kept = backend
        .get_object_tags("rec-tags", "obj.bin")
        .await
        .unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].key, "team");
    assert_eq!(kept[0].value, "storage");
}

#[tokio::test]
async fn legacy_staged_commit_replay_does_not_poison_opaque_etags() {
    let (_dir, backend) = create_test_backend();
    backend.create_bucket("rec-legacy-replay").await.unwrap();
    put_listing_object(&backend, "rec-legacy-replay", "sse.bin", b"ciphertext").await;

    let (len, _ns, mtime) = live_ns(&backend, "rec-legacy-replay", "sse.bin");
    alter_recorded_commit_ns(&backend, "rec-legacy-replay", "sse.bin", None);
    let staged = write_crafted_stage(
        &backend,
        "legacy-sse-replay",
        "rec-legacy-replay",
        "sse.bin",
        "0000000000000000000000000000cafe-2",
        len,
        &mtime,
        &[("x-amz-server-side-encryption", "AES256")],
    );
    let staged_entry: Value =
        serde_json::from_str(&std::fs::read_to_string(&staged).unwrap()).unwrap();
    let staged_meta: HashMap<String, String> = staged_entry["metadata"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    backend
        .write_live_metadata_entry_sync("rec-legacy-replay", "sse.bin", &staged_meta)
        .unwrap();
    backend
        .meta_read_cache
        .lock()
        .pop(&("rec-legacy-replay".to_string(), "sse.bin".to_string()));

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(recovery.poisoned, 0);
    assert_eq!(recovery.published.len(), 1);
    let after = backend.read_metadata_sync("rec-legacy-replay", "sse.bin");
    assert!(!after.contains_key(META_KEY_CORRUPTED));
}

#[tokio::test]
async fn recovery_discards_the_persisted_listing_index() {
    let dir = tempfile::tempdir().unwrap();
    let backend = create_listing_backend(dir.path().to_path_buf(), true, 4096);
    backend.create_bucket("rec-list").await.unwrap();
    put_listing_object(&backend, "rec-list", "obj.bin", b"payload").await;
    let before = backend
        .list_objects("rec-list", &ListParams::default())
        .await
        .unwrap();
    assert_eq!(before.objects.len(), 1);
    assert!(backend.bucket_listing_dir("rec-list").exists());

    let (len, ns, mtime) = live_ns(&backend, "rec-list", "obj.bin");
    alter_recorded_commit_ns(&backend, "rec-list", "obj.bin", Some(ns - 777));
    write_crafted_stage(
        &backend,
        "list-recover",
        "rec-list",
        "obj.bin",
        "0000000000000000000000000000f00d-4",
        len,
        &mtime,
        &[(META_KEY_COMMIT_MTIME_NS, &ns.to_string())],
    );

    let recovery = backend.recover_staged_commits_sync().unwrap();
    assert_eq!(recovery.published.len(), 1);
    assert!(!backend.bucket_listing_dir("rec-list").exists());

    let after = backend
        .list_objects("rec-list", &ListParams::default())
        .await
        .unwrap();
    assert_eq!(after.objects.len(), 1);
    assert_eq!(
        after.objects[0].etag.as_deref(),
        Some("0000000000000000000000000000f00d-4")
    );
}
