//! Sync integration: two `selo-client` identities exchange a message
//! through a real `selod` HTTP server (in-memory state, loopback TCP).

use selo_client::{Identity, RelayClient};
use selo_core::{
    Admission, Category, ClearHeader, GrantConstraints, Grantee, MessageKind, Payload,
    PolicyLimits, PolicyState, Sender, alias_signing_key, decrypt_blob, encrypt_blob,
};

#[tokio::test(flavor = "multi_thread")]
async fn two_identities_exchange_through_relay() {
    // Spawn the relay on an ephemeral loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut relay_state = selo_relay::AppState::new("relay.example");
    relay_state.scheme = "http".to_owned();
    let server = tokio::spawn(async move {
        axum::serve(listener, selo_relay::router(relay_state))
            .await
            .unwrap();
    });
    let client = RelayClient::new(format!("http://{addr}")).unwrap();

    let (alice, _) = Identity::create_random("alice-pw").unwrap();
    let (bob, _) = Identity::create_random("bob-pw").unwrap();
    let alias_id = selo_client::random_alias_id();
    let policy = alice
        .initial_policy(
            alias_id,
            "relay.example".to_owned(),
            "https://relay.example".to_owned(),
            PolicyState::Active,
            vec![Category::Documents],
            Admission::GrantsOnly,
            PolicyLimits {
                max_message_bytes: 1_048_576,
                max_attachment_bytes: 10_485_760,
                contact_request_max_bytes: 16_384,
            },
            1_767_225_600,
        )
        .unwrap();

    client.health().await.unwrap();
    client.register_alias(&alice, &policy).await.unwrap();

    let now = 1_767_225_600;
    let grant = alice
        .issue_grant(
            &alias_id,
            "relay.example".to_owned(),
            Grantee::Key {
                pubkey: bob.device_sign_pub(),
            },
            Category::Documents,
            GrantConstraints {
                max_messages: 10,
                period_days: 30,
                rate_per_day: 10,
                max_message_bytes: None,
                delegation: None,
            },
            1_767_225_600,
            1_798_761_600,
            "https://relay.example".to_owned(),
            Some("Purchases".to_owned()),
        )
        .unwrap();
    client
        .register_grant(&alice, &alias_id, &grant)
        .await
        .unwrap();

    // Bob seals an envelope with an attachment and uploads the blob.
    let (blob_id, blob_ct) = encrypt_blob(b"sync-attachment", &[4u8; 32], &[5u8; 24]).unwrap();
    client
        .upload_blob(&bob.device_signing_key(), &blob_id, &blob_ct)
        .await
        .unwrap();

    let seal = |bob: &Identity, message_id: [u8; 16]| {
        let mut header = ClearHeader {
            message_id,
            alias_id,
            domain: "relay.example".to_owned(),
            created_at: now,
            expires_at: None,
            kind: MessageKind::Message,
            content_size: 0,
            grant_id: Some(grant.grant_id),
            provenance: None,
            admission: None,
            blobs: vec![blob_id],
        };
        let payload = Payload {
            sender: Sender::Key {
                pubkey: bob.device_sign_pub(),
                display: None,
            },
            subject: "Invoice sync".to_owned(),
            text: "hello via sync".to_owned(),
            html_sanitized: None,
            attachments: vec![selo_core::AttachmentRef {
                blob_id,
                filename: "note.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                size: b"sync-attachment".len() as u64,
                key: [4u8; 32],
                nonce: [5u8; 24],
            }],
            thread_id: None,
            reply_to: None,
            created_at: now,
            legacy: None,
        };
        bob.seal_message(
            &mut header,
            &payload,
            &alice.device_id,
            &alice.device_enc_pub(),
            [7u8; 32],
            [8u8; 24],
        )
        .unwrap()
    };

    let space = client
        .submit_message(&bob.device_signing_key(), &seal(&bob, [1u8; 16]))
        .await
        .unwrap();
    assert_eq!(space, "documents");

    // Alice fetches her inbox (signed by her alias key), opens, downloads.
    let derived = alice.derive_alias(&alias_id).unwrap();
    let alias_key = alias_signing_key(&derived);
    let page = client
        .fetch_inbox(&alias_key, &alias_id, 0, 10)
        .await
        .unwrap();
    assert_eq!(page.envelopes.len(), 1);
    let payload = alice.open_message(&page.envelopes[0]).unwrap();
    assert_eq!(payload.subject, "Invoice sync");
    let att = &payload.attachments[0];
    let downloaded = client.download_blob(&alias_key, &blob_id).await.unwrap();
    assert_eq!(
        decrypt_blob(&blob_id, &downloaded, &att.key, &att.nonce).unwrap(),
        b"sync-attachment"
    );

    // Revoke, then Bob's next delivery is rejected with the typed code.
    let revocation = alice
        .issue_revocation(&alias_id, grant.grant_id, now + 10, Some("test".to_owned()))
        .unwrap();
    client
        .revoke_grant(&alice, &alias_id, &revocation)
        .await
        .unwrap();
    let err = client
        .submit_message(&bob.device_signing_key(), &seal(&bob, [2u8; 16]))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("grant_revoked"),
        "expected grant_revoked, got {err}"
    );

    // Only the alias owner may delete it; afterwards the policy is gone
    // and the same alias can be registered again from scratch.
    let wrong = client.delete_alias(&bob, &alias_id).await.unwrap_err();
    assert!(
        wrong.to_string().contains("authentication_failed"),
        "expected authentication_failed, got {wrong}"
    );
    client.delete_alias(&alice, &alias_id).await.unwrap();
    assert!(client.fetch_policy(&alias_id).await.is_err());
    client.register_alias(&alice, &policy).await.unwrap();
    client.fetch_policy(&alias_id).await.unwrap();

    server.abort();
}
