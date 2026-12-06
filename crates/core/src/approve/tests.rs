use super::*;

fn request() -> (SignedRequest, DeviceSecret, v2::KemSecret) {
    let signer = DeviceSecret::from_bytes(&[1; 32]);
    let kem = v2::KemSecret::from_bytes(&[2; 32]);
    let req = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id(1_000_000).unwrap(),
        vault_hint: Some(VaultId::from_bytes([3; 32])),
        specs: vec![AskTargetSpec::Fuzzy {
            query: "example prod".into(),
            destination_host: "api.example.com".into(),
            kind_hint: None,
            field_hint: None,
        }],
        destination: "https://api.example.com".into(),
        carried: "Authorization".into(),
        command: "curl".into(),
        caller: "agent".into(),
        purpose: "deploy".into(),
        origin_device: signer.device_id(),
        req_kem_pk: *kem.public_key().as_bytes(),
        issued_unix: 1000,
        expires_unix: 1090,
    };
    (req.sign(&signer).unwrap(), signer, kem)
}

#[test]
fn signatures_bind_every_request_field_and_enforce_time_bounds() {
    let (signed, _, _) = request();
    let bytes = signed.encode().unwrap();
    assert_eq!(
        SignedRequest::decode(&bytes, 1001).unwrap().request,
        signed.request
    );
    let original_hash = signed.request.request_hash();
    let original = serde_json::to_value(&signed.request).unwrap();
    for field in original.as_object().unwrap().keys() {
        let mut value = original.clone();
        let slot = &mut value[field];
        match slot {
            serde_json::Value::String(v) => {
                // Flip a valid hex/ascii char without breaking length when fixed-hex.
                if v.len() == 32 || v.len() == 64 {
                    let first = if v.starts_with('0') { "1" } else { "0" };
                    v.replace_range(..1, first);
                } else {
                    v.push('x');
                }
            }
            serde_json::Value::Number(v) => *v = serde_json::Number::from(v.as_u64().unwrap() + 1),
            serde_json::Value::Array(v) => {
                v.reverse();
                if v.len() == 1 {
                    v.clear();
                }
            }
            _ => *slot = serde_json::Value::Null,
        }
        if value == original {
            continue;
        }
        if let Ok(request) = serde_json::from_value::<ApprovalRequest>(value) {
            assert_ne!(request.request_hash(), original_hash, "{field}");
            assert!(
                SignedRequest {
                    request,
                    signature: signed.signature
                }
                .verify(1001)
                .is_err(),
                "{field}"
            );
        }
    }
    // Small NTP drift within MAX_CLOCK_SKEW_SECS is tolerated; far-past and expired fail.
    assert!(signed.verify(999).is_ok());
    assert!(signed.verify(1000 - MAX_CLOCK_SKEW_SECS - 1).is_err());
    assert!(signed.verify(1090).is_err());
}

#[test]
fn sealed_decisions_are_bound_redacted_and_indistinguishable_in_size() {
    let (signed, origin, kem) = request();
    let request = &signed.request;
    let approver = DeviceSecret::from_bytes(&[4; 32]);
    let allow = DecisionPayload::Allow {
        lease: true,
        grants: vec![ApprovedGrant {
            vault: request.vault_hint.unwrap(),
            item: ItemId::from_bytes([5; 16]),
            field: "password".into(),
            title: "Example Prod".into(),
            secret: Zeroizing::new("sk-super-secret-value-999".into()),
        }],
    };
    let debug = format!("{allow:?}");
    assert!(!debug.contains("sk-super-secret-value-999"));
    assert!(!debug.contains("Example Prod"));

    let yes = SignedResponse::seal(request, &allow, &approver, 1001).unwrap();
    let no = SignedResponse::seal(request, &DecisionPayload::Deny, &approver, 1001).unwrap();
    assert_eq!(
        yes.response.sealed_decision.len(),
        no.response.sealed_decision.len()
    );
    assert_eq!(yes.response.sealed_decision.len(), SEALED_DECISION_BYTES);
    assert_eq!(yes.encode().unwrap().len(), no.encode().unwrap().len());

    assert!(matches!(
        yes.open(request, &kem, 1002).unwrap(),
        DecisionPayload::Allow { lease: true, .. }
    ));
    assert!(matches!(
        no.open(request, &kem, 1002).unwrap(),
        DecisionPayload::Deny
    ));
    // Wrong recipient KEM secret fails.
    assert!(
        yes.open(request, &v2::KemSecret::from_bytes(&[8; 32]), 1002)
            .is_err()
    );
    // Expired request fails.
    assert!(yes.open(request, &kem, 1090).is_err());
    // Self-approval fails on both seal and verify.
    assert!(matches!(
        SignedResponse::seal(request, &allow, &origin, 1001),
        Err(ApprovalError::SelfApproval)
    ));

    let mut tampered = yes.clone();
    tampered.response.sealed_decision[200] ^= 1;
    assert!(tampered.verify(request, 1002).is_err());

    // Even a valid signature from a different approver cannot rebind the AEAD AAD.
    tampered = yes.clone();
    let other = DeviceSecret::from_bytes(&[9; 32]);
    tampered.response.approver_device = other.device_id();
    tampered.signature = v2::sign(
        &other,
        &message(
            RESPONSE_TAG,
            &serde_json::to_vec(&tampered.response).unwrap(),
        ),
    );
    assert!(tampered.open(request, &kem, 1002).is_err());
}

#[test]
fn withdraw_is_bound_to_request_and_origin() {
    let (signed, origin, _) = request();
    let other = DeviceSecret::from_bytes(&[7; 32]);
    assert!(SignedWithdraw::sign(&signed.request, WithdrawReason::Settled, &other).is_err());
    let mut withdraw =
        SignedWithdraw::sign(&signed.request, WithdrawReason::Settled, &origin).unwrap();
    withdraw.verify(&signed.request).unwrap();
    withdraw.withdraw.reason = WithdrawReason::Cancelled;
    assert!(withdraw.verify(&signed.request).is_err());
}

#[test]
fn strips_controls_bidi_and_caps_text() {
    assert_eq!(
        sanitize_untrusted_text(
            "a\n\t\u{202a}\u{202e}b\u{2066}\u{2069}c\u{200e}\u{200f}d",
            3
        ),
        "abc"
    );
    let (mut signed, _, _) = request();
    signed.request.expires_unix = 1301;
    assert!(signed.request.validate().is_err());
    signed.request.expires_unix = 1000;
    assert!(signed.request.validate().is_err());
}

#[test]
fn ranks_domain_before_kind_before_text_and_excludes_unrelated_items() {
    let (signed, _, _) = request();
    let candidate = |id, title: &str, kind: &str, url: &str| CandidateSummary {
        vault: signed.request.vault_hint.unwrap(),
        item: ItemId::from_bytes([id; 16]),
        title: title.into(),
        kind: kind.into(),
        urls: vec![url.into()],
        tags: vec![],
        username: "".into(),
        field_names: vec!["password".into()],
    };
    let secret_text = candidate(1, "example prod", "secret", "https://evil.com");
    let domain_note = candidate(2, "other", "note", "https://example.com");
    let note_text = candidate(3, "example prod", "note", "https://example.com.evil.com");
    let domain_api = candidate(4, "other", "api", "https://sub.example.com/v1");
    let unrelated_login = candidate(5, "netflix", "login", "https://netflix.com");

    let spec = &signed.request.specs[0];
    let items = [
        secret_text.clone(),
        domain_note.clone(),
        note_text.clone(),
        domain_api.clone(),
        unrelated_login.clone(),
    ];
    let mut rev = items.clone();
    rev.reverse();

    let forward = rank_candidates(spec, &items, 5);
    let reverse = rank_candidates(spec, &rev, 5);
    assert_eq!(forward, reverse);
    assert_eq!(forward.len(), 4, "unrelated login excluded");
    assert_eq!(forward[0].candidate.item, ItemId::from_bytes([4; 16])); // domain + api
    assert_eq!(forward[1].candidate.item, ItemId::from_bytes([2; 16])); // domain + note
    assert_eq!(forward[2].candidate.item, ItemId::from_bytes([1; 16])); // text + secret
    assert_eq!(forward[3].candidate.item, ItemId::from_bytes([3; 16])); // text + note
}

#[test]
fn strips_all_unicode_cf_cc_and_line_separators_on_char_boundaries() {
    let tricky = concat!(
        "A",
        "\u{00AD}\u{0600}\u{0605}\u{061C}\u{06DD}\u{070F}",
        "\u{0890}\u{0891}\u{08E2}\u{180E}",
        "\u{200B}\u{200F}\u{2028}\u{2029}\u{202E}\u{2060}\u{206F}",
        "\u{FEFF}\u{FFF9}\u{FFFB}",
        "\u{110BD}\u{110CD}\u{13430}\u{1343F}",
        "\u{1BCA0}\u{1BCA3}\u{1D173}\u{1D17A}",
        "\u{E0001}\u{E0020}\u{E007F}",
        "🦀B"
    );
    assert_eq!(sanitize_untrusted_text(tricky, 10), "A🦀B");
    assert_eq!(sanitize_untrusted_text(tricky, 2), "A🦀");
}

#[test]
fn destination_parsing_rejects_userinfo_prose_and_scheme_confusion() {
    let ok = parse_destination("https://API.OpenAI.com/v1/").unwrap();
    assert_eq!(ok.host, "api.openai.com");
    assert_eq!(ok.authority, "api.openai.com");
    assert_eq!(ok.canonical, "api.openai.com/v1");
    assert_eq!(
        display_destination_host("https://api.openai.com/v1").as_deref(),
        Some("api.openai.com")
    );

    let local = parse_destination("http://127.0.0.1:8080/v1").unwrap();
    assert_eq!(local.host, "127.0.0.1");
    assert_eq!(local.authority, "127.0.0.1:8080");
    assert_eq!(local.canonical, "127.0.0.1:8080/v1");

    let ipv6 = parse_destination("[::1]:9000/api").unwrap();
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.authority, "[::1]:9000");

    let multi = parse_destinations("api.openai.com/v1, s3.us-east-1.amazonaws.com/bucket").unwrap();
    assert_eq!(multi.len(), 2);
    assert_eq!(
        display_destination_host("api.openai.com/v1, s3.us-east-1.amazonaws.com/bucket").as_deref(),
        Some("api.openai.com (+1)")
    );

    for bad in [
        "",
        "https://",
        "https:",
        "local broker",
        "command",
        "intranet",
        "ftp://api.openai.com/v1",
        "https://user:pass@api.openai.com/v1",
        "evil.com@api.openai.com/v1",
        "https://api.openai.com/v1?leak=1",
        "https://api.openai.com/v1#frag",
        "api.openai.com/v1/../admin",
        "https://api.openai.com/v1/.%2e/admin",
        "https://api.openai.com/v1/%2e./admin",
        "https://api.openai.com/v1/.%2E/admin",
        "https://api.openai.com/v1/%2E./admin",
        "https://api.openai.com/v1/%2e%2e/admin",
        "https://api.openai.com/v1/%2fadmin",
        "https://api.openai.com/v1/%5cadmin",
        "https://api.openai.com/v1/%00admin",
        "api.openai.com:notaport/v1",
        "api.openai.com:0/v1",
    ] {
        assert!(parse_destination(bad).is_err(), "accepted {bad:?}");
    }

    let (mut signed, _, _) = request();
    signed.request.specs = vec![AskTargetSpec::Fuzzy {
        query: "prod".into(),
        destination_host: "evil.example.com".into(),
        kind_hint: None,
        field_hint: None,
    }];
    assert!(signed.request.validate().is_err());
}

#[test]
fn truncate_utf8_cuts_on_char_boundaries() {
    let crabs = "🦀".repeat(70);
    let cut = truncate_utf8(&crabs, MAX_CALLER_BYTES);
    assert_eq!(cut.len(), 256);
    assert_eq!(cut.chars().count(), 64);
    assert_eq!(truncate_utf8("é", 1), "");
    assert_eq!(truncate_utf8("abc", 8), "abc");
    assert!(valid_text(cut, MAX_CALLER_BYTES, false));
    assert!(!valid_text(&crabs, MAX_CALLER_BYTES, false));
}
