#[cfg(test)]
mod tests {
    use crate::generate_keypair;
    use crate::*;
    use pubky::Keypair;
    use std::string::ToString;
    use tokio;

    const HOMESERVER: &str = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
    const CLIENT_ID: &str = "pubky-core-ffi.test";

    fn get_test_setup() -> (Keypair, String, String) {
        let keypair = generate_keypair();
        let secret_key = hex::encode(keypair.secret_key());
        let homeserver = HOMESERVER.to_string();
        (keypair, secret_key, homeserver)
    }

    fn signup_token() -> Option<String> {
        std::env::var("PUBKY_TEST_SIGNUP_TOKEN")
            .ok()
            .filter(|token| !token.is_empty())
    }

    fn sign_up_for_test(secret_key: String, homeserver: String) -> Option<Vec<String>> {
        let token = signup_token();
        let result = sign_up(secret_key, homeserver, token, CLIENT_ID.to_string());
        if result[0] == "true" && result[1].contains("Token required") {
            eprintln!(
                "Skipping signup-dependent test: homeserver requires PUBKY_TEST_SIGNUP_TOKEN"
            );
            return None;
        }

        assert_eq!(result[0], "false", "Sign up result: {:?}", result);
        Some(result)
    }

    // Test keypair generation
    #[test]
    fn test_put_and_get_and_list() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        let public_key = keypair.public_key().z32();
        let url = format!("pubky://{}/pub/test.com/testfile", public_key);
        let content = "test content".to_string();

        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let folder = format!("pubky://{}/pub/test.com/", public_key);

        let put_result = put(
            url.clone(),
            content.clone(),
            secret_key.clone(),
            CLIENT_ID.to_string(),
        );
        assert_eq!(put_result[0], "false");

        // Add a small delay to ensure the put operation completes
        std::thread::sleep(std::time::Duration::from_secs(1));

        let get_result = get(url);
        assert_eq!(get_result[0], "false");
        assert_eq!(get_result[1], content);

        let list_result = list(folder);
        println!("List result: {:?}", list_result);
        assert_eq!(list_result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&list_result[1]).unwrap();
        assert!(json.is_array());

        if let Some(url_str) = json
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
        {
            assert!(url_str.contains(&public_key));
        } else {
            panic!("Expected array with URL string");
        }
    }

    // Guard the bare-z32 public key output contract (see README "String
    // Contracts"). pubky 0.16.x renders PublicKey::to_string() as
    // "pubky<z32>" (57 chars); FFI outputs must stay bare z32 (52 chars) or
    // downstream pubky:// URL building breaks. We assert on length rather
    // than a "pubky" prefix because all five prefix letters are in the
    // z-base32 alphabet, so a bare key can legitimately start with "pubky".
    #[test]
    fn test_public_key_outputs_are_bare_z32() {
        let assert_bare_z32 = |json: &serde_json::Value| {
            let pk = json["public_key"].as_str().expect("public_key missing");
            assert_eq!(
                pk.len(),
                52,
                "public_key must be bare z-base32 (52 chars), got {} chars: {}",
                pk.len(),
                pk
            );
            let uri = json["uri"].as_str().expect("uri missing");
            assert!(uri.starts_with("pk:"), "uri must use pk: form, got {}", uri);
        };

        let result = generate_secret_key();
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let secret_key = json["secret_key"].as_str().unwrap().to_string();
        let result = get_public_key_from_secret_key(secret_key);
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let result = generate_mnemonic_phrase_and_keypair();
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let result = mnemonic_phrase_to_keypair(json["mnemonic"].as_str().unwrap().to_string());
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);
    }

    // Test generate secret key
    #[tokio::test]
    async fn test_generate_secret_key() {
        let result = generate_secret_key();
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();

        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());
    }

    // Test get public key from secret key
    #[tokio::test]
    async fn test_get_public_key_from_secret_key() {
        let (_, secret_key, _) = get_test_setup();

        let result = get_public_key_from_secret_key(secret_key);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Test with invalid secret key
        let result = get_public_key_from_secret_key("invalid_key".to_string());
        assert_eq!(result[0], "true");
    }

    // Test recovery file creation and decryption
    #[tokio::test]
    async fn test_create_and_decrypt_recovery_file() {
        let (_, secret_key, _) = get_test_setup();
        let passphrase = "test_passphrase".to_string();

        // Create recovery file
        let create_result = create_recovery_file(secret_key.clone(), passphrase.clone());
        assert_eq!(create_result[0], "false");

        // Test recovery file decryption
        let recovery_file = create_result[1].clone();
        let decrypt_result = decrypt_recovery_file(recovery_file, passphrase);
        assert_eq!(decrypt_result[0], "false");
        assert_eq!(decrypt_result[1], secret_key);
    }

    // Test HTTPS publishing functionality
    #[test]
    fn test_publish_https() {
        let (_, secret_key, _) = get_test_setup();
        let record_name = "test.domain".to_string();
        let target = "target.domain".to_string();

        let result = publish_https(record_name, target, secret_key);
        assert_eq!(result[0], "false");
    }

    // Test resolve HTTPS functionality
    #[test]
    fn test_resolve_https() {
        let (keypair, _, _) = get_test_setup();
        let public_key = keypair.public_key().z32();

        let result = resolve_https(public_key);
        // Note: result[0] is "true" (error) if no HTTPS records exist
        assert!(result[0] == "false" || result[0] == "true");
    }

    // Test sign in functionality
    #[test]
    fn test_sign_in_and_out() {
        let (_, secret_key, homeserver) = get_test_setup();

        // First sign up
        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        // Test sign in
        let sign_in_result = sign_in(secret_key.clone(), CLIENT_ID.to_string());
        assert_eq!(sign_in_result[0], "false");
        let session: serde_json::Value = serde_json::from_str(&sign_in_result[1]).unwrap();
        let grant_secret = session["grant_secret"]
            .as_str()
            .expect("grant_secret missing")
            .to_string();
        assert_eq!(
            session["client_id"].as_str().expect("client_id missing"),
            CLIENT_ID
        );
        assert!(session["homeserver"].as_str().is_some());
        assert!(session["grant_id"].as_str().is_some());
        assert!(session["token_expires_at"].as_u64().is_some());
        assert!(session["grant_expires_at"].as_u64().is_some());
        assert!(session["created_at"].as_u64().is_some());

        // Test sign out
        let sign_out_result = sign_out(grant_secret);
        assert_eq!(sign_out_result[0], "false");
    }

    // Test delete functionality
    #[test]
    fn test_delete() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        // First sign up
        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let public_key = keypair.public_key().z32();
        let url = format!("pubky://{}/pub/test.com/testfile", public_key);
        let content = "test content".to_string();

        // Put some content first
        let put_result = put(
            url.clone(),
            content,
            secret_key.clone(),
            CLIENT_ID.to_string(),
        );
        println!("Put result: {:?}", put_result);
        assert_eq!(put_result[0], "false");

        std::thread::sleep(std::time::Duration::from_secs(2));

        // Test delete
        let delete_result = delete_file(url.clone(), secret_key.clone(), CLIENT_ID.to_string());
        println!("Delete result: {:?}", delete_result);
        assert_eq!(delete_result[0], "false");
        assert_eq!(delete_result[1], "Deleted successfully");

        std::thread::sleep(std::time::Duration::from_secs(2));

        // The deleted file is no longer found.
        let get_result = get(url.clone());
        println!("Get result after delete: {:?}", get_result);
        assert_eq!(get_result[0], "true", "{url} still exists: {get_result:?}");
        assert!(get_result[1].contains("404"), "{}", get_result[1]);
    }

    // Test network switching
    #[test]
    fn test_switch_network() {
        // Test switching to testnet
        let testnet_result = switch_network(true);
        println!("Testnet result: {:?}", testnet_result);
        assert_eq!(testnet_result[0], "false");
        assert_eq!(testnet_result[1], "Switched to testnet network");

        // Add a small delay to ensure the put operation completes
        std::thread::sleep(std::time::Duration::from_secs(1));

        // Test switching back to default
        let default_result = switch_network(false);
        println!("Default network result: {:?}", default_result);
        assert_eq!(default_result[0], "false");
        assert_eq!(default_result[1], "Switched to default network");
    }

    // Test auth URL parsing (legacy format, no intent host)
    #[test]
    fn test_parse_auth_url() {
        let test_url = "pubkyauth:///?caps=/pub/pubky.app/:rw,/pub/foo.bar/file:r&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=http://167.86.102.121:4173/";
        let result = parse_auth_url(test_url.to_string());
        println!("test_parse_auth_url Result: {:?}", result);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json.is_object());
        assert_eq!(json["kind"], "signin");
        assert!(json.get("homeserver").is_none());
        assert!(json.get("signup_token").is_none());
    }

    // Test auth URL parsing (pubky 0.9.1 signin format with intent host)
    #[test]
    fn test_parse_auth_url_signin_host() {
        let test_url = "pubkyauth://signin?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin");
        assert!(json.get("homeserver").is_none());
    }

    // Test auth URL parsing (pubky 0.16 Grant signin format)
    #[test]
    fn test_parse_auth_url_signin_grant_host() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let test_url = format!("pubkyauth://signin_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&cid=pubky-ring&cpk={client_pubky}");
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin_grant");
        assert_eq!(json["client_id"], "pubky-ring");
        assert_eq!(json["client_public_key"], client_pubky);
        assert!(json.get("homeserver").is_none());
        assert_eq!(json["approval_format"], "bare_grant");
        assert!(json.get("expected_signer").is_none());

        let signer = generate_keypair().public_key().z32();
        let bound_url = format!("{test_url}&spk={signer}");
        for result in [
            parse_auth_url(bound_url.clone()),
            parse_deep_link(bound_url),
        ] {
            assert_eq!(result[0], "false", "{}", result[1]);
            let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
            assert_eq!(json["expected_signer"], signer);
        }
    }

    #[test]
    fn test_parse_auth_url_signed_approval_grant() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let ephemeral_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let test_url = format!(
            "pubkyauth://signin_grant?caps=%2Fpriv%2Fexample%2F%3Are&relay=https%3A%2F%2Fhttprelay.pubky.app%2Finbox&cid=example.app&cpk={client_pubky}&af=v1&epk={ephemeral_public_key}"
        );
        let result = parse_auth_url(test_url);
        assert_eq!(result[0], "false", "unexpected error: {}", result[1]);

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin_grant");
        assert_eq!(json["approval_format"], "signed_approval_v1");
        assert_eq!(json["ephemeral_public_key"], ephemeral_public_key);
        assert!(json.get("secret").is_none());
        assert_eq!(json["capabilities"][0]["permission"], "re");
    }

    // Test auth URL parsing (pubky 0.9.1 signup format with hs/st params)
    #[test]
    fn test_parse_auth_url_signup() {
        let test_url = "pubkyauth://signup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");

        // Signup token is optional
        let no_token_url = "pubkyauth://signup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let result = parse_auth_url(no_token_url.to_string());
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup");
        assert!(json.get("signup_token").is_none());
    }

    // Test auth URL parsing (pubky 0.16 Grant signup format with hs/st params)
    #[test]
    fn test_parse_auth_url_signup_grant() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let test_url = format!("pubkyauth://signup_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234&cid=pubky-ring&cpk={client_pubky}");
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup_grant");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");
        assert_eq!(json["client_id"], "pubky-ring");
        assert_eq!(json["client_public_key"], client_pubky);
    }

    #[test]
    fn test_parse_auth_url_signin_grant_requires_client_pubky() {
        let test_url = "pubkyauth://signin_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&cid=pubky-ring";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "true");
        assert!(result[1].contains("cpk"), "unexpected error: {}", result[1]);
    }

    const PARENT_CLIENT_ID: &str = "pubky-accounts";
    /// Any valid public key works as the holder's proof-of-possession key.
    const PARENT_CLIENT_KEY: &str = HOMESERVER;
    const PARENT_EPK: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

    fn parent_grant_url(caps: &str, client_id: &str, extra: &str) -> String {
        format!(
            "pubkyauth://parent_grant?caps={caps}&relay=http://127.0.0.1:9/inbox&cid={client_id}&cpk={PARENT_CLIENT_KEY}&epk={PARENT_EPK}{extra}"
        )
    }

    #[test]
    fn test_parse_parent_grant() {
        let url = parent_grant_url(
            "/pub/:rwe,/priv/:rwe",
            PARENT_CLIENT_ID,
            "&x-source=Accounts&x-success=https%3A%2F%2Faccounts.example%2Fdone",
        );
        let parsed = [parse_auth_url(url.clone()), parse_deep_link(url)].map(|result| {
            assert_eq!(result[0], "false", "unexpected error: {}", result[1]);
            serde_json::from_str::<serde_json::Value>(&result[1]).unwrap()
        });

        for json in &parsed {
            assert_eq!(json["kind"], "parent_grant");
            assert_eq!(json["relay"], "http://127.0.0.1:9/inbox");
            assert_eq!(json["client_id"], PARENT_CLIENT_ID);
            assert_eq!(json["client_public_key"], PARENT_CLIENT_KEY);
            assert_eq!(json["ephemeral_public_key"], PARENT_EPK);
            assert_eq!(
                json["capabilities"],
                serde_json::json!([
                    { "path": "/pub/", "permission": "rwe" },
                    { "path": "/priv/", "permission": "rwe" },
                ])
            );
            assert_eq!(json["x_source"], "Accounts");
            assert_eq!(json["x_success"], "https://accounts.example/done");
            for absent in [
                "secret",
                "homeserver",
                "signup_token",
                "approval_format",
                "expected_signer",
            ] {
                assert!(json.get(absent).is_none(), "{absent} must be omitted");
            }
        }

        // The deep link's canonical URL parses back to the same request.
        let [_, deep_link] = parsed;
        assert_eq!(deep_link["scheme"], "pubkyauth");
        let reparsed = parse_deep_link(deep_link["url"].as_str().unwrap().to_string());
        assert_eq!(reparsed[0], "false", "unexpected error: {}", reparsed[1]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&reparsed[1]).unwrap(),
            deep_link
        );
    }

    #[test]
    fn test_parse_empty_capabilities_by_intent() {
        let query = "caps=&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=http://127.0.0.1:9/inbox";
        let grant_query = format!("{query}&cid={CLIENT_ID}&cpk={PARENT_CLIENT_KEY}");

        for parse in [parse_auth_url, parse_deep_link] {
            for (kind, query) in [("signin", query), ("signin_grant", grant_query.as_str())] {
                let result = parse(format!("pubkyauth://{kind}?{query}"));
                assert_eq!(result[0], "false", "{kind}: {}", result[1]);
                let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
                assert_eq!(json["kind"], kind);
                assert_eq!(json["capabilities"], serde_json::json!([]), "{kind}");
            }

            let result = parse(parent_grant_url("", PARENT_CLIENT_ID, ""));
            assert_eq!(result[0], "true", "empty parent grant was accepted");
            assert!(
                result[1].contains("at least one capability"),
                "{}",
                result[1]
            );
        }
    }

    #[test]
    fn test_parse_parent_grant_rejects_invalid_requests() {
        let valid_caps = "/pub/:rwe,/priv/:rwe";
        let cases = [
            (
                "caps outside ceiling",
                parent_grant_url("/:rw", PARENT_CLIENT_ID, ""),
            ),
            ("empty client id", parent_grant_url(valid_caps, "", "")),
            (
                "repeated cid",
                parent_grant_url(valid_caps, PARENT_CLIENT_ID, "&cid=https://evil.example/cb"),
            ),
        ];

        for (name, url) in cases {
            for result in [parse_auth_url(url.clone()), parse_deep_link(url.clone())] {
                assert_eq!(result[0], "true", "{name} was accepted: {}", result[1]);
            }
        }
    }

    // Exceeding the request must fail before anything is signed or delivered.
    // The relay is unreachable, so reaching it would produce a transport error.
    #[test]
    fn test_parent_grant_approval_rejects_capabilities_beyond_request() {
        let secret_key = hex::encode(generate_keypair().secret_key());
        let url = parent_grant_url("/pub/app/:rw", PARENT_CLIENT_ID, "");

        for approved in ["/pub/app/:rwe", "/pub/:rw", "/priv/app/:r"] {
            let result =
                auth_with_capabilities(url.clone(), secret_key.clone(), approved.to_string());
            assert_eq!(result[0], "true", "{approved} was approved");
            assert!(
                result[1].contains("approved capabilities exceed the pending request"),
                "{approved}: unexpected error: {}",
                result[1]
            );
        }
    }

    #[test]
    fn test_parent_approvals_reject_empty_and_oversized_capabilities() {
        let secret = hex::encode(generate_keypair().secret_key());
        let oversized = vec!["/pub/app/:r"; 400].join(",");
        let requested = parent_grant_url("/pub/:rw", PARENT_CLIENT_ID, "");
        for (caps, error) in [
            ("", "at least one capability"),
            (oversized.as_str(), "4096 bytes"),
        ] {
            let url = parent_grant_url(caps, PARENT_CLIENT_ID, "");
            for result in [
                auth(url, secret.clone()),
                auth_with_capabilities(requested.clone(), secret.clone(), caps.to_string()),
            ] {
                assert_eq!(result[0], "true");
                assert!(result[1].contains(error), "{}", result[1]);
            }
        }
    }

    #[test]
    fn test_parse_deep_link_direct_signup() {
        let test_url =
            "pubkyauth://direct_signup?hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234";
        let result = parse_deep_link(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["scheme"], "pubkyauth");
        assert_eq!(json["kind"], "direct_signup");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");
        assert!(json.get("relay").is_none());
    }

    #[test]
    fn test_parse_deep_link_secret_export() {
        let test_url =
            "pubkyring://secret_export?secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw";
        let result = parse_deep_link(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["scheme"], "pubkyring");
        assert_eq!(json["kind"], "secret_export");
        assert_eq!(
            json["secret"],
            "U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw"
        );
    }

    // Unknown intents must be rejected, not silently treated as signin
    #[test]
    fn test_parse_auth_url_unknown_intent_rejected() {
        let typo_url = "pubkyauth://sigup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox";
        let result = parse_auth_url(typo_url.to_string());
        assert_eq!(result[0], "true");
        assert!(
            result[1].contains("Invalid intent"),
            "unexpected error: {}",
            result[1]
        );
    }

    #[test]
    fn test_await_grant_auth_approval_requires_a_pending_flow() {
        let grant_result = await_grant_auth_approval();
        assert_eq!(grant_result[0], "true");
        assert_eq!(grant_result[1], "No auth flow in progress");
    }

    #[test]
    fn test_grant_management_rejects_invalid_inputs() {
        assert!(matches!(
            grant_delegation_support("invalid-public-key".into()),
            Err(PubkyCoreError::Validation { .. })
        ));
        let list_result = list_grants("not-a-grant-secret".to_string());
        assert_eq!(list_result[0], "true");
        assert!(
            list_result[1].contains("Failed to import session"),
            "unexpected error: {}",
            list_result[1]
        );

        let revoke_result = revoke_grant(
            "not-a-grant-secret".to_string(),
            "not-a-grant-id-over-22-chars".to_string(),
        );
        assert_eq!(revoke_result[0], "true");
        assert!(
            revoke_result[1].contains("Invalid grant id"),
            "unexpected error: {}",
            revoke_result[1]
        );
    }

    // Test error cases
    #[test]
    fn test_error_cases() {
        // Test invalid secret key
        let sign_in_result = sign_in("invalid_key".to_string(), CLIENT_ID.to_string());
        assert_eq!(sign_in_result[0], "true");

        // Test invalid URL
        let get_result = get("invalid_url".to_string());
        assert_eq!(get_result[0], "true");

        // Test invalid public key for resolve
        let resolve_result = resolve("invalid_public_key".to_string());
        assert_eq!(resolve_result[0], "true");

        // Test empty recovery file creation
        let recovery_result = create_recovery_file("".to_string(), "passphrase".to_string());
        assert_eq!(recovery_result[0], "true");
    }

    #[test]
    fn test_republish_homeserver() {
        let (_, secret_key, homeserver) = get_test_setup();

        // First sign up to ensure the user exists
        if sign_up_for_test(secret_key.clone(), homeserver.clone()).is_none() {
            return;
        }

        // Test republish homeserver
        let republish_result = republish_homeserver(secret_key, homeserver);
        println!("Republish homeserver result: {:?}", republish_result);
        assert_eq!(republish_result[0], "false");
        assert_eq!(republish_result[1], "Homeserver republished successfully");
    }

    // Publishes to the live DHT: custom records and the homeserver record must
    // survive each other's publishing, in both directions.
    #[test]
    fn test_dns_records_and_homeserver_record_coexist() {
        let (keypair, secret_key, homeserver) = get_test_setup();
        let public_key = keypair.public_key().z32();

        // A record added before the key has a homeserver, as Ring allows.
        let changes = r#"{"add":[{"name":"@","type":"A","ttl":300,"value":"192.0.2.1"}]}"#;
        let edited = edit_dns_records(secret_key.clone(), changes.to_string(), None);
        assert_eq!(edited[0], "false", "{:?}", edited);
        let edited: serde_json::Value = serde_json::from_str(&edited[1]).unwrap();
        assert_eq!(edited["other_records"], 0);

        // Publishing the homeserver (what signup does) keeps that record.
        let republished = republish_homeserver(secret_key.clone(), homeserver.clone());
        assert_eq!(republished[0], "false", "{:?}", republished);
        let stored = resolve_dns_records(public_key.clone(), None);
        assert_eq!(stored[0], "false", "{:?}", stored);
        let stored: serde_json::Value = serde_json::from_str(&stored[1]).unwrap();
        assert_eq!(stored["records"][0]["value"], "192.0.2.1");
        assert_eq!(stored["other_records"], 1);
        assert_eq!(
            get_homeserver(public_key.clone()),
            vec!["false".to_string(), homeserver.clone()]
        );

        let republished = republish_homeserver(secret_key.clone(), homeserver.clone());
        assert_eq!(republished[0], "false", "{:?}", republished);
        let resolved = resolve_dns_records(public_key.clone(), None);
        assert_eq!(resolved[0], "false", "{:?}", resolved);
        let resolved: serde_json::Value = serde_json::from_str(&resolved[1]).unwrap();
        assert_eq!(resolved["records"][0]["value"], "192.0.2.1");

        let again = republish_packet(
            public_key.clone(),
            stored["signed_packet"].as_str().map(str::to_string),
        );
        assert_eq!(again[0], "false", "{:?}", again);

        let changes = r#"{"remove":[{"name":"@","type":"A","ttl":300,"value":"192.0.2.1"}]}"#;
        let removed = edit_dns_records(secret_key, changes.to_string(), None);
        assert_eq!(removed[0], "false", "{:?}", removed);
        let removed: serde_json::Value = serde_json::from_str(&removed[1]).unwrap();
        assert_eq!(removed["records"], serde_json::json!([]));
        assert_eq!(
            get_homeserver(public_key),
            vec!["false".to_string(), homeserver]
        );
    }

    // When the key's packet cannot be read, the homeserver publish is refused
    // instead of replacing the packet with one that only holds `_pubky`.
    #[test]
    fn test_republish_homeserver_refuses_when_the_packet_cannot_be_read() {
        let (keypair, secret_key, homeserver) = get_test_setup();
        let public_key = keypair.public_key().z32();
        let changes = r#"{"add":[{"name":"@","type":"A","ttl":300,"value":"192.0.2.2"}]}"#;
        let edited = edit_dns_records(secret_key, changes.to_string(), None);
        assert_eq!(edited[0], "false", "{:?}", edited);
        let before: serde_json::Value = serde_json::from_str(&edited[1]).unwrap();

        // A client whose only route to the network is a relay that refuses connections.
        let mut builder = PubkyHttpClient::builder();
        builder.pkarr(|pkarr| {
            pkarr
                .no_default_network()
                .relays(&["http://127.0.0.1:9"])
                .expect("valid relay URL")
        });
        let unreachable = Pubky::with_client(builder.build().unwrap());
        let homeserver = PublicKey::try_from(homeserver.as_str()).unwrap();
        let result = TOKIO_RUNTIME.block_on(republish_homeserver_with(
            &unreachable,
            keypair,
            &homeserver,
        ));

        let error = result.expect_err("republish must fail when the packet cannot be read");
        assert!(error.starts_with("PKDNS_RESOLVE_FAILED"), "{error}");
        let after = resolve_dns_records(public_key, None);
        assert_eq!(after[0], "false", "{:?}", after);
        let after: serde_json::Value = serde_json::from_str(&after[1]).unwrap();
        assert_eq!(after["timestamp"], before["timestamp"]);
        assert_eq!(after["records"], before["records"]);
        assert_eq!(after["other_records"], 0);
    }

    // Test generate_mnemonic_phrase
    #[test]
    fn test_generate_mnemonic_phrase() {
        let result = generate_mnemonic_phrase();
        assert_eq!(result[0], "false");

        let mnemonic = &result[1];
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12, "Mnemonic should have 12 words");

        // Validate the generated mnemonic
        let validate_result = validate_mnemonic_phrase(mnemonic.clone());
        assert_eq!(validate_result[0], "false");
        assert_eq!(validate_result[1], "true");
    }

    // Test mnemonic_phrase_to_keypair
    #[test]
    fn test_mnemonic_phrase_to_keypair() {
        // First generate a valid mnemonic
        let mnemonic_result = generate_mnemonic_phrase();
        assert_eq!(mnemonic_result[0], "false");
        let mnemonic = mnemonic_result[1].clone();

        // Convert to keypair
        let result = mnemonic_phrase_to_keypair(mnemonic);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Test with invalid mnemonic
        let invalid_result = mnemonic_phrase_to_keypair("invalid mnemonic phrase".to_string());
        assert_eq!(invalid_result[0], "true");
    }

    // Test generate_mnemonic_phrase_and_keypair
    #[test]
    fn test_generate_mnemonic_phrase_and_keypair() {
        let result = generate_mnemonic_phrase_and_keypair();
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["mnemonic"].is_string());
        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Verify the mnemonic is valid
        let mnemonic = json["mnemonic"].as_str().unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12, "Mnemonic should have 12 words");

        // Verify we can recreate the same keypair from the mnemonic
        let keypair_result = mnemonic_phrase_to_keypair(mnemonic.to_string());
        assert_eq!(keypair_result[0], "false");
        let keypair_json: serde_json::Value = serde_json::from_str(&keypair_result[1]).unwrap();
        assert_eq!(json["secret_key"], keypair_json["secret_key"]);
        assert_eq!(json["public_key"], keypair_json["public_key"]);
    }

    // Test validate_mnemonic_phrase
    #[test]
    fn test_validate_mnemonic_phrase() {
        // Test with valid mnemonic
        let valid_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = validate_mnemonic_phrase(valid_mnemonic.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "true");

        // Test with invalid mnemonic
        let invalid_mnemonic = "invalid words that are not in the bip39 wordlist";
        let result = validate_mnemonic_phrase(invalid_mnemonic.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "false");

        // Test with wrong number of words
        let wrong_count = "abandon abandon abandon";
        let result = validate_mnemonic_phrase(wrong_count.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "false");
    }

    #[test]
    fn test_auth_with_capabilities_rejects_invalid_capabilities_before_authorizing() {
        let result = auth_with_capabilities(
            "not-a-url".to_string(),
            "not-a-secret-key".to_string(),
            "not-a-capability".to_string(),
        );

        assert_eq!(result[0], "true");
        assert!(result[1].starts_with("Invalid approved capabilities:"));
    }

    // Test mnemonic consistency
    #[test]
    fn test_mnemonic_consistency() {
        // Generate a mnemonic and verify consistent keypair derivation
        let mnemonic_result = generate_mnemonic_phrase();
        assert_eq!(mnemonic_result[0], "false");
        let mnemonic = mnemonic_result[1].clone();

        // Get keypair multiple times and ensure consistency
        let keypair1 = mnemonic_phrase_to_keypair(mnemonic.clone());
        let keypair2 = mnemonic_phrase_to_keypair(mnemonic.clone());
        assert_eq!(keypair1[0], "false");
        assert_eq!(keypair2[0], "false");

        let json1: serde_json::Value = serde_json::from_str(&keypair1[1]).unwrap();
        let json2: serde_json::Value = serde_json::from_str(&keypair2[1]).unwrap();

        // Verify same mnemonic produces same keypair
        assert_eq!(
            json1["secret_key"], json2["secret_key"],
            "Same mnemonic should produce same secret key"
        );
        assert_eq!(
            json1["public_key"], json2["public_key"],
            "Same mnemonic should produce same public key"
        );
        assert_eq!(
            json1["uri"], json2["uri"],
            "Same mnemonic should produce same URI"
        );
    }
}
