use pubky::{
    AuthFlowKind, Capabilities, ClientId, Keypair, Pubky, PubkyGrantAuthFlow, PubkyHttpClient,
    PubkyRedirectAuthFlow,
};
use serde_json::Value;
use std::{env, error::Error, process::Command, time::Duration};

// Both language drivers print the two strings returned by the binding on separate lines.
fn native(args: &[&str]) -> Result<String, String> {
    let mut runner = env::args_os().skip(1);
    let output = Command::new(runner.next().expect("pass a native test driver"))
        .args(runner)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply = String::from_utf8(output.stdout).unwrap();
    let (flag, data) = reply.trim_end().split_once('\n').unwrap();
    match flag {
        "false" => Ok(data.to_owned()),
        "true" => Err(data.to_owned()),
        _ => panic!("unexpected response flag {flag}"),
    }
}

fn assert_revoked(secret: &str) {
    let Err(error) = native(&["revalidate", secret]) else {
        panic!("revoked grant still works");
    };
    assert!(
        error.contains("401") || error.contains("403") || error.contains("no longer valid"),
        "{error}"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let http = PubkyHttpClient::testnet()?;
    let sdk = Pubky::with_client(http.clone());
    let user = Keypair::random();
    let secret = hex::encode(user.secret_key());
    let signer = sdk.signer(user.clone());
    let homeserver = "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo".try_into()?;
    signer.signup(&homeserver, None).await?;
    let root = signer
        .signin_blocking(ClientId::new("grant-test-ring")?)
        .await?;
    let direct = root.as_grant().unwrap();
    let root_id = direct.grant_id().await.to_string();
    let root_secret = direct.export_local_secret().await.unwrap();
    assert_eq!(native(&["support", &user.public_key().z32()])?, "supported");

    // The full request is oversized, but each reviewed subset fits.
    let requested: Capabilities =
        format!("/pub/:rwe,/priv/:rwe{}", ",/pub/app/:r".repeat(400)).parse()?;
    for (approved, key_scopes) in [
        ("/pub/:rw,/priv/:rw", vec![]),
        ("/pub/:rw,/priv/:rwe", vec!["/priv/"]),
    ] {
        let holder = Keypair::random();
        let flow = PubkyGrantAuthFlow::builder(
            &requested,
            AuthFlowKind::signin(),
            ClientId::new("grant-test-accounts")?,
        )
        .parent_grant()
        .client_keypair(holder.clone())
        .client(http.clone())
        .relay("http://127.0.0.1:15412/inbox".parse()?)
        .start()?;
        let url = flow.authorization_url().to_string();
        let parsed: Value = serde_json::from_str(&native(&["parse", &url])?)?;
        assert_eq!(parsed["kind"], "parent_grant");
        assert_eq!(parsed["client_public_key"], holder.public_key().z32());
        assert!(native(&["approve-all", &url, &secret])
            .unwrap_err()
            .contains("4096 bytes"));
        for (caps, error) in [("", "at least one capability"), ("/:rw", "exceed")] {
            assert!(native(&["approve", &url, &secret, caps])
                .unwrap_err()
                .contains(error));
        }
        native(&["approve", &url, &secret, approved])?;
        let parent =
            tokio::time::timeout(Duration::from_secs(15), flow.await_parent_credential()).await??;
        assert_eq!(parent.claims().cnf, holder.public_key());
        assert_eq!(parent.claims().iss, user.public_key());
        assert_eq!(
            parent.claims().caps,
            approved.parse::<Capabilities>()?.as_slice()
        );
        assert_eq!(
            parent
                .encryption_keys()
                .scopes()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            key_scopes
        );
        let parent_id = parent.claims().jti.to_string();

        let mut children = Vec::new();
        for app in ["first", "sibling"] {
            let flow = PubkyRedirectAuthFlow::builder(
                &"/pub/app/:r".parse()?,
                ClientId::new(app)?,
                "https://app.example/callback",
                "https://accounts.example/authorize".parse()?,
            )
            .client(http.clone())
            .start()?;
            let callback = parent.issue_child(flow.request(), None).await?;
            let session = flow.complete(&callback).await?;
            let child = session.as_grant().unwrap();
            children.push((
                child.grant_id().await.to_string(),
                child.export_local_secret().await.unwrap(),
            ));
        }
        let rows: Vec<Value> = serde_json::from_str(&native(&["list", &root_secret])?)?;
        assert!(rows
            .iter()
            .any(|row| row["grant_id"] == root_id && row["kind"] == "direct"));
        assert!(rows
            .iter()
            .any(|row| row["grant_id"] == parent_id && row["kind"] == "parent"));
        for (id, _) in &children {
            assert!(rows.iter().any(|row| row["grant_id"] == *id
                && row["kind"] == "child"
                && row["parent_id"] == parent_id));
        }
        let (child_id, child_secret) = &children[0];
        let (_, sibling_secret) = &children[1];
        assert!(native(&["list", child_secret]).unwrap_err().contains("403"));
        assert!(native(&["revoke", child_secret, &root_id])
            .unwrap_err()
            .contains("403"));
        native(&["revoke", &root_secret, child_id])?;
        assert_revoked(child_secret);
        native(&["revalidate", sibling_secret])?;
        native(&["revoke", &root_secret, &parent_id])?;
        assert_revoked(sibling_secret);
        let remaining: Vec<Value> = serde_json::from_str(&native(&["list", &root_secret])?)?;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["grant_id"], root_id);
    }
    native(&["revoke", &root_secret, &root_id])?;
    assert_revoked(&root_secret);
    Ok(())
}
