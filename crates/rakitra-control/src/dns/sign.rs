// SPDX-License-Identifier: AGPL-3.0-only
//! Signatures that some providers want instead of a token.

use jiff::Timestamp;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use sha2::{Digest, Sha256};

use super::Outcome;
use super::wire::Headers;
use crate::manager::Refusal;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hmac(key: &[u8], text: &str) -> Outcome<Vec<u8>> {
    let sign = || {
        let key = PKey::hmac(key)?;
        Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(text.as_bytes())
    };
    sign().map_err(|error| Refusal::Unavailable(format!("the request cannot be signed: {error}")))
}

fn chained(key: &[u8], parts: &[&str]) -> Outcome<Vec<u8>> {
    let mut key = key.to_vec();
    for part in parts {
        key = hmac(&key, part)?;
    }
    Ok(key)
}

fn time(now: i64, format: &str) -> String {
    let now = Timestamp::from_second(now).unwrap_or_default();
    now.strftime(format).to_string()
}

pub(super) struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    /// Escaped and in the order of the alphabet.
    pub query: &'a str,
    pub body: &'a [u8],
    pub now: i64,
}

/// Signature version 4 of AWS.
pub(super) fn aws(request: &Request<'_>, id: &str, secret: &str) -> Outcome<Headers<'static>> {
    let Request {
        method, host, path, ..
    } = request;
    let stamp = time(request.now, "%Y%m%dT%H%M%SZ");
    let day = &stamp[..8];
    let whole = format!(
        "{method}\n{path}\n{}\nhost:{host}\nx-amz-date:{stamp}\n\nhost;x-amz-date\n{}",
        request.query,
        sha256(request.body)
    );
    let scope = format!("{day}/us-east-1/route53/aws4_request");
    let text = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha256(whole.as_bytes())
    );
    let key = format!("AWS4{secret}");
    let key = chained(
        key.as_bytes(),
        &[day, "us-east-1", "route53", "aws4_request"],
    )?;
    let signature = hex(&hmac(&key, &text)?);
    Ok(vec![
        ("x-amz-date", stamp),
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders=host;x-amz-date, \
                 Signature={signature}"
            ),
        ),
    ])
}

/// TC3-HMAC-SHA256 of Tencent Cloud.
pub(super) fn tencent(
    request: &Request<'_>,
    action: &str,
    version: &str,
    id: &str,
    secret: &str,
) -> Outcome<Headers<'static>> {
    let whole = format!(
        "POST\n/\n\ncontent-type:application/json\nhost:{}\n\ncontent-type;host\n{}",
        request.host,
        sha256(request.body)
    );
    let day = time(request.now, "%Y-%m-%d");
    let scope = format!("{day}/dnspod/tc3_request");
    let text = format!(
        "TC3-HMAC-SHA256\n{}\n{scope}\n{}",
        request.now,
        sha256(whole.as_bytes())
    );
    let key = format!("TC3{secret}");
    let key = chained(key.as_bytes(), &[&day, "dnspod", "tc3_request"])?;
    let signature = hex(&hmac(&key, &text)?);
    Ok(vec![
        ("content-type", "application/json".into()),
        ("x-tc-action", action.into()),
        ("x-tc-version", version.into()),
        ("x-tc-timestamp", request.now.to_string()),
        ("x-tc-language", "en-US".into()),
        (
            "authorization",
            format!(
                "TC3-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders=content-type;host, \
                 Signature={signature}"
            ),
        ),
    ])
}

/// ACS3-HMAC-SHA256 of Alibaba Cloud. `nonce` may never be used twice.
pub(super) fn alibaba(
    request: &Request<'_>,
    action: &str,
    version: &str,
    nonce: &str,
    id: &str,
    secret: &str,
) -> Outcome<Headers<'static>> {
    let hash = sha256(request.body);
    let date = time(request.now, "%Y-%m-%dT%H:%M:%SZ");
    let signed = [
        ("host", request.host.to_owned()),
        ("x-acs-action", action.into()),
        ("x-acs-content-sha256", hash.clone()),
        ("x-acs-date", date),
        ("x-acs-signature-nonce", nonce.into()),
        ("x-acs-version", version.into()),
    ];
    let names = signed.each_ref().map(|(name, _)| *name).join(";");
    let lines: String = (signed.iter())
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let whole = format!(
        "{}\n{}\n{}\n{lines}\n{names}\n{hash}",
        request.method, request.path, request.query
    );
    let text = format!("ACS3-HMAC-SHA256\n{}", sha256(whole.as_bytes()));
    let signature = hex(&hmac(secret.as_bytes(), &text)?);
    // The connection sets the host itself.
    let mut headers: Headers<'static> = signed.into_iter().skip(1).collect();
    headers.push((
        "authorization",
        format!("ACS3-HMAC-SHA256 Credential={id},SignedHeaders={names},Signature={signature}"),
    ));
    Ok(headers)
}

/// The signature of OVHcloud, over the whole address.
pub(super) fn ovh(
    secret: &str,
    consumer: &str,
    method: &str,
    url: &str,
    body: &str,
    now: i64,
) -> Outcome<String> {
    let text = format!("{secret}+{consumer}+{method}+{url}+{body}+{now}");
    let hash = openssl::hash::hash(MessageDigest::sha1(), text.as_bytes());
    let hash = hash
        .map_err(|error| Refusal::Unavailable(format!("the request cannot be signed: {error}")))?;
    Ok(format!("$1${}", hex(&hash)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example in the documentation of Alibaba Cloud.
    #[test]
    fn signs_like_the_example_of_alibaba() {
        let request = Request {
            method: "POST",
            host: "ecs.cn-shanghai.aliyuncs.com",
            path: "/",
            query: "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai",
            body: b"",
            now: 1_698_315_752,
        };
        let headers = alibaba(
            &request,
            "RunInstances",
            "2014-05-26",
            "3156853299f313e23d1673dc12e1703d",
            "YourAccessKeyId",
            "YourAccessKeySecret",
        );
        let headers = headers.unwrap();
        let (_, last) = headers.last().unwrap();
        assert!(
            last.ends_with(
                "Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
            ),
            "{last}"
        );
    }

    #[test]
    fn signs_like_openssl_does() {
        // printf 's+c+GET+https://a/b++1' | openssl sha1
        let signed = ovh("s", "c", "GET", "https://a/b", "", 1).unwrap();
        assert_eq!(signed, "$1$82859e9880039aa154500f4e3d4fd7b9feb906a1");
        // The key of the example in the documentation of AWS.
        let key = chained(
            b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            &["20120215", "us-east-1", "iam", "aws4_request"],
        );
        assert_eq!(
            hex(&key.unwrap()),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
    }

    /// Compared with a second implementation, written in Python from the documentation.
    #[test]
    fn signs_like_another_implementation() {
        let signature = |headers: Outcome<Headers<'static>>| {
            let headers = headers.unwrap();
            let (_, all) = headers.last().unwrap();
            all.split_once("Signature=").unwrap().1.to_owned()
        };
        let mut request = Request {
            method: "POST",
            host: "dnspod.tencentcloudapi.com",
            path: "/",
            query: "",
            body: br#"{"Limit":1}"#,
            now: 1_551_113_065,
        };
        assert_eq!(
            signature(tencent(
                &request,
                "DescribeDomainList",
                "2021-03-23",
                "id",
                "key"
            )),
            "a20d4c4ccaeec2981e29db3f9bb177d29ba955907136370850bb2dc8eafc90a7"
        );
        request.method = "GET";
        request.host = "route53.amazonaws.com";
        request.path = "/2013-04-01/hostedzone";
        request.query = "maxitems=100";
        request.body = b"";
        assert_eq!(
            signature(aws(&request, "id", "key")),
            "204074d9b6fc47c6949a0ed087472e2064f06e8c03086d42d14af3adc3c19cbc"
        );
    }
}
