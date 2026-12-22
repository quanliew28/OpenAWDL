//! The receiver's consent policy. Production receiving is always interactive:
//! the user sees one `/Ask` and accepts or declines that specific request. The
//! only automatic path is [`Consent::LabAutoAccept`], a lab-only switch that
//! accepts one request whose canonical `/Ask` hash is given up front. It never
//! matches a sender name, a file name or any request text.

use sha2::{Digest, Sha256};

use owly_airdrop::proto::messages::{AskRequest, Offer};

/// What the receiver does when a sender asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
    /// Print the request and wait for the user's `y`.
    Interactive,
    /// Lab only: accept one request whose canonical hash equals this
    /// lowercase 64-hex value.
    LabAutoAccept(String),
}

impl Consent {
    /// Parses `--lab-auto-accept HASH`. The value must be the 64-hex hash of
    /// the canonical `/Ask` (the one printed at the prompt), optionally with a
    /// `sha256:` or `sha256=` prefix. Anything else is refused so a test
    /// switch can never be mistaken for a name match.
    pub fn lab_auto_accept(value: &str) -> Result<Self, String> {
        let hex = value
            .strip_prefix("sha256:")
            .or_else(|| value.strip_prefix("sha256="))
            .unwrap_or(value);
        if !is_sha256(hex) {
            return Err(format!(
                "bad --lab-auto-accept value {value:?}: expected the 64-hex /Ask hash printed at the prompt"
            ));
        }
        Ok(Consent::LabAutoAccept(hex.to_ascii_lowercase()))
    }

    /// Whether this policy accepts `ask` automatically.
    pub fn accepts(&self, ask: &AskRequest) -> bool {
        match self {
            Consent::Interactive => false,
            Consent::LabAutoAccept(hash) => request_sha256(ask).eq_ignore_ascii_case(hash),
        }
    }
}

/// SHA-256 over the full file list and sizes of an `/Ask`, independent of the
/// unauthenticated sender fields (`SenderComputerName`, `SenderRecordData`,
/// `FileIcon`, display text). A test can copy the hash printed at the prompt
/// and pass it to `--lab-auto-accept`; it then authorizes exactly that list.
pub fn request_sha256(ask: &AskRequest) -> String {
    let mut hash = Sha256::new();
    hash.update(b"awdl-airdrop/ask/v1\0");
    match &ask.transfer_id {
        Some(id) => {
            hash.update(b"transfer-id\0");
            put(&mut hash, id.as_bytes());
        }
        None => hash.update(b"transfer-id\0none"),
    }
    match &ask.offer {
        Offer::Files(files) => {
            hash.update(b"files\0");
            hash.update((files.len() as u64).to_be_bytes());
            for file in files {
                put(&mut hash, file.name.as_bytes());
                put(&mut hash, file.file_type.as_bytes());
                put(&mut hash, file.bom_path.as_bytes());
                hash.update([file.is_directory as u8]);
                match file.size {
                    Some(size) => {
                        hash.update([1]);
                        hash.update(size.to_be_bytes());
                    }
                    None => hash.update([0; 9]),
                }
            }
        }
        Offer::Urls(urls) => {
            hash.update(b"urls\0");
            hash.update((urls.len() as u64).to_be_bytes());
            for url in urls {
                put(&mut hash, url.as_bytes());
            }
        }
    }
    format!("{:x}", hash.finalize())
}

fn put(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use owly_airdrop::proto::messages::AskFile;

    fn ask(name: &str, file: &str, size: Option<u64>) -> AskRequest {
        AskRequest {
            transfer_id: Some("request-1".into()),
            transfer_type: Some("files".into()),
            sender_computer_name: name.into(),
            sender_model_name: "Mac".into(),
            sender_id: "001122334455".into(),
            bundle_id: "com.apple.finder".into(),
            sender_record: Some(vec![1, 2, 3]),
            file_icon: Some(vec![4, 5, 6]),
            offer: Offer::Files(vec![AskFile {
                name: file.into(),
                file_type: "public.data".into(),
                size,
                bom_path: format!("./{file}"),
                is_directory: false,
            }]),
            described: format!("sender={name} file={file}"),
        }
    }

    #[test]
    fn the_hash_covers_the_file_list_and_sizes_but_not_sender_fields() {
        let base = ask("Mac", "photo.jpg", Some(3));
        let renamed = ask("Mallory", "photo.jpg", Some(3));
        assert_eq!(
            request_sha256(&base),
            request_sha256(&renamed),
            "an unauthenticated display name changed the hash"
        );
        assert_ne!(
            request_sha256(&base),
            request_sha256(&ask("Mac", "photo.jpg", Some(4)))
        );
        assert_ne!(
            request_sha256(&base),
            request_sha256(&ask("Mac", "other.jpg", Some(3)))
        );
        assert_ne!(
            request_sha256(&base),
            request_sha256(&ask("Mac", "photo.jpg", None))
        );
    }

    #[test]
    fn files_are_length_prefixed() {
        let mut two = ask("Mac", "a", Some(1));
        if let Offer::Files(files) = &mut two.offer {
            files.push(AskFile {
                name: "b".into(),
                file_type: "public.data".into(),
                size: Some(1),
                bom_path: "./b".into(),
                is_directory: false,
            });
        }
        let mut joined = ask("Mac", "ab", Some(1));
        if let Offer::Files(files) = &mut joined.offer {
            files[0].name = "ab".into();
            files[0].bom_path = "./ab".into();
        }
        assert_ne!(request_sha256(&two), request_sha256(&joined));
    }

    #[test]
    fn lab_auto_accept_only_takes_a_request_hash() {
        let request = ask("Mac", "photo.jpg", Some(3));
        let hash = request_sha256(&request);
        let consent = Consent::lab_auto_accept(&hash).unwrap();
        assert!(consent.accepts(&request));
        assert!(Consent::lab_auto_accept(&format!("sha256:{hash}")).is_ok());
        assert!(Consent::lab_auto_accept(&hash.to_uppercase()).is_ok());
        let other =
            Consent::lab_auto_accept(&format!("00{}", &hash[2..])).expect("still a 64-hex value");
        assert!(!other.accepts(&request));
        for name in ["Mac", "photo.jpg", "sha256:Mac", ""] {
            assert!(
                Consent::lab_auto_accept(name).is_err(),
                "accepted non-hash {name:?}"
            );
        }
        assert!(!Consent::Interactive.accepts(&request));
    }

    #[test]
    fn lab_auto_accept_does_not_match_a_different_file_list() {
        let request = ask("Mac", "photo.jpg", Some(3));
        let other = ask("Mac", "photo.jpg", Some(4));
        let consent = Consent::lab_auto_accept(&request_sha256(&request)).unwrap();
        assert!(!consent.accepts(&other));
    }

    #[test]
    fn urls_hash() {
        let mut request = ask("Mac", "x", None);
        request.offer = Offer::Urls(vec!["https://example.test/".into()]);
        let consent = Consent::lab_auto_accept(&request_sha256(&request)).unwrap();
        assert!(consent.accepts(&request));
    }
}
