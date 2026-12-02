//! A request built from its requester's key and credential bytes, once signed, survives encoding and verifies; every
//! input it cannot take is refused by name.

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{BasicCredential, Credential, SignatureScheme};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::OpenMlsProvider as _;

use crate::protocol_wire::{KeyMaterialRequest, WireError, MAX_RUN_AGGREGATE_BYTES};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://b.example/u/bob";
const ROOM: &str = "mimi://a.example/r/room";

/// An Ed25519 key that signs as a requester would.
struct Key {
    private: Vec<u8>,
    public: Vec<u8>,
}

impl Key {
    fn new() -> Self {
        let (private, public) = OpenMlsRustCrypto::default()
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .unwrap();
        Self { private, public }
    }
}

impl Signer for Key {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        OpenMlsRustCrypto::default()
            .crypto()
            .sign(SignatureScheme::ED25519, payload, &self.private)
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

fn credential_bytes(identity: &str) -> Vec<u8> {
    Credential::from(BasicCredential::new(identity.as_bytes().to_vec()))
        .tls_serialize_detached()
        .unwrap()
}

#[test]
fn a_request_built_from_bytes_and_signed_survives_encoding_and_verifies() {
    let key = Key::new();
    let credential = credential_bytes(ALICE);
    let mut request =
        KeyMaterialRequest::for_requester(ALICE, BOB, ROOM, key.public.clone(), &credential)
            .expect("a request is built from the requester's key and credential bytes");
    assert!(
        request.key_material_request_signature.is_empty(),
        "the caller signs"
    );
    request.sign(&key).unwrap();
    assert!(
        request.signature_verifies(),
        "PLANT-FOR-REQUESTER-KEY: the request names the key it is signed with"
    );
    let decoded = KeyMaterialRequest::decode(&request.encode().unwrap()).unwrap();
    assert_eq!(
        decoded.encode().unwrap(),
        request.encode().unwrap(),
        "it survives encoding"
    );
    assert!(decoded.signature_verifies());
    assert_eq!(decoded.room_id.0, ROOM);
    assert_eq!(
        decoded.requester_signature_key.as_slice(),
        key.public.as_slice()
    );
    assert_eq!(
        decoded
            .requester_credential
            .tls_serialize_detached()
            .unwrap(),
        credential,
        "PLANT-FOR-REQUESTER-CREDENTIAL: the credential is the one given"
    );
}

#[test]
fn what_the_request_cannot_carry_is_refused_by_name() {
    let key = Key::new();
    let credential = credential_bytes(ALICE);
    let refused = |result: Result<KeyMaterialRequest, WireError>| -> WireError {
        result.err().expect("refused")
    };

    let mut trailing = credential.clone();
    trailing.push(0);
    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            ROOM,
            key.public.clone(),
            &trailing
        )),
        WireError::Trailing {
            what: "requesterCredential",
            n: 1
        }
    ));

    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            ROOM,
            key.public.clone(),
            &[0xff, 0xff]
        )),
        WireError::Codec {
            what: "requesterCredential",
            ..
        }
    ));

    let over = vec![0; MAX_RUN_AGGREGATE_BYTES + 1];
    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            ROOM,
            key.public.clone(),
            &over
        )),
        WireError::RunBudgetExceeded {
            what: "requesterCredential",
            ..
        }
    ));
    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            ROOM,
            over,
            &credential
        )),
        WireError::RunBudgetExceeded {
            what: "requesterSignatureKey",
            ..
        }
    ));

    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            ROOM,
            Vec::new(),
            &credential
        )),
        WireError::Codec {
            what: "requesterSignatureKey",
            ..
        }
    ));
    assert!(matches!(
        refused(KeyMaterialRequest::for_requester(
            ALICE,
            BOB,
            "",
            key.public,
            &credential
        )),
        WireError::Codec { what: "roomId", .. }
    ));
}
