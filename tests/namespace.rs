//! Autonomic namespaces: an identifier is taken off the front of a
//! namespaced identifier.

use openkeri::keys::{key_digest, Signer};
use openkeri::namespace::{self, Namespaced};

#[test]
fn an_identifier_is_the_prefix_of_its_namespace() {
    let key = Signer::from_seed(&[1; 32], true).public_key();
    let fixed = Signer::from_seed(&[2; 32], false).public_key();
    let digest = key_digest(&key);
    for pre in [&key, &fixed, &digest] {
        // A bare identifier is its own namespace.
        assert_eq!(
            namespace::split(pre).unwrap(),
            Namespaced {
                prefix: pre,
                rest: ""
            }
        );
        for rest in ["/path/to/resource", ":mailbox", "?name=one#part"] {
            let namespaced = format!("{pre}{rest}");
            let found = namespace::split(&namespaced).unwrap();
            assert_eq!((found.prefix, found.rest), (pre.as_str(), rest));
            assert!(namespace::within(&namespaced, pre));
        }
    }
    assert!(!namespace::within(&format!("{key}/x"), &digest));
    // A front that is no primitive, or one that cannot name an identifier, is refused.
    assert!(namespace::split("did:keri:x").is_err());
    assert!(namespace::split(&key[..20]).is_err());
    let salt = "0AAwMTIzNDU2Nzg5YWJjZGVm";
    let error = namespace::split(&format!("{salt}/x")).unwrap_err();
    assert!(error.0.contains("names no identifier"), "{error}");
}
