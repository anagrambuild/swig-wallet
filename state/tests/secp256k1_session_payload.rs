use swig_state::{
    authority::{secp256k1::Secp256k1SessionAuthority, AuthorityInfo},
    SwigAuthenticateError, TransmutableMut,
};

#[repr(align(8))]
struct Aligned([u8; 88]);

#[test]
fn active_session_requires_exactly_one_account_selector() {
    let mut bytes = Aligned([0; 88]);
    let authority = unsafe { Secp256k1SessionAuthority::load_mut_unchecked(&mut bytes.0) }.unwrap();
    authority.session_key = [7; 32];
    authority.current_session_expiration = 10;
    for payload in [&[][..], &[0, 1][..]] {
        assert_eq!(
            authority.authenticate_session(&[], payload, &[], 10),
            Err(SwigAuthenticateError::InvalidAuthorityPayload.into())
        );
    }
    assert_eq!(
        authority.authenticate_session(&[], &[0], &[], 10),
        Err(SwigAuthenticateError::InvalidAuthorityEd25519MissingAuthorityAccount.into())
    );
    assert_eq!(authority.session_key, [7; 32]);
    assert_eq!(authority.current_session_expiration, 10);
}
