use swig_state::{
    authority::{
        ed25519::Ed25519SessionAuthority, programexec::session::ProgramExecSessionAuthority,
        secp256k1::Secp256k1SessionAuthority, secp256r1::Secp256r1SessionAuthority, AuthorityInfo,
    },
    SwigAuthenticateError, TransmutableMut,
};

#[repr(align(8))]
struct Aligned([u8; 128]);

#[test]
fn every_session_variant_rejects_overflow_before_mutating_stored_state() {
    let mut ed = Aligned([0; 128]);
    let mut program = Aligned([0; 128]);
    let mut k1 = Aligned([0; 128]);
    let mut r1 = Aligned([0; 128]);
    let ed = unsafe { Ed25519SessionAuthority::load_mut_unchecked(&mut ed.0[..80]) }.unwrap();
    let program =
        unsafe { ProgramExecSessionAuthority::load_mut_unchecked(&mut program.0) }.unwrap();
    let k1 = unsafe { Secp256k1SessionAuthority::load_mut_unchecked(&mut k1.0[..88]) }.unwrap();
    let r1 = unsafe { Secp256r1SessionAuthority::load_mut_unchecked(&mut r1.0[..88]) }.unwrap();
    ed.max_session_length = 10;
    program.max_session_length = 10;
    k1.max_session_age = 10;
    r1.max_session_age = 10;
    for authority in [
        &mut *ed as &mut dyn AuthorityInfo,
        &mut *program,
        &mut *k1,
        &mut *r1,
    ] {
        assert_eq!(authority.start_session([7; 32], u64::MAX - 10, 10), Ok(()));
        assert_eq!(
            authority.start_session([8; 32], u64::MAX, 1),
            Err(SwigAuthenticateError::InvalidSessionDuration.into())
        );
        assert_eq!(
            authority.start_session([8; 32], 0, 11),
            Err(SwigAuthenticateError::InvalidSessionDuration.into())
        );
        assert_eq!(
            authority.authenticate_session(&[], &[0], &[], u64::MAX),
            Err(SwigAuthenticateError::InvalidAuthorityEd25519MissingAuthorityAccount.into())
        );
    }
    assert_eq!(ed.session_key, [7; 32]);
    assert_eq!(program.session_key, [7; 32]);
    assert_eq!(k1.session_key, [7; 32]);
    assert_eq!(r1.session_key, [7; 32]);
    assert_eq!(ed.current_session_expiration, u64::MAX);
    assert_eq!(program.current_session_expiration, u64::MAX);
    assert_eq!(k1.current_session_expiration, u64::MAX);
    assert_eq!(r1.current_session_expiration, u64::MAX);
}
