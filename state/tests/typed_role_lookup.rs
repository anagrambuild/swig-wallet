use swig_state::{
    action::{all::All, Action, Permission},
    authority::{ed25519::CreateEd25519SessionAuthority, AuthorityType},
    swig::{Swig, SwigBuilder, SwigWithRoles},
    IntoBytes, Transmutable,
};

#[test]
fn role_lookup_distinguishes_direct_and_session_authorities_with_the_same_identity() {
    let identity = [7; 32];
    let session = CreateEd25519SessionAuthority::new(identity, [8; 32], 100);
    let mut data = vec![0; 512];
    let header = Action::new(
        Permission::All,
        u16::try_from(All::LEN).unwrap(),
        u32::try_from(Action::LEN + All::LEN).unwrap(),
    );
    let mut actions = header.into_bytes().unwrap().to_vec();
    actions.extend_from_slice(All.into_bytes().unwrap());
    {
        let mut builder = SwigBuilder::create(&mut data, Swig::new([9; 32], 255, 0)).unwrap();
        builder
            .add_role(AuthorityType::Ed25519, &identity, &actions)
            .unwrap();
        builder
            .add_role(
                AuthorityType::Ed25519Session,
                session.into_bytes().unwrap(),
                &actions,
            )
            .unwrap();
    }
    data.truncate(Swig::roles_end_offset(&data).unwrap());
    let swig = SwigWithRoles::from_bytes(&data).unwrap();
    assert_eq!(swig.lookup_role_id(&identity), Ok(Some(0)));
    assert_eq!(
        swig.lookup_role_id_with_type(&identity, Some(AuthorityType::Ed25519)),
        Ok(Some(0))
    );
    assert_eq!(
        swig.lookup_role_id_with_type(&identity, Some(AuthorityType::Ed25519Session)),
        Ok(Some(1))
    );
    assert_eq!(
        swig.lookup_role_id_with_type(&identity, Some(AuthorityType::Secp256k1Session)),
        Ok(None)
    );
    assert_eq!(
        swig.lookup_role_id_with_type(&[10; 32], Some(AuthorityType::Ed25519Session)),
        Ok(None)
    );
}
