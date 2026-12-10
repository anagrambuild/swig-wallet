use swig_state::{
    authority::{
        secp256k1::{compress, CreateSecp256k1SessionAuthority, Secp256k1SessionAuthority},
        Authority,
    },
    IntoBytes, Transmutable,
};

#[repr(align(8))]
struct Aligned([u8; 88]);

#[test]
fn compressed_and_uncompressed_session_keys_preserve_their_identity() {
    let compressed =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    let key = libsecp256k1::PublicKey::parse_compressed(&compressed.try_into().unwrap()).unwrap();
    let mut uncompressed = [0; 64];
    uncompressed.copy_from_slice(&key.serialize()[1..]);
    let mut padded = [0; 64];
    padded[..33].copy_from_slice(&key.serialize_compressed());
    let mut zero_tail = [0; 64];
    zero_tail[0] = 4;
    zero_tail[1] = 1;
    for input in [uncompressed, padded, zero_tail] {
        let create = CreateSecp256k1SessionAuthority::new(input, [7; 32], 42);
        let mut bytes = Aligned([0; 88]);
        Secp256k1SessionAuthority::set_into_bytes(create.into_bytes().unwrap(), &mut bytes.0)
            .unwrap();
        let stored = unsafe { Secp256k1SessionAuthority::load_unchecked(&bytes.0) }.unwrap();
        assert_eq!(
            stored.public_key,
            if input == zero_tail {
                compress(&input)
            } else {
                key.serialize_compressed()
            }
        );
        assert_eq!(stored.session_key, [7; 32]);
        assert_eq!(stored.max_session_age, 42);
        assert_eq!(stored.signature_odometer, 0);
    }
}
