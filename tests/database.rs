use rs_fvalidity::protocol::database::{
    Finger, Sid, WireError, decode_storage_id, decode_user, find_user, find_windsor_storage,
};

fn fixture(hex: &str) -> Vec<u8> {
    hex.trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn reads_the_same_account_and_records_as_python() {
    let sid = Sid::for_uid(1234);
    assert_eq!(
        find_windsor_storage(),
        fixture(include_str!("fixtures/database/storage-command.hex"))
    );
    let storage = fixture(include_str!("fixtures/database/storage-reply.hex"));
    let storage_id = decode_storage_id(&storage).unwrap().unwrap();
    assert_eq!(storage_id, 0x0123);
    assert_eq!(
        find_user(storage_id, &sid),
        fixture(include_str!("fixtures/database/user-command.hex"))
    );
    let reply = fixture(include_str!("fixtures/database/user-reply.hex"));
    let user = decode_user(&reply).unwrap().unwrap();
    assert_eq!(user.record_id, 0x0456);
    assert_eq!(user.sid, sid);
    assert_eq!(
        user.fingers,
        [Finger {
            record_id: 0x0789,
            subtype: 2,
            storage_id,
            value_size: 56
        }]
    );
}

#[test]
fn preserves_missing_records_and_device_statuses() {
    assert_eq!(decode_user(&[0xb3, 0x04]), Ok(None));
    assert_eq!(decode_storage_id(&[0xb3, 0x04]), Ok(None));
    assert_eq!(decode_user(&[0x4f, 0x04]), Err(WireError::Status(0x044f)));
}

#[test]
fn rejects_truncated_and_overlong_records() {
    let mut user_reply = fixture(include_str!("fixtures/database/user-reply.hex"));
    for length in 0..user_reply.len() {
        assert_eq!(
            decode_user(&user_reply[..length]),
            Err(WireError::Truncated)
        );
    }
    user_reply.push(0);
    assert_eq!(decode_user(&user_reply), Err(WireError::TrailingData));
}
