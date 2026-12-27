use std::sync::Barrier;

use ng_core::member_profiles::ProfileRegistry;
use ng_core::store::MemberProfileDraft;
use ng_crypto::{
    create_initial_epoch, rotate_epoch, DeviceIdentity, MemberEntry, RepoPolicy, Role,
    UserRootIdentity,
};
use tempfile::tempdir;
use uuid::Uuid;

#[test]
fn two_devices_request_the_same_project_username() {
    let project = Uuid::new_v4();
    let admin = UserRootIdentity::generate();
    let admin_device = DeviceIdentity::generate();
    let left = UserRootIdentity::generate();
    let left_device = DeviceIdentity::generate();
    let right = UserRootIdentity::generate();
    let right_device = DeviceIdentity::generate();
    let policy = RepoPolicy::default();
    let (genesis, code, social) =
        create_initial_epoch(project, &admin, &admin_device, policy).unwrap();
    let mut members = genesis.members.clone();
    members.push(MemberEntry::from_identities(
        &left,
        &left_device,
        Role::Admin,
    ));
    members.push(MemberEntry::from_identities(
        &right,
        &right_device,
        Role::ReadOnly,
    ));
    let admin_hash = admin.pubkey_hash();
    let (next, next_code, next_social) = rotate_epoch(
        &genesis,
        &[code],
        &[social],
        members,
        policy,
        &admin_device.signing,
        admin_hash,
        &[admin_hash],
    )
    .unwrap();
    let epochs = [genesis, next];
    let left_dir = tempdir().unwrap();
    let right_dir = tempdir().unwrap();
    let authority_dir = tempdir().unwrap();
    let left_registry = ProfileRegistry::new(left_dir.path(), &epochs).unwrap();
    let right_registry = ProfileRegistry::new(right_dir.path(), &epochs).unwrap();
    let authority = ProfileRegistry::new(authority_dir.path(), &epochs).unwrap();
    let left_hash = left.pubkey_hash();
    let right_hash = right.pubkey_hash();
    let left_claim = left_registry
        .request(
            left_hash,
            &left_device,
            MemberProfileDraft::new("Deniz", "Deniz").unwrap(),
        )
        .unwrap();
    let right_claim = right_registry
        .request(
            right_hash,
            &right_device,
            MemberProfileDraft::new("Deniz", "DENIZ").unwrap(),
        )
        .unwrap();
    assert!(left_registry.profiles().unwrap().is_empty());
    assert!(right_registry.profiles().unwrap().is_empty());
    assert!(authority.confirm(&left_claim, &right_device).is_err());

    let barrier = Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            authority.confirm(&left_claim, &admin_device)
        });
        let b = scope.spawn(|| {
            let other = ProfileRegistry::new(authority_dir.path(), &epochs).unwrap();
            barrier.wait();
            other.confirm(&right_claim, &admin_device)
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let (winner, loser, loser_device) = match (a, b) {
        (Ok(()), Err(error)) => {
            assert!(error.to_string().contains("zaten kullanılıyor"), "{error}");
            (left_hash, right_hash, &right_device)
        }
        (Err(error), Ok(())) => {
            assert!(error.to_string().contains("zaten kullanılıyor"), "{error}");
            (right_hash, left_hash, &left_device)
        }
        results => panic!("expected one success and one conflict: {results:?}"),
    };
    let first_snapshot = authority.export().unwrap();
    left_registry.import(&first_snapshot).unwrap();
    right_registry.import(&first_snapshot).unwrap();
    for registry in [&left_registry, &right_registry] {
        let profiles = registry.profiles().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[&winner].requested_username, "deniz");
    }
    assert!(right_registry
        .request(
            loser,
            loser_device,
            MemberProfileDraft::new("Deniz", "DENIZ").unwrap()
        )
        .unwrap_err()
        .to_string()
        .contains("zaten kullanılıyor"));

    let retry = right_registry
        .request(
            loser,
            loser_device,
            MemberProfileDraft::new("Deniz", "deniz_2").unwrap(),
        )
        .unwrap();
    authority.confirm(&retry, &admin_device).unwrap();
    let snapshot = authority.export().unwrap();
    left_registry.import(&snapshot).unwrap();
    right_registry.import(&snapshot).unwrap();
    assert!(left_registry.import(&first_snapshot).is_err());
    let profiles = right_registry.profiles().unwrap();
    assert_eq!(
        profiles[&winner].display_name,
        profiles[&loser].display_name
    );
    assert_eq!(profiles[&loser].requested_username, "deniz_2");

    let rename = right_registry
        .request(
            loser,
            loser_device,
            MemberProfileDraft::new("Deniz", "deniz_3").unwrap(),
        )
        .unwrap();
    authority.confirm(&rename, &admin_device).unwrap();
    assert!(authority.confirm(&retry, &admin_device).is_err());
    let renamed = authority.export().unwrap();
    let (_, epoch_key, _, _) =
        ng_crypto::unwrap_epoch_keys_for_member(&epochs[1], &admin_device.kem).unwrap();
    let sealed = authority.seal_snapshot(&epoch_key).unwrap().unwrap();
    assert!(!sealed
        .ciphertext
        .windows(b"deniz_3".len())
        .any(|bytes| bytes == b"deniz_3"));
    let restored_path = tempdir().unwrap();
    let backup_replica = ProfileRegistry::new(restored_path.path(), &epochs).unwrap();
    assert!(backup_replica
        .open_snapshot(
            &sealed,
            &ng_crypto::SocialEpochKey::generate(epoch_key.epoch),
        )
        .is_err());
    let restored = backup_replica.open_snapshot(&sealed, &epoch_key).unwrap();
    backup_replica.import(&restored).unwrap();
    assert_eq!(
        backup_replica.profiles().unwrap()[&loser].requested_username,
        "deniz_3"
    );
    let mut tampered = renamed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(right_registry.import(&tampered).is_err());
    assert_eq!(
        right_registry.profiles().unwrap()[&loser].requested_username,
        "deniz_2"
    );
    right_registry.import(&renamed).unwrap();
    let reopened = ProfileRegistry::new(right_dir.path(), &epochs).unwrap();
    assert_eq!(
        reopened.profiles().unwrap()[&loser].requested_username,
        "deniz_3"
    );

    let restored_dir = tempdir().unwrap();
    let restored = ProfileRegistry::new(restored_dir.path(), &epochs).unwrap();
    restored.import(&renamed).unwrap();
    assert_eq!(reopened.profiles().unwrap(), restored.profiles().unwrap());

    let fork_dir = tempdir().unwrap();
    let fork = ProfileRegistry::new(fork_dir.path(), &epochs).unwrap();
    fork.import(&snapshot).unwrap();
    let fork_request = fork
        .request(
            loser,
            loser_device,
            MemberProfileDraft::new("Deniz", "deniz_fork").unwrap(),
        )
        .unwrap();
    fork.confirm(&fork_request, &admin_device).unwrap();
    assert!(reopened.import(&fork.export().unwrap()).is_err());
    assert_eq!(
        reopened.profiles().unwrap()[&loser].requested_username,
        "deniz_3"
    );

    let after_handover = reopened
        .request(
            loser,
            loser_device,
            MemberProfileDraft::new("Deniz", "deniz_4").unwrap(),
        )
        .unwrap();
    assert!(authority.confirm(&after_handover, &left_device).is_err());
    assert!(authority
        .handover(&admin_device, right_hash, right_device.device_id)
        .is_err());
    authority
        .handover(&admin_device, left_hash, left_device.device_id)
        .unwrap();
    assert!(authority.confirm(&after_handover, &admin_device).is_err());
    assert!(!left_registry.can_confirm(&left_device));
    left_registry.import(&authority.export().unwrap()).unwrap();
    assert!(left_registry.can_confirm(&left_device));
    left_registry
        .confirm(&after_handover, &left_device)
        .unwrap();
    reopened.import(&left_registry.export().unwrap()).unwrap();
    assert_eq!(
        reopened.profiles().unwrap()[&loser].requested_username,
        "deniz_4"
    );

    let mut members = epochs[1].members.clone();
    members
        .iter_mut()
        .find(|entry| entry.user_pubkey_hash == left_hash)
        .unwrap()
        .role = Role::Member;
    let (demoted, _, _) = rotate_epoch(
        &epochs[1],
        &[next_code],
        &[next_social],
        members,
        policy,
        &admin_device.signing,
        admin_hash,
        &[admin_hash],
    )
    .unwrap();
    let mut newer_epochs = epochs.to_vec();
    newer_epochs.push(demoted);
    let after_demotion = ProfileRegistry::new(left_dir.path(), &newer_epochs).unwrap();
    assert!(!after_demotion.can_confirm(&left_device));
    assert!(!after_demotion.can_confirm(&admin_device));
    let new_claim = after_demotion
        .request(
            right_hash,
            &right_device,
            MemberProfileDraft::new("Deniz", "deniz_new").unwrap(),
        )
        .unwrap();
    assert!(after_demotion.confirm(&new_claim, &left_device).is_err());
    assert_eq!(
        after_demotion.profiles().unwrap()[&loser].requested_username,
        "deniz_4"
    );

    let (other_epoch, _, _) =
        create_initial_epoch(Uuid::new_v4(), &admin, &admin_device, policy).unwrap();
    let other_epochs = [other_epoch];
    let other_project = ProfileRegistry::new(restored_dir.path(), &other_epochs).unwrap();
    assert!(other_project.import(&renamed).is_err());
    assert!(other_project.profiles().unwrap().is_empty());
}
