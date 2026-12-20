//! The protected-path policy: every area refuses each spelling of a path inside it, and the
//! current user's own folders stay allowed.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use std::path::{Path, PathBuf};

use candor_core::cleaning::{ExclusionList, ExclusionQuery, ProtectedArea, ProtectedPaths};
use candor_os::ToMessage;
use candor_testkit::fakes::FakeKnownFolders;

/// The policy of a fake machine rooted at `D:\v`, plus the root.
fn policy() -> (ProtectedPaths, PathBuf) {
    let root = PathBuf::from(r"D:\v");
    let folders = FakeKnownFolders::under(&root);
    let paths = ProtectedPaths::from_known_folders(&folders).expect("fake folders resolve");

    (paths, root)
}

/// The area `text` falls in, or `None` when allowed.
fn area(paths: &ProtectedPaths, text: &str) -> Option<ProtectedArea> {
    paths.check(Path::new(text)).err()
}

#[test]
fn cleaning_each_protected_area_refuses_a_path_inside_it() {
    let (paths, _) = policy();
    let cases: [(&str, ProtectedArea); 11] = [
        (r"D:\v\Windows\WinSxS\x.dll", ProtectedArea::Windows),
        (r"D:\v\Program Files\App\a.exe", ProtectedArea::ProgramFiles),
        (
            r"D:\v\Program Files (x86)\App\a.exe",
            ProtectedArea::ProgramFiles,
        ),
        (
            r"D:\v\ProgramData\Vendor\cache.bin",
            ProtectedArea::ProgramData,
        ),
        (r"E:\", ProtectedArea::VolumeRoot),
        (
            r"E:\System Volume Information\x",
            ProtectedArea::SystemVolumeInformation,
        ),
        (r"E:\$Recycle.Bin\S-1-5-21\x", ProtectedArea::RecycleBin),
        (r"C:\pagefile.sys", ProtectedArea::SystemFile),
        (
            r"D:\v\Users\other\Documents\a.txt",
            ProtectedArea::OtherUserProfile,
        ),
        (r"\\.\D:\v\Users\me\a.tmp", ProtectedArea::UnplaceablePath),
        (r"relative\a.tmp", ProtectedArea::UnplaceablePath),
    ];

    for (text, expected) in cases {
        assert_eq!(area(&paths, text), Some(expected), "{text}");
    }
}

#[test]
fn cleaning_other_spellings_of_protected_paths_are_refused() {
    let (paths, _) = policy();
    let cases: [&str; 7] = [
        r"\\?\D:\v\Windows\Temp\a.tmp",
        r"\\?\UNC\localhost\D$\v\Windows\a.tmp",
        r"\\host\d$\v\Program Files\a.exe",
        r"D:\v\WINDOWS.\a.tmp",
        r"D:\v\Users\me\..\..\Windows\a.tmp",
        r"D:\v\Windows::$INDEX_ALLOCATION\a.tmp",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Users\me\a.tmp",
    ];

    for text in cases {
        assert!(area(&paths, text).is_some(), "{text} must be refused");
    }
}

#[test]
fn cleaning_current_profile_and_allowed_cache_are_permitted() {
    let (paths, _) = policy();
    let allowed_cache = paths
        .clone()
        .with_allowed_cache_folder(Path::new(r"D:\v\ProgramData\Pkg\Cache"));

    assert_eq!(
        area(&paths, r"D:\v\Users\me\AppData\Local\Temp\a.tmp"),
        None
    );
    assert_eq!(area(&paths, r"\\?\D:\v\Users\me\Downloads\b.zip"), None);
    assert_eq!(area(&paths, r"D:\v\Users\me\"), None);
    assert_eq!(area(&allowed_cache, r"D:\v\ProgramData\Pkg\Cache\x"), None);
    assert_eq!(
        area(&allowed_cache, r"D:\v\ProgramData\Pkg\other"),
        Some(ProtectedArea::ProgramData)
    );
}

#[test]
fn cleaning_protected_areas_have_messages() {
    assert_eq!(
        ProtectedArea::OtherUserProfile.to_message().id(),
        "plan-protected-other-user-profile"
    );
}

#[test]
fn cleaning_exclusion_list_refuses_unplaceable_candidates() {
    let list = ExclusionList::default();
    let device = ExclusionQuery {
        path: Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume3\a.tmp"),
        file_key: None,
        rule_id: "test.temp",
    };
    let plain = ExclusionQuery {
        path: Path::new(r"D:\a.tmp"),
        file_key: None,
        rule_id: "test.temp",
    };

    assert!(
        list.excludes(&device),
        "an unplaceable path counts as excluded"
    );
    assert!(!list.excludes(&plain));
}
