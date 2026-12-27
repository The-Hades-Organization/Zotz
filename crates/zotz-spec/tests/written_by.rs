//! Specifications written by earlier releases, one folder per release (`zotz infer` over the corpus, without the
//! indentation). They have to be read, with no key left behind, by every later version.

use std::path::Path;

use serde_json::Value;
use zotz_spec::{SCHEMA_VERSION, Spec};

#[test]
fn given_files_of_earlier_releases_when_read_and_written_then_nothing_is_lost() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/written_by");
    let mut read = 0;
    for release in std::fs::read_dir(&root).expect("the folder of the releases") {
        for file in std::fs::read_dir(release.expect("a release").path()).expect("a folder") {
            let path = file.expect("a file").path();
            let text = std::fs::read_to_string(&path).expect("reads the file");
            let spec = Spec::from_json(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            assert_eq!(spec.schema_version, SCHEMA_VERSION, "{}", path.display());
            let before: Value = serde_json::from_str(&text).expect("JSON");
            // An upgraded file has other keys: only the reading is checked then.
            if before["schema_version"] == SCHEMA_VERSION {
                let after: Value = serde_json::from_str(&spec.to_json().expect("writes")).expect("JSON");
                assert!(before == after, "{} changed when written again", path.display());
            }
            read += 1;
        }
    }
    assert!(read > 0, "no file in {}", root.display());
}
