//! kv's window never reaches the network: no GPUI HTTP client and no image
//! loaded from an address anywhere under `src/tray`. Everything it draws
//! is built in (icons, fonts) or comes from the tray over a channel.

use std::path::Path;

fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_window_has_no_http_client_and_no_image_from_an_address() {
    let tray = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tray");
    let mut files = Vec::new();
    sources(&tray, &mut files);
    assert!(files.len() > 20, "the tray's sources: {files:?}");
    // Spelled in two halves so that this file does not match itself if it
    // is ever moved under src/tray.
    let banned = [
        ["http", "_client"].concat(),
        ["ImageSource", "::Uri"].concat(),
        ["Uri", "::from"].concat(),
    ];
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for word in &banned {
            assert!(
                !text.contains(word.as_str()),
                "{} uses {word}",
                file.display()
            );
        }
    }
}
