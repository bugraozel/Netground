//! Project starters embedded in the desktop binary.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StarterTemplate {
    Empty,
    WebStatic,
    RustApi,
}

impl StarterTemplate {
    fn files(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Empty => &[("README.md", "# My project\n")],
            Self::WebStatic => &[
                ("index.html", "<!doctype html>\n<html lang=\"en\"><meta charset=\"utf-8\"><title>My project</title><link rel=\"stylesheet\" href=\"style.css\"><main><h1>My project</h1></main></html>\n"),
                ("style.css", "body { font-family: system-ui; margin: 2rem; }\n"),
            ],
            Self::RustApi => &[
                ("Cargo.toml", "[package]\nname = \"local-api\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n"),
                ("src/main.rs", include_str!("templates/rust_api.rs")),
            ],
        }
    }
}

/// Create a project in a new or empty directory without replacing any files.
pub fn create_project_from_template(path: &Path, template: StarterTemplate) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let existing_empty = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && path.read_dir()?.next().is_none() => true,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "template needs an empty directory",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    let staged = tempfile::tempdir_in(parent)?;
    for (name, contents) in template.files() {
        let file = staged.path().join(name);
        fs::create_dir_all(file.parent().expect("embedded file has a parent"))?;
        fs::write(file, contents)?;
    }
    if existing_empty {
        fs::remove_dir(path)?;
    }
    if let Err(error) = fs::rename(staged.path(), path) {
        if existing_empty {
            let _ = fs::create_dir(path);
        }
        return Err(error);
    }
    Ok(path.to_owned())
}
