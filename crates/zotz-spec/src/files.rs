//! Creation of the files that hold captured traffic or values taken from it: only their owner can read them. A file or
//! folder that already exists keeps its permissions.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
const FILE_MODE: u32 = 0o600;
#[cfg(unix)]
const FOLDER_MODE: u32 = 0o700;
#[cfg(unix)]
const PROGRAM_MODE: u32 = 0o700;

fn for_owner(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    options.mode(FILE_MODE);
    options
}

/// [`File::create`] for the owner only.
pub fn create(path: impl AsRef<Path>) -> io::Result<File> {
    for_owner(OpenOptions::new().write(true).create(true).truncate(true)).open(path)
}

/// [`fs::write`] for the owner only.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    create(path)?.write_all(contents.as_ref())
}

/// Writes `contents` to `temporary` and moves it over `path`, so that `path` is never half written.
pub fn replace(path: &Path, temporary: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    // Left by a run that was interrupted.
    match fs::remove_file(temporary) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut file = for_owner(OpenOptions::new().write(true).create_new(true)).open(temporary)?;
    file.write_all(contents.as_ref())?;
    if let Ok(current) = fs::metadata(path) {
        // Some file systems have no permissions to change: the new file is then only as open as they make it.
        let _ = file.set_permissions(current.permissions());
    }
    drop(file);
    fs::rename(temporary, path)
}

/// [`fs::create_dir_all`] where the folders it creates are for the owner only.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(FOLDER_MODE);
    builder.create(path)
}

/// Copies an executable. A new one is for the owner only.
pub fn copy_program(from: &Path, to: &Path) -> io::Result<()> {
    let is_new = !to.exists();
    let mut source = File::open(from)?;
    let mut target = create(to)?;
    io::copy(&mut source, &mut target)?;
    #[cfg(unix)]
    if is_new {
        target.set_permissions(fs::Permissions::from_mode(PROGRAM_MODE))?;
    }
    #[cfg(not(unix))]
    let _ = is_new;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn what_is_new_is_for_the_owner_and_what_exists_keeps_its_permissions() {
        let dir = std::env::temp_dir().join(format!("zotz-files-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_dir_all(dir.join("a/b")).unwrap();
        assert_eq!((mode(&dir), mode(&dir.join("a/b"))), (0o700, 0o700));
        set(&dir.join("a"), 0o755);
        create_dir_all(dir.join("a/c")).unwrap();
        assert_eq!(mode(&dir.join("a")), 0o755);

        let file = dir.join("file");
        let temporary = dir.join("file.tmp");
        write(&file, "one").unwrap();
        assert_eq!(mode(&file), 0o600);
        set(&file, 0o640);
        write(&file, "2").unwrap();
        assert_eq!(
            (mode(&file), fs::read_to_string(&file).unwrap()),
            (0o640, "2".to_owned())
        );
        replace(&file, &temporary, "three").unwrap();
        assert_eq!(
            (mode(&file), fs::read_to_string(&file).unwrap()),
            (0o640, "three".to_owned())
        );
        fs::remove_file(&file).unwrap();
        fs::write(&temporary, "left").unwrap();
        replace(&file, &temporary, "four").unwrap();
        assert_eq!((mode(&file), temporary.exists()), (0o600, false));

        let program = dir.join("program");
        copy_program(&file, &program).unwrap();
        assert_eq!(mode(&program), 0o700);
        set(&program, 0o755);
        copy_program(&file, &program).unwrap();
        assert_eq!(
            (mode(&program), fs::read_to_string(&program).unwrap()),
            (0o755, "four".to_owned())
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
