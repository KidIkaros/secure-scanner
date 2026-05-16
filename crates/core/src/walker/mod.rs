//! File system walker for recursive directory scanning

use std::path::{Path, PathBuf};

/// Iterator that walks a directory tree, yielding file paths
pub struct FileWalker {
    root: PathBuf,
    follow_symlinks: bool,
    max_depth: Option<usize>,
}

impl FileWalker {
    pub fn new<P: Into<PathBuf>>(root: P) -> Self {
        Self {
            root: root.into(),
            follow_symlinks: false,
            max_depth: None,
        }
    }

    pub fn follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }

    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = Some(depth);
        self
    }

    /// Walk the directory tree, calling the callback for each file
    pub fn walk<F>(&self, mut callback: F) -> std::io::Result<()>
    where
        F: FnMut(&PathBuf),
    {
        self.walk_dir(&self.root, 0, &mut callback)
    }

    /// Collect all file paths into a vector
    pub fn collect(&self) -> std::io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        self.walk(|path| files.push(path.clone()))?;
        Ok(files)
    }

    fn walk_dir<F>(&self, dir: &Path, depth: usize, callback: &mut F) -> std::io::Result<()>
    where
        F: FnMut(&PathBuf),
    {
        if let Some(max) = self.max_depth {
            if depth > max {
                return Ok(());
            }
        }

        let entries = std::fs::read_dir(dir)?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();

            if path.is_dir() {
                if self.follow_symlinks || !path.is_symlink() {
                    self.walk_dir(&path, depth + 1, callback)?;
                }
            } else if path.is_file() {
                callback(&path);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_walk_temp_dir() {
        let tmp = std::env::temp_dir().join("scanner_test_walk");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("file1.txt"), "content1").unwrap();
        fs::create_dir_all(tmp.join("subdir")).unwrap();
        fs::write(tmp.join("subdir/file2.txt"), "content2").unwrap();

        let walker = FileWalker::new(&tmp);
        let files = walker.collect().unwrap();

        assert_eq!(files.len(), 2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_max_depth() {
        let tmp = std::env::temp_dir().join("scanner_test_depth");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("a/b/c")).unwrap();
        fs::write(tmp.join("root.txt"), "root").unwrap();
        fs::write(tmp.join("a/file.txt"), "a").unwrap();
        fs::write(tmp.join("a/b/file.txt"), "b").unwrap();
        fs::write(tmp.join("a/b/c/file.txt"), "c").unwrap();

        let walker = FileWalker::new(&tmp).max_depth(1);
        let files = walker.collect().unwrap();

        // root.txt + a/file.txt = 2 files at depth <= 1
        assert_eq!(files.len(), 2);
        let _ = fs::remove_dir_all(&tmp);
    }
}
