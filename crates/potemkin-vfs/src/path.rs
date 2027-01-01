use std::fmt;

use crate::VfsError;

/// Maximum total length of a normalized VFS path (`PATH_MAX`).
pub(crate) const MAX_PATH_LEN: usize = 4096;

/// Maximum length of a single VFS path component (`NAME_MAX`).
pub(crate) const MAX_NAME_LEN: usize = 255;

/// Normalized, case-sensitive POSIX path always starting with `/`.
///
/// Rejects NUL bytes, backslashes, UNC/extended prefixes (`\\?\`, `//?/`),
/// and Windows drive-letter prefixes (`^[A-Za-z]:`), while allowing valid
/// POSIX filenames containing `:` (such as `/tmp/foo:bar`).
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct VfsPath(pub(crate) String);

impl VfsPath {
    /// Validate and normalize an absolute POSIX VFS path.
    pub fn new(path: &str) -> Result<Self, VfsError> {
        Self::validate_raw(path)?;
        if !path.starts_with('/') {
            return Err(VfsError::InvalidInput(format!(
                "VfsPath must be absolute (start with '/'): {path}"
            )));
        }
        Self::normalize_segments(path.split('/'))
    }

    /// Return the root path `/`.
    pub fn root() -> Self {
        Self(String::from("/"))
    }

    /// Return the normalized path string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Join a relative (or absolute) path onto this path, normalizing `.` and `..`.
    pub fn join(&self, rel: &str) -> Result<Self, VfsError> {
        Self::validate_raw(rel)?;
        if rel.starts_with('/') {
            return Self::new(rel);
        }
        let mut parts: Vec<&str> = self.0.split('/').filter(|s| !s.is_empty()).collect();
        for seg in rel.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => {
                    if other.len() > MAX_NAME_LEN {
                        return Err(VfsError::NameTooLong(other.to_owned()));
                    }
                    parts.push(other);
                }
            }
        }
        Self::from_parts(&parts)
    }

    /// Return the parent directory, or `None` if this path is `/`.
    pub fn parent(&self) -> Option<Self> {
        if self.0 == "/" {
            return None;
        }
        match self.0.rsplit_once('/') {
            Some(("", _)) => Some(Self::root()),
            Some((prefix, _)) => Some(Self(prefix.to_owned())),
            None => None,
        }
    }

    /// Return the final path component, or `None` if this path is `/`.
    pub fn file_name(&self) -> Option<&str> {
        if self.0 == "/" {
            return None;
        }
        self.0.rsplit('/').next().filter(|s| !s.is_empty())
    }

    /// Strip `base` prefix if `self` is equal to or nested under `base`,
    /// returning a normalized `VfsPath` rooted at `/`.
    pub fn strip_prefix(&self, base: &Self) -> Option<Self> {
        if base.0 == "/" {
            return Some(self.clone());
        }
        if self.0 == base.0 {
            return Some(Self::root());
        }
        let rest = self.0.strip_prefix(&base.0)?;
        if rest.starts_with('/') {
            Some(Self(rest.to_owned()))
        } else {
            None
        }
    }

    /// Return the path components excluding `/`.
    pub(crate) fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// Join a single validated path component name onto this path.
    pub(crate) fn push_segment(&self, name: &str) -> Result<Self, VfsError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid path segment: {name}"
            )));
        }
        if name.len() > MAX_NAME_LEN {
            return Err(VfsError::NameTooLong(name.to_owned()));
        }
        let next = if self.0 == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", self.0)
        };
        if next.len() > MAX_PATH_LEN {
            return Err(VfsError::NameTooLong("path exceeds 4096 bytes".to_owned()));
        }
        Ok(Self(next))
    }

    /// Check whether `self` equals `ancestor` or is a descendant of `ancestor`.
    pub(crate) fn is_same_or_descendant_of(&self, ancestor: &Self) -> bool {
        self.strip_prefix(ancestor).is_some()
    }

    pub(crate) fn validate_raw(raw: &str) -> Result<(), VfsError> {
        if raw.is_empty() {
            return Err(VfsError::InvalidInput("empty path".to_owned()));
        }
        if raw.len() > MAX_PATH_LEN {
            return Err(VfsError::NameTooLong("path exceeds 4096 bytes".to_owned()));
        }
        if raw.contains('\0') {
            return Err(VfsError::InvalidInput("path contains NUL byte".to_owned()));
        }
        if raw.contains('\\') {
            return Err(VfsError::InvalidInput("path contains backslash".to_owned()));
        }
        if raw == "//?" || raw.starts_with("//?/") || raw.starts_with("\\\\?\\") {
            return Err(VfsError::InvalidInput(
                "UNC or extended-length prefix is forbidden".to_owned(),
            ));
        }
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(VfsError::InvalidInput(
                "Windows drive-letter prefix is forbidden".to_owned(),
            ));
        }
        Ok(())
    }

    fn normalize_segments<'a>(segments: impl Iterator<Item = &'a str>) -> Result<Self, VfsError> {
        let mut stack: Vec<&str> = Vec::new();
        for seg in segments {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => {
                    if other.len() > MAX_NAME_LEN {
                        return Err(VfsError::NameTooLong(other.to_owned()));
                    }
                    stack.push(other);
                }
            }
        }
        Self::from_parts(&stack)
    }

    fn from_parts(parts: &[&str]) -> Result<Self, VfsError> {
        if parts.is_empty() {
            return Ok(Self::root());
        }
        let joined = format!("/{}", parts.join("/"));
        if joined.len() > MAX_PATH_LEN {
            return Err(VfsError::NameTooLong("path exceeds 4096 bytes".to_owned()));
        }
        Ok(Self(joined))
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for VfsPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
