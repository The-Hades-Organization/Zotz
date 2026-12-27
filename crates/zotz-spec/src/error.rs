use std::fmt;

/// Falha ao ler ou validar uma especificação.
#[derive(Debug)]
pub enum SpecError {
    /// O texto não é JSON válido para o modelo.
    Json(serde_json::Error),
    /// The schema version of the file is newer than `supported`, the last one this build reads, or is not a version.
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    /// O JSON é válido, mas a especificação se contradiz.
    Invalid(String),
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(err) => write!(f, "invalid specification JSON: {err}"),
            Self::UnsupportedSchemaVersion { found, supported } => {
                let range = match supported {
                    1 => "version 1".to_owned(),
                    last => format!("versions 1 to {last}"),
                };
                write!(f, "unsupported schema version {found} (this build reads {range})")?;
                if found > supported {
                    f.write_str("; the file comes from a newer Zotz")?;
                }
                Ok(())
            }
            Self::Invalid(reason) => write!(f, "invalid specification: {reason}"),
        }
    }
}

impl std::error::Error for SpecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::UnsupportedSchemaVersion { .. } | Self::Invalid(_) => None,
        }
    }
}

impl From<serde_json::Error> for SpecError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
