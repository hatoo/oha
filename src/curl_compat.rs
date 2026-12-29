//! Curl compatibility utilities
use std::str::FromStr;

pub struct Form {
    pub boundary: String,
    pub parts: Vec<FormPart>,
}

pub struct FormPart {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub data: Vec<u8>,
}

impl Form {
    pub fn new() -> Self {
        Self {
            boundary: Self::generate_boundary(),
            parts: Vec::new(),
        }
    }

    pub fn add_part(&mut self, part: FormPart) {
        self.parts.push(part);
    }

    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    pub fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();

        for part in &self.parts {
            // Add boundary separator
            body.extend_from_slice(b"--");
            body.extend_from_slice(self.boundary.as_bytes());
            body.extend_from_slice(b"\r\n");

            // Add Content-Disposition header
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"");
            body.extend_from_slice(part.name.as_bytes());
            body.extend_from_slice(b"\"");

            // Add filename if present
            if let Some(filename) = &part.filename {
                body.extend_from_slice(b"; filename=\"");
                // Escaped as curl does, so a quote can't end the value early
                body.extend_from_slice(filename.replace('"', "%22").as_bytes());
                body.extend_from_slice(b"\"");
            }
            body.extend_from_slice(b"\r\n");

            // Add Content-Type header if present
            if let Some(content_type) = &part.content_type {
                body.extend_from_slice(b"Content-Type: ");
                body.extend_from_slice(content_type.as_bytes());
                body.extend_from_slice(b"\r\n");
            }

            // Empty line before data
            body.extend_from_slice(b"\r\n");

            // Add the actual data
            body.extend_from_slice(&part.data);
            body.extend_from_slice(b"\r\n");
        }

        // Add final boundary
        body.extend_from_slice(b"--");
        body.extend_from_slice(self.boundary.as_bytes());
        body.extend_from_slice(b"--\r\n");

        body
    }
    fn generate_boundary() -> String {
        let random_bytes: [u8; 16] = rand::random();

        // Convert to hex string manually to avoid external hex dependency
        let hex_string = random_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        format!("----formdata-oha-{hex_string}")
    }
}

impl FromStr for FormPart {
    type Err = anyhow::Error;

    /// Parse curl's -F format string
    /// Supports formats like:
    /// - `name=value`
    /// - `name=@filename` (file upload with filename)
    /// - `name=<filename` (file upload without filename)
    /// - `name=@filename;type=content-type`
    /// - `name=value;filename=name`
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Split on first '=' to separate name from value/options
        let (name, rest) = s
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("Invalid form format: missing '=' in '{}'", s))?;

        let name = name.to_string();

        // Parse the value part which may contain semicolon-separated options
        let (value_part, mut options) = match rest.split_once(';') {
            Some((value, options)) => (value, Some(options)),
            None => (rest, None),
        };

        let mut filename = None;
        let mut content_type: Option<String> = None;
        // Set for `@` and `<`, the path is a fallback for guessing the type
        let mut path = None;
        let data;

        // Check if this is a file upload (@filename or <filename)
        if let Some(file_path) = value_part.strip_prefix('@') {
            // Remove '@' prefix

            // Read file content
            data = std::fs::read(file_path)
                .map_err(|e| anyhow::anyhow!("Failed to read file '{}': {}", file_path, e))?;

            path = Some(file_path);

            // Extract filename from path
            filename = std::path::Path::new(file_path)
                .file_name()
                .and_then(|name| name.to_str())
                .map(|s| s.to_string());
        } else if let Some(file_path) = value_part.strip_prefix('<') {
            // Remove '<' prefix

            // Read file content
            data = std::fs::read(file_path)
                .map_err(|e| anyhow::anyhow!("Failed to read file '{}': {}", file_path, e))?;

            // Do not set filename for '<' format (curl behavior)
            path = Some(file_path);
        } else {
            // Regular form field with string value
            data = value_part.as_bytes().to_vec();
        }

        // Parse additional options (filename, type, etc.)
        let mut in_type = false;
        while let Some(current) = options {
            let option = current.trim_start();
            if let Some(value) = strip_option(option, "filename=") {
                let (word, next) = take_word(value);
                // curl doesn't allow a filename on '<' parts
                if !value_part.starts_with('<') {
                    filename = Some(word);
                }
                options = next;
                in_type = false;
            } else if let Some(value) =
                strip_option(option, "headers=").or_else(|| strip_option(option, "encoder="))
            {
                // Not supported, but they are not part of the type
                options = take_word(value).1;
                in_type = false;
            } else {
                let (segment, next) = match current.split_once(';') {
                    Some((segment, next)) => (segment, Some(next)),
                    None => (current, None),
                };
                // As in curl, what follows `type=` belongs to the type (e.g. `charset`).
                // Other unknown options are ignored.
                if let Some(content_type) = content_type.as_mut().filter(|_| in_type) {
                    content_type.push(';');
                    content_type.push_str(segment.trim_end());
                } else if let Some(value) = strip_option(segment.trim_start(), "type=") {
                    content_type = Some(value.trim().to_string());
                    in_type = true;
                }
                options = next;
            }
        }

        // Without `type=`, curl guesses from the sent filename, then from the path
        let content_type = content_type.or_else(|| {
            filename
                .as_deref()
                .and_then(guess_content_type)
                .or_else(|| path.and_then(guess_content_type))
                .or_else(|| {
                    path.and(filename.as_ref())
                        .map(|_| "application/octet-stream")
                })
                // curl leaves out a guessed text/plain when no filename is sent
                .filter(|guess| filename.is_some() || *guess != "text/plain")
                .map(str::to_string)
        });

        Ok(FormPart {
            name,
            filename,
            content_type,
            data,
        })
    }
}

/// Strips an option name such as `type=`, ignoring case like curl
fn strip_option<'a>(option: &'a str, name: &str) -> Option<&'a str> {
    let head = option.get(..name.len())?;
    head.eq_ignore_ascii_case(name)
        .then(|| &option[name.len()..])
}

/// Reads an option value, possibly quoted, and returns it with the options after it
fn take_word(input: &str) -> (String, Option<&str>) {
    let input = input.trim_start();
    if let Some(quoted) = input.strip_prefix('"') {
        let mut word = String::new();
        let mut chars = quoted.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return (word, quoted[i + 1..].split_once(';').map(|(_, rest)| rest)),
                '\\' => match chars.next_if(|&(_, next)| matches!(next, '"' | '\\')) {
                    Some((_, escaped)) => word.push(escaped),
                    None => word.push(c),
                },
                _ => word.push(c),
            }
        }
        // No closing quote: treat it as unquoted
    }
    match input.split_once(';') {
        Some((word, rest)) => (word.trim_end().to_string(), Some(rest)),
        None => (input.trim_end().to_string(), None),
    }
}

/// Same extension table as curl
fn guess_content_type(path: &str) -> Option<&'static str> {
    let (_, extension) = path.rsplit_once('.')?;
    match extension.to_ascii_lowercase().as_str() {
        "gif" => Some("image/gif"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "svg" => Some("image/svg+xml"),
        "txt" => Some("text/plain"),
        "htm" | "html" => Some("text/html"),
        "pdf" => Some("application/pdf"),
        "xml" => Some("application/xml"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_field() {
        let part: FormPart = "name=value".parse().unwrap();
        assert_eq!(part.name, "name");
        assert_eq!(part.data, b"value");
        assert_eq!(part.filename, None);
        assert_eq!(part.content_type, None);
    }

    #[test]
    fn test_parse_field_with_filename() {
        let part: FormPart = "upload=data;filename=test.txt".parse().unwrap();
        assert_eq!(part.name, "upload");
        assert_eq!(part.data, b"data");
        assert_eq!(part.filename, Some("test.txt".to_string()));
        assert_eq!(part.content_type, Some("text/plain".to_string()));
    }

    #[test]
    fn test_parse_field_with_type() {
        let part: FormPart = "data=content;type=text/plain".parse().unwrap();
        assert_eq!(part.name, "data");
        assert_eq!(part.data, b"content");
        assert_eq!(part.filename, None);
        assert_eq!(part.content_type, Some("text/plain".to_string()));
    }

    #[test]
    fn test_parse_field_with_filename_and_type() {
        let part: FormPart = "file=content;filename=test.txt;type=text/plain"
            .parse()
            .unwrap();
        assert_eq!(part.name, "file");
        assert_eq!(part.data, b"content");
        assert_eq!(part.filename, Some("test.txt".to_string()));
        assert_eq!(part.content_type, Some("text/plain".to_string()));
    }

    #[test]
    fn test_parse_invalid_format() {
        let result: Result<FormPart, _> = "invalid".parse();
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_file_upload() {
        // Create a temporary file for testing
        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("test_form_upload.txt");
        std::fs::write(&test_file, b"test file content").unwrap();

        let form_str = format!("upload=@{}", test_file.display());
        let part: FormPart = form_str.parse().unwrap();

        assert_eq!(part.name, "upload");
        assert_eq!(part.data, b"test file content");
        assert_eq!(part.filename, Some("test_form_upload.txt".to_string()));
        assert_eq!(part.content_type, Some("text/plain".to_string()));

        // Clean up
        std::fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_parse_file_upload_without_filename() {
        // Create a temporary file for testing
        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("test_form_upload_no_filename.txt");
        std::fs::write(&test_file, b"test file content without filename").unwrap();

        let form_str = format!("upload=<{}", test_file.display());
        let part: FormPart = form_str.parse().unwrap();

        assert_eq!(part.name, "upload");
        assert_eq!(part.data, b"test file content without filename");
        assert_eq!(part.filename, None); // No filename set for '<' format
        assert_eq!(part.content_type, None);

        // Clean up
        std::fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_file_parts_get_content_type_like_curl() {
        let temp_dir = std::env::temp_dir();
        for (file_name, expected) in [
            ("oha_form_type.PNG", "image/png"),
            ("oha_form_type.bin", "application/octet-stream"),
        ] {
            let test_file = temp_dir.join(file_name);
            std::fs::write(&test_file, b"x").unwrap();

            for prefix in ['@', '<'] {
                let part: FormPart = format!("upload={prefix}{}", test_file.display())
                    .parse()
                    .unwrap();
                // Without a filename there is no octet-stream fallback
                let expected =
                    Some(expected).filter(|t| prefix == '@' || *t != "application/octet-stream");
                assert_eq!(part.content_type.as_deref(), expected);
            }

            let part: FormPart = format!("upload=@{};type=text/x", test_file.display())
                .parse()
                .unwrap();
            assert_eq!(part.content_type.as_deref(), Some("text/x"));

            std::fs::remove_file(&test_file).ok();
        }
    }

    #[test]
    fn test_parse_type_with_parameters() {
        let part: FormPart = "data=content;type=text/plain;charset=utf-8;filename=a.txt"
            .parse()
            .unwrap();
        assert_eq!(
            part.content_type.as_deref(),
            Some("text/plain;charset=utf-8")
        );
        assert_eq!(part.filename.as_deref(), Some("a.txt"));
    }

    #[test]
    fn test_parse_options_like_curl() {
        for (input, filename, content_type) in [
            (
                "d=x;type=text/plain;profile=\"a;b\"",
                None,
                Some("text/plain;profile=\"a;b\""),
            ),
            (
                "d=x;type=text/plain;headers=X-Foo=bar;charset=utf-8",
                None,
                Some("text/plain"),
            ),
            (
                "d=x;type=text/plain;encoder=7bit;charset=utf-8",
                None,
                Some("text/plain"),
            ),
            ("d=x;headers=\"X: a;type=b\"", None, None),
            (
                "d=x;filename=photo.PNG",
                Some("photo.PNG"),
                Some("image/png"),
            ),
            (
                "d=x;FileName=\"a;b.png\"",
                Some("a;b.png"),
                Some("image/png"),
            ),
            (
                "d=x;filename=\"a\\\"b\";TYPE=text/x",
                Some("a\"b"),
                Some("text/x"),
            ),
            ("d=x;filename=noext", Some("noext"), None),
        ] {
            let part: FormPart = input.parse().unwrap();
            assert_eq!(part.filename.as_deref(), filename, "{input}");
            assert_eq!(part.content_type.as_deref(), content_type, "{input}");
        }
    }

    #[test]
    fn test_file_type_follows_sent_filename() {
        let temp_dir = std::env::temp_dir();
        let bin = temp_dir.join("oha_form_renamed.bin");
        let png = temp_dir.join("oha_form_renamed.png");
        std::fs::write(&bin, b"x").unwrap();
        std::fs::write(&png, b"x").unwrap();

        for (prefix, path, filename, content_type) in [
            ('@', &bin, "photo.png", Some("image/png")),
            ('@', &png, "noext", Some("image/png")),
            ('<', &bin, "photo.png", None),
        ] {
            let part: FormPart = format!("u={prefix}{};filename={filename}", path.display())
                .parse()
                .unwrap();
            assert_eq!(part.content_type.as_deref(), content_type);
            assert_eq!(part.filename.is_some(), prefix == '@');
        }

        std::fs::remove_file(&bin).ok();
        std::fs::remove_file(&png).ok();
    }

    #[test]
    fn test_body_escapes_quote_in_filename() {
        let mut form = Form::new();
        form.add_part("f=x;filename=a\"b".parse().unwrap());
        let body = String::from_utf8(form.body()).unwrap();
        assert!(body.contains("filename=\"a%22b\""));
    }

    #[test]
    fn test_form_creation_and_body_generation() {
        let mut form = Form::new();

        // Add a simple text field
        let text_part: FormPart = "name=John".parse().unwrap();
        form.add_part(text_part);

        // Add a field with filename
        let file_part: FormPart = "file=content;filename=test.txt;type=text/plain"
            .parse()
            .unwrap();
        form.add_part(file_part);

        let body = form.body();
        let body_str = String::from_utf8_lossy(&body);

        // Check that boundary is present
        assert!(body_str.contains(&format!("--{}", form.boundary)));

        // Check Content-Disposition headers
        assert!(body_str.contains("Content-Disposition: form-data; name=\"name\""));
        assert!(
            body_str
                .contains("Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"")
        );

        // Check Content-Type header
        assert!(body_str.contains("Content-Type: text/plain"));

        // Check data content
        assert!(body_str.contains("John"));
        assert!(body_str.contains("content"));

        // Check final boundary
        assert!(body_str.ends_with(&format!("--{}--\r\n", form.boundary)));
    }

    #[test]
    fn test_form_content_type() {
        let form = Form::new();
        let content_type = form.content_type();

        assert!(content_type.starts_with("multipart/form-data; boundary="));
        assert!(content_type.contains(&form.boundary));
    }

    #[test]
    fn test_empty_form_body() {
        let form = Form::new();
        let body = form.body();
        let body_str = String::from_utf8_lossy(&body);

        // Should only contain final boundary for empty form
        assert_eq!(body_str, format!("--{}--\r\n", form.boundary));
    }

    #[test]
    fn test_form_with_file_upload() {
        // Create a temporary file for testing
        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("form_test_upload.txt");
        std::fs::write(&test_file, b"file content for form").unwrap();

        let mut form = Form::new();

        // Parse and add file upload part
        let form_str = format!("upload=@{}", test_file.display());
        let file_part: FormPart = form_str.parse().unwrap();
        form.add_part(file_part);

        let body = form.body();
        let body_str = String::from_utf8_lossy(&body);

        // Check file upload formatting
        assert!(body_str.contains(
            "Content-Disposition: form-data; name=\"upload\"; filename=\"form_test_upload.txt\""
        ));
        assert!(body_str.contains("file content for form"));

        // Clean up
        std::fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_boundary_generation_is_random() {
        let form1 = Form::new();
        let form2 = Form::new();

        // Boundaries should be different for different forms
        assert_ne!(form1.boundary, form2.boundary);

        // Boundaries should follow the expected format
        assert!(form1.boundary.starts_with("----formdata-oha-"));
        assert!(form2.boundary.starts_with("----formdata-oha-"));

        // Boundaries should have the expected length (prefix + 32 hex chars)
        assert_eq!(form1.boundary.len(), "----formdata-oha-".len() + 32);
        assert_eq!(form2.boundary.len(), "----formdata-oha-".len() + 32);
    }
}
