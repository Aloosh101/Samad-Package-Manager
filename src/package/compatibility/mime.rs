// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! A bounded native shared-mime-info compiler. Unsupported rules fail before any
//! generated output is replaced; they are never treated as successful cache work.
use crate::error::{SpmError, SpmResult};
use quick_xml::{events::{BytesStart, Event}, Reader, Writer};
use std::{collections::{BTreeMap, BTreeSet}, path::Path};
const NS: &str = "http://www.freedesktop.org/standards/shared-mime-info";

fn attr(event: &BytesStart<'_>, key: &[u8]) -> SpmResult<Option<String>> {
    for attribute in event.attributes() {
        let attribute = attribute.map_err(|_| SpmError::invalid_format("Invalid MIME XML attribute"))?;
        if attribute.key.as_ref() == key { return Ok(Some(attribute.unescape_value().map_err(|_| SpmError::invalid_format("Invalid MIME XML value"))?.into_owned())); }
    }
    Ok(None)
}
fn mime_type(value: &str) -> bool {
    let mut parts = value.split('/');
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty() && a.bytes().chain(b.bytes()).all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b)))
}
#[derive(Default)]
struct Database {
    globs: BTreeSet<String>, aliases: BTreeSet<String>, subclasses: BTreeSet<String>,
    icons: BTreeSet<String>, generic_icons: BTreeSet<String>, xml: BTreeMap<String, Vec<u8>>,
}
impl Database {
    fn parse(&mut self, bytes: &[u8]) -> SpmResult<()> {
        let mut reader = Reader::from_reader(bytes);
        reader.config_mut().trim_text(false);
        let mut current = None::<String>;
        let mut depth = 0usize;
        let mut root_seen = false;
        let mut writer = Writer::new(Vec::new());
        loop {
            let event = reader.read_event().map_err(|e| SpmError::invalid_format(format!("Invalid MIME XML: {e}")))?;
            match &event {
                Event::DocType(_) => return Err(SpmError::invalid_format("MIME DTD/entities are unsupported")),
                Event::Start(e) | Event::Empty(e) => {
                    if e.name().as_ref().contains(&b':') { return Err(SpmError::invalid_format("Prefixed MIME extensions require a native adapter")); }
                    let is_empty = matches!(&event, Event::Empty(_));
                    // Unknown attributes can change semantics (namespace,
                    // precedence or deletion); never silently discard them.
                    let allowed: &[&[u8]] = match e.name().as_ref() {
                        b"mime-info" => &[b"xmlns"],
                        b"mime-type" | b"alias" | b"sub-class-of" => &[b"type"],
                        b"glob" => &[b"pattern", b"weight", b"case-sensitive"],
                        b"icon" | b"generic-icon" => &[b"name"],
                        b"comment" | b"acronym" | b"expanded-acronym" => &[b"xml:lang"],
                        _ => &[],
                    };
                    for attribute in e.attributes() {
                        let attribute = attribute.map_err(|_| SpmError::invalid_format("Invalid MIME attribute"))?;
                        if !allowed.contains(&attribute.key.as_ref()) {
                            return Err(SpmError::invalid_format("Unsupported MIME attribute requires a native adapter"));
                        }
                    }
                    match e.name().as_ref() {
                        b"mime-info" if depth == 0 && !root_seen => {
                            if attr(e, b"xmlns")?.as_deref() != Some(NS) || is_empty { return Err(SpmError::invalid_format("Invalid shared-mime-info root namespace")); }
                            root_seen = true;
                        }
                        b"mime-type" if depth == 1 && current.is_none() => {
                            let kind = attr(e, b"type")?.filter(|t| mime_type(t)).ok_or_else(|| SpmError::invalid_format("Invalid MIME type"))?;
                            if is_empty || self.xml.contains_key(&kind) { return Err(SpmError::invalid_format("Empty or duplicate MIME type definition requires an explicit merge adapter")); }
                            current = Some(kind);
                            writer = Writer::new(Vec::new());
                            let mut start = e.to_owned();
                            start.push_attribute(("xmlns", NS));
                            writer.write_event(Event::Start(start)).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                        }
                        b"glob" if depth == 2 && is_empty => {
                            let kind = current.as_ref().ok_or_else(|| SpmError::invalid_format("Glob outside MIME type"))?;
                            let pattern = attr(e, b"pattern")?.filter(|p| !p.is_empty() && !p.contains(':') && !p.chars().any(char::is_control)).ok_or_else(|| SpmError::invalid_format("Unsupported MIME glob pattern"))?;
                            let weight = attr(e, b"weight")?.unwrap_or_else(|| "50".into()).parse::<u8>().map_err(|_| SpmError::invalid_format("Invalid MIME glob weight"))?;
                            if weight > 100 { return Err(SpmError::invalid_format("MIME glob weight exceeds 100")); }
                            let flag = match attr(e, b"case-sensitive")?.as_deref() { None | Some("false") => "", Some("true") => ":cs", _ => return Err(SpmError::invalid_format("Invalid MIME glob case flag")) };
                            self.globs.insert(format!("{weight}:{kind}:{pattern}{flag}"));
                            writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                        }
                        b"alias" | b"sub-class-of" if depth == 2 && is_empty => {
                            let kind = current.as_ref().ok_or_else(|| SpmError::invalid_format("Relation outside MIME type"))?;
                            let value = attr(e, b"type")?.filter(|v| mime_type(v)).ok_or_else(|| SpmError::invalid_format("Invalid MIME relation"))?;
                            if e.name().as_ref() == b"alias" { self.aliases.insert(format!("{value} {kind}")); }
                            else { self.subclasses.insert(format!("{kind} {value}")); }
                            writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                        }
                        b"icon" | b"generic-icon" if depth == 2 && is_empty => {
                            let kind = current.as_ref().ok_or_else(|| SpmError::invalid_format("Icon outside MIME type"))?;
                            let name = attr(e, b"name")?.filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))).ok_or_else(|| SpmError::invalid_format("Invalid MIME icon name"))?;
                            if e.name().as_ref() == b"icon" { self.icons.insert(format!("{kind}:{name}")); }
                            else { self.generic_icons.insert(format!("{kind}:{name}")); }
                            writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                        }
                        b"comment" | b"acronym" | b"expanded-acronym" if depth == 2 && current.is_some() => { writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?; }
                        _ => return Err(SpmError::invalid_format(format!("Unsupported native MIME XML rule: {}; magic, namespaces, deletion/override and extension rules require an adapter", String::from_utf8_lossy(e.name().as_ref())))),
                    }
                    if !is_empty { depth += 1; }
                }
                Event::End(e) => {
                    depth = depth.checked_sub(1).ok_or_else(|| SpmError::invalid_format("Unbalanced MIME XML"))?;
                    if current.is_some() {
                        writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                        if e.name().as_ref() == b"mime-type" {
                            self.xml.insert(current.take().unwrap(), writer.into_inner());
                            writer = Writer::new(Vec::new());
                        }
                    }
                }
                Event::Text(e) if current.is_some() => {
                    e.unescape().map_err(|_| SpmError::invalid_format("Unsupported MIME entity"))?;
                    writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?;
                }
                Event::CData(_) if current.is_some() => { writer.write_event(event.clone().into_owned()).map_err(|e| SpmError::invalid_format(format!("MIME output error: {e}")))?; }
                Event::Decl(_) | Event::Comment(_) => {},
                Event::Text(e) if e.iter().all(u8::is_ascii_whitespace) => {},
                Event::Eof if root_seen && depth == 0 && current.is_none() => break,
                Event::Eof => return Err(SpmError::invalid_format("Truncated MIME XML")),
                _ => return Err(SpmError::invalid_format("Unsupported MIME XML event")),
            }
            if self.xml.len() > 4096 { return Err(SpmError::invalid_format("Too many native MIME types")); }
        }
        Ok(())
    }
}

pub fn compile_private(root: &Path) -> SpmResult<()> {
    let packages = root.join("packages");
    if !packages.is_dir() { return Err(SpmError::other("MIME cache update has no package definitions")); }
    let mut files = std::fs::read_dir(&packages)?.collect::<Result<Vec<_>, _>>()?;
    files.sort_by_key(|e| e.file_name());
    let mut database = Database::default();
    let mut bytes = 0usize;
    for entry in files {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("xml") { continue; }
        if !entry.file_type()?.is_file() || entry.file_name() == "Override.xml" { return Err(SpmError::invalid_format("MIME symlink/override definitions require an explicit adapter")); }
        let body = crate::package::extract::read_bounded(std::fs::File::open(entry.path())?, 8*1024*1024)?;
        bytes = bytes.checked_add(body.len()).ok_or_else(|| SpmError::other("MIME input overflow"))?;
        if bytes > 8*1024*1024 { return Err(SpmError::other("MIME inputs exceed 8 MiB")); }
        database.parse(&body)?;
    }
    let mut outputs = BTreeMap::<std::path::PathBuf, Vec<u8>>::new();
    for (name, entries) in [("globs2", &database.globs), ("aliases", &database.aliases), ("subclasses", &database.subclasses), ("icons", &database.icons), ("generic-icons", &database.generic_icons)] {
        outputs.insert(name.into(), format!("{}\n", entries.iter().cloned().collect::<Vec<_>>().join("\n")).into_bytes());
    }
    outputs.insert("types".into(), format!("{}\n", database.xml.keys().cloned().collect::<Vec<_>>().join("\n")).into_bytes());
    for (kind, xml) in database.xml { outputs.insert(format!("{kind}.xml").into(), xml); }
    // Validate every target before writing; this directory is a private staged
    // payload. Publication/ownership is handled by the environment generation.
    for path in outputs.keys() { crate::package::extract::rpm::safe_path(root, path)?; }
    for name in ["mime.cache", "magic", "XMLnamespaces"] {
        let path = crate::package::extract::rpm::safe_path(root, Path::new(name))?;
        if path.exists() { std::fs::remove_file(path)?; }
    }
    for (relative, data) in outputs {
        let path = root.join(relative);
        let parent = path.parent().ok_or_else(|| SpmError::other("MIME output parent missing"))?;
        std::fs::create_dir_all(parent)?;
        use std::io::Write;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(&data)?;
        use std::os::unix::fs::PermissionsExt;
        temporary.as_file().set_permissions(std::fs::Permissions::from_mode(0o644))?;
        temporary.as_file().sync_all()?;
        temporary.persist(path).map_err(|e| e.error)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(root: &Path, body: &str) {
        std::fs::create_dir_all(root.join("packages")).unwrap();
        std::fs::write(root.join("packages/fixture.xml"), format!("<mime-info xmlns=\"{NS}\">{body}</mime-info>")).unwrap();
    }
    #[test]
    fn deterministic_native_cache_records_globs_relations_and_icons() {
        let directory = tempfile::tempdir().unwrap();
        fixture(directory.path(), "<mime-type type=\"application/x-fixture\"><comment xml:lang=\"en\">Fixture</comment><glob pattern=\"*.fixture\"/><alias type=\"application/x-old-fixture\"/><sub-class-of type=\"application/octet-stream\"/><icon name=\"fixture\"/></mime-type>");
        compile_private(directory.path()).unwrap();
        assert_eq!(std::fs::read_to_string(directory.path().join("globs2")).unwrap(), "50:application/x-fixture:*.fixture\n");
        assert_eq!(std::fs::read_to_string(directory.path().join("aliases")).unwrap(), "application/x-old-fixture application/x-fixture\n");
        let before = crate::util::hash::hash_dir(directory.path()).unwrap();
        compile_private(directory.path()).unwrap();
        assert_eq!(before, crate::util::hash::hash_dir(directory.path()).unwrap());
        assert!(!directory.path().join("mime.cache").exists());
    }
    #[test]
    fn unsupported_rules_fail_before_replacing_existing_outputs() {
        for rule in ["<magic/>", "<glob pattern=\"*.f\" unknown=\"true\"/>", "<glob-deleteall/>"] {
            let directory = tempfile::tempdir().unwrap();
            fixture(directory.path(), &format!("<mime-type type=\"application/x-fixture\">{rule}</mime-type>"));
            std::fs::write(directory.path().join("globs2"), b"original").unwrap();
            assert!(compile_private(directory.path()).is_err());
            assert_eq!(std::fs::read(directory.path().join("globs2")).unwrap(), b"original");
        }
    }
}
