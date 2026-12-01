//! XML (de)serialization for KeePass databases.
//!
//! This module provides types that mirror the ones in `crate::db`, but are tailored to closely fit
//! the XML structure of KeePass databases for easy `#[derive(Serialize, Deserialize)]`.
//!
//! See <https://keepass.info/help/download/KDBX_XML.xsd> for an XML schema.

pub mod custom_serde;
pub mod entry;
pub mod group;
pub mod meta;
pub mod tags;
pub mod times;
pub mod timestamp;

use serde::{Deserialize, Serialize, Serializer};

use base64::{engine::general_purpose as base64_engine, Engine as _};
use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    config::{OpenLimits, ResourceLimitError},
    crypt::ciphers::Cipher,
    db::{GroupId, Value},
    format::xml_db::{
        custom_serde::cs_opt_string, entry::UnprotectError, group::Group, meta::Meta, timestamp::Timestamp,
    },
};
#[cfg(feature = "save_kdbx4")]
use crate::{crypt::CryptographyError, db::DatabaseSaveError};

/// A field value made only of spaces or line breaks, found by the pre-scan.
struct BlankValue {
    /// Offset of the `>` that closes the `<Value>` start tag.
    tag_end: usize,
    text: String,
}

impl BlankValue {
    /// Adds the next piece of element content, or returns `false` if it is not blank.
    fn push(&mut self, piece: &str) -> bool {
        let blank = piece.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
        if blank {
            self.text.push_str(piece);
        }
        blank
    }
}

/// Returns `data` with each blank field value repeated in an attribute of its
/// `<Value>` tag, copying nothing when there are none.
fn keep_blank_values<'a>(data: &'a [u8], blanks: &[BlankValue]) -> std::borrow::Cow<'a, [u8]> {
    if blanks.is_empty() {
        return data.into();
    }
    let mut out = Vec::with_capacity(data.len() + blanks.len() * 48);
    let mut copied = 0;
    for blank in blanks {
        let Some(before) = data.get(copied..blank.tag_end) else {
            continue;
        };
        out.extend_from_slice(before);
        out.extend_from_slice(b" KeepassRsBlank=\"");
        out.extend_from_slice(base64_engine::STANDARD.encode(&blank.text).as_bytes());
        out.push(b'"');
        copied = blank.tag_end;
    }
    out.extend_from_slice(data.get(copied..).unwrap_or_default());
    out.into()
}

/// Pre-scans XML events iteratively (zero recursion) to enforce group depth,
/// element nesting depth, entry count, and history entry count limits before
/// recursive serde deserialization runs. Returns the blank field values.
fn precheck_xml_limits(data: &[u8], limits: OpenLimits) -> Result<Vec<BlankValue>, ParseXmlError> {
    let mut reader = quick_xml::Reader::from_reader(data);
    let mut buf = Vec::new();
    let max_xml_depth = limits.max_group_depth.saturating_add(32);

    let mut xml_depth: usize = 0;
    let mut group_depth: usize = 0;
    let mut history_depth: usize = 0;
    let mut entry_count: usize = 0;
    let mut current_history_entries: usize = 0;
    let mut total_history_entries: usize = 0;
    let mut in_string = false;
    let mut open_value: Option<BlankValue> = None;
    let mut blanks = Vec::new();

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Start(ref e)) => {
                open_value = None;
                match e.name().as_ref() {
                    "String" => in_string = true,
                    "Value" if in_string => {
                        let after = usize::try_from(reader.buffer_position()).unwrap_or(0);
                        open_value = after.checked_sub(1).map(|tag_end| BlankValue {
                            tag_end,
                            text: String::new(),
                        });
                    }
                    _ => {}
                }
                xml_depth = xml_depth.saturating_add(1);
                if xml_depth > max_xml_depth {
                    return Err(ParseXmlError::ResourceLimit(
                        ResourceLimitError::GroupDepthExceeded {
                            depth: xml_depth,
                            limit: limits.max_group_depth,
                        },
                    ));
                }
                match e.name().as_ref() {
                    "Group" => {
                        group_depth = group_depth.saturating_add(1);
                        if group_depth > limits.max_group_depth {
                            return Err(ParseXmlError::ResourceLimit(
                                ResourceLimitError::GroupDepthExceeded {
                                    depth: group_depth,
                                    limit: limits.max_group_depth,
                                },
                            ));
                        }
                    }
                    "History" => {
                        // Only the outermost <History> starts a new count; a nested
                        // one must not restart it in the middle of an entry.
                        if history_depth == 0 {
                            current_history_entries = 0;
                        }
                        history_depth = history_depth.saturating_add(1);
                    }
                    "Entry" => {
                        if history_depth > 0 {
                            current_history_entries = current_history_entries.saturating_add(1);
                            if current_history_entries > limits.max_history_entries_per_entry {
                                return Err(ParseXmlError::ResourceLimit(
                                    ResourceLimitError::HistoryEntriesPerEntryExceeded {
                                        count: current_history_entries,
                                        limit: limits.max_history_entries_per_entry,
                                    },
                                ));
                            }
                            total_history_entries = total_history_entries.saturating_add(1);
                            if total_history_entries > limits.max_total_history_entries {
                                return Err(ParseXmlError::ResourceLimit(
                                    ResourceLimitError::TotalHistoryEntriesExceeded {
                                        count: total_history_entries,
                                        limit: limits.max_total_history_entries,
                                    },
                                ));
                            }
                        } else {
                            entry_count = entry_count.saturating_add(1);
                            if entry_count > limits.max_entry_count {
                                return Err(ParseXmlError::ResourceLimit(
                                    ResourceLimitError::EntryCountExceeded {
                                        count: entry_count,
                                        limit: limits.max_entry_count,
                                    },
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(quick_xml::events::Event::Empty(ref e)) => {
                if e.name().as_ref() == "Entry" {
                    if history_depth > 0 {
                        current_history_entries = current_history_entries.saturating_add(1);
                        if current_history_entries > limits.max_history_entries_per_entry {
                            return Err(ParseXmlError::ResourceLimit(
                                ResourceLimitError::HistoryEntriesPerEntryExceeded {
                                    count: current_history_entries,
                                    limit: limits.max_history_entries_per_entry,
                                },
                            ));
                        }
                        total_history_entries = total_history_entries.saturating_add(1);
                        if total_history_entries > limits.max_total_history_entries {
                            return Err(ParseXmlError::ResourceLimit(
                                ResourceLimitError::TotalHistoryEntriesExceeded {
                                    count: total_history_entries,
                                    limit: limits.max_total_history_entries,
                                },
                            ));
                        }
                    } else {
                        entry_count = entry_count.saturating_add(1);
                        if entry_count > limits.max_entry_count {
                            return Err(ParseXmlError::ResourceLimit(
                                ResourceLimitError::EntryCountExceeded {
                                    count: entry_count,
                                    limit: limits.max_entry_count,
                                },
                            ));
                        }
                    }
                }
            }
            Ok(quick_xml::events::Event::End(ref e)) => {
                if e.name().as_ref() == "String" {
                    in_string = false;
                }
                if let Some(value) = open_value.take() {
                    if !value.text.is_empty() {
                        blanks.push(value);
                    }
                }
                xml_depth = xml_depth.saturating_sub(1);
                match e.name().as_ref() {
                    "Group" => {
                        group_depth = group_depth.saturating_sub(1);
                    }
                    "History" => {
                        history_depth = history_depth.saturating_sub(1);
                        if history_depth == 0 {
                            current_history_entries = 0;
                        }
                    }
                    _ => {}
                }
            }
            Ok(quick_xml::events::Event::Text(ref e)) => {
                // Tested before anything is copied: almost every value has other text.
                if open_value.is_some() && !e.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                    open_value = None;
                }
                if let Some(value) = open_value.as_mut() {
                    // XML reads a written line end as one line feed.
                    if !value.push(&e.replace("\r\n", "\n").replace('\r', "\n")) {
                        open_value = None;
                    }
                }
            }
            Ok(quick_xml::events::Event::GeneralRef(ref e)) => {
                if let Some(value) = open_value.as_mut() {
                    let character = e.resolve_char_ref().ok().flatten();
                    if !character.is_some_and(|c| value.push(c.encode_utf8(&mut [0; 4]))) {
                        open_value = None;
                    }
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => open_value = None,
            Err(err) => return Err(ParseXmlError::Xml(quick_xml::DeError::from(err))),
        }
    }
    Ok(blanks)
}

#[cfg(test)]
pub fn parse_xml(
    data: &[u8],
    header_attachments: &[Value<Vec<u8>>],
    inner_decryptor: &mut dyn Cipher,
) -> Result<crate::db::Database, ParseXmlError> {
    parse_xml_with_limits(data, header_attachments, inner_decryptor, OpenLimits::default())
}

pub fn parse_xml_with_limits(
    data: &[u8],
    header_attachments: &[Value<Vec<u8>>],
    inner_decryptor: &mut dyn Cipher,
    limits: OpenLimits,
) -> Result<crate::db::Database, ParseXmlError> {
    // The pre-scan reports offsets without a byte-order mark, so remove it before
    // those offsets are used on the same bytes.
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let blanks = precheck_xml_limits(data, limits)?;
    let data = keep_blank_values(data, &blanks);
    let kdbx: KeePassFile = quick_xml::de::from_reader(data.as_ref())?;
    kdbx.xml_to_db(inner_decryptor, header_attachments, limits)
}

/// Errors that can occur during parsing of the inner XML database of a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseXmlError {
    /// Errors related to XML deserialization or serialization.
    #[error("Error parsing XML inside KDBX: {0}")]
    Xml(#[from] quick_xml::DeError),

    /// Errors related to unprotecting entries, such as decryption failures or unsupported
    /// encryption methods.
    #[error("Error unprotecting entry: {0}")]
    Unprotect(#[from] UnprotectError),

    /// Structural or attachment resource limit exceeded while parsing XML.
    #[error(transparent)]
    ResourceLimit(#[from] ResourceLimitError),
}

#[cfg(feature = "save_kdbx4")]
#[allow(clippy::type_complexity)]
pub fn to_xml(
    db: &crate::db::Database,
    inner_encryptor: &mut dyn Cipher,
) -> Result<(Vec<u8>, Vec<crate::db::Value<Vec<u8>>>), DatabaseSaveError> {
    // The file refers to attachments by their position in the inner header,
    // so the IDs must run 0..n; removing an attachment leaves a gap.
    let renumbered;
    let db = if db.has_dense_attachment_ids() {
        db
    } else {
        renumbered = db.with_dense_attachment_ids();
        &renumbered
    };
    let kdbx = KeePassFile::db_to_xml(db, inner_encryptor)?;
    let xml = quick_xml::se::to_string_with_root("KeePassFile", &kdbx)?
        .as_bytes()
        .to_vec();

    let mut attachments: Vec<(usize, Value<Vec<u8>>)> = db
        .attachments
        .iter()
        .map(|(id, attachment)| (id.id(), attachment.data.clone()))
        .collect();

    attachments.sort_by_key(|(id, _)| *id);

    let attachments = attachments.into_iter().map(|(_, data)| data).collect();

    Ok((xml, attachments))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct KeePassFile {
    meta: Meta,
    root: Root,
}

impl KeePassFile {
    /// Convert from XML representation to database representation.
    fn xml_to_db(
        mut self,
        inner_decryptor: &mut dyn Cipher,
        header_attachments: &[Value<Vec<u8>>],
        limits: OpenLimits,
    ) -> Result<crate::db::Database, ParseXmlError> {
        let mut db = crate::db::Database::new_with_root_id(GroupId::from_uuid(self.root.group.uuid.0));

        let mut attachments = HashMap::new();

        // convert header attachments (KDBX4-style) to database attachments
        for (i, header_attachment) in header_attachments.iter().enumerate() {
            let attachment = crate::db::Attachment {
                id: crate::db::AttachmentId::new(i),
                entries: HashSet::new(),
                data: header_attachment.clone(),
            };
            attachments.insert(attachment.id, attachment);
        }

        // convert XML attachments (KDBX3-style) to database attachments under cumulative budget
        let mut remaining_attachment_bytes = limits.max_total_attachment_decompressed_bytes;
        if let Some(binaries) = self.meta.binaries.take() {
            for binary in binaries.binaries {
                // Entries point at the pool by the ID attribute (`<Value Ref="N"/>`),
                // so the attachment has to keep that ID.
                let id = crate::db::AttachmentId::new(binary.id);
                let per_item_cap = remaining_attachment_bytes.min(limits.max_decompressed_bytes);
                let (data, decoded_len) = binary.xml_to_db(inner_decryptor, per_item_cap)?;
                remaining_attachment_bytes = remaining_attachment_bytes.saturating_sub(decoded_len);

                attachments.insert(
                    id,
                    crate::db::Attachment {
                        id,
                        entries: HashSet::new(),
                        data,
                    },
                );
            }
        }

        let custom_icons = self
            .meta
            .custom_icons
            .take()
            .map(|ci| {
                ci.icons
                    .into_iter()
                    .map(|icon| {
                        let ci: crate::db::CustomIcon = icon.into();
                        (ci.id, ci)
                    })
                    .collect()
            })
            .unwrap_or_default();

        db.meta = self.meta.into();

        db.deleted_objects = self
            .root
            .deleted_objects
            .map(|del_objs| {
                del_objs
                    .objects
                    .into_iter()
                    .map(|obj| (obj.uuid.0, obj.deletion_time.map(|ts| ts.time)))
                    .collect()
            })
            .unwrap_or_default();

        self.root
            .group
            .xml_to_db_handle(db.root_mut(), &attachments, &custom_icons, inner_decryptor)?;

        db.attachments = attachments;
        db.custom_icons = custom_icons;
        // Attachment data and the items that use it are separate parts of the file,
        // like icons below.
        db.rebuild_attachment_references();

        // Re-populate CustomIcon back-reference sets.
        //
        // The XML parser creates CustomIcon values with empty `entries` and `groups` sets
        // because icon data and entry/group data live in separate parts of the XML file.
        // We perform a single pass here to reconstruct all back-references from the icon
        // fields that were already set on each entry and group during xml_to_db_handle.
        let entry_ids: Vec<crate::db::EntryId> = db.entries.keys().copied().collect();
        for entry_id in entry_ids {
            // current version
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.entries.get(&entry_id).and_then(|e| e.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.entries.insert((entry_id, None));
                }
            }

            // historical versions
            if let Some(entry) = db.entries.get(&entry_id) {
                let history_len = entry.history.as_ref().map_or(0, |h| h.entries.len());

                for i in 0..history_len {
                    #[allow(clippy::indexing_slicing)] // We just checked that the index is in bounds
                    if let Some(crate::db::Icon::Custom(icon_id)) =
                        entry.history.as_ref().and_then(|h| h.entries[i].icon.as_ref())
                    {
                        if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                            icon.entries.insert((entry_id, Some(i)));
                        }
                    }
                }
            }
        }

        let group_ids: Vec<crate::db::GroupId> = db.groups.keys().copied().collect();
        for group_id in group_ids {
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.groups.get(&group_id).and_then(|g| g.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.groups.insert(group_id);
                }
            }
        }

        Ok(db)
    }

    /// Convert from database representation to XML representation.
    #[cfg(feature = "save_kdbx4")]
    fn db_to_xml(db: &crate::db::Database, inner_cipher: &mut dyn Cipher) -> Result<Self, CryptographyError> {
        use crate::format::xml_db::meta::Icon;

        let group = Group::db_to_xml(db.root(), inner_cipher)?;

        let mut meta: Meta = db.meta.clone().into();
        meta.custom_icons.get_or_insert_default().icons =
            db.custom_icons.values().cloned().map(Icon::from).collect();

        let deleted_objects = if db.deleted_objects.is_empty() {
            None
        } else {
            Some(DeletedObjects {
                objects: db
                    .deleted_objects
                    .iter()
                    .map(|(uuid, deletion_time)| DeletedObject {
                        uuid: UUID(*uuid),
                        deletion_time: deletion_time.map(Timestamp::from),
                    })
                    .collect(),
            })
        };

        Ok(KeePassFile {
            meta,
            root: Root {
                group,
                deleted_objects,
            },
        })
    }
}

/// A UUID deserialized from a Base64 string.
#[allow(clippy::upper_case_acronyms)] // Keep the name consistent with KeePass XML schema
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UUID(Uuid);

impl<'de> Deserialize<'de> for UUID {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let input = String::deserialize(deserializer)?;

        let v = base64_engine::STANDARD
            .decode(input)
            .map_err(serde::de::Error::custom)?;

        let uuid = Uuid::from_slice(&v).map_err(serde::de::Error::custom)?;
        Ok(UUID(uuid))
    }
}

impl Serialize for UUID {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = base64_engine::STANDARD.encode(self.0.as_bytes());
        serializer.serialize_str(&b64)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "Group")]
    pub group: Group,

    #[serde(default, rename = "DeletedObjects")]
    pub deleted_objects: Option<DeletedObjects>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObjects {
    #[serde(default, rename = "DeletedObject")]
    pub objects: Vec<DeletedObject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObject {
    #[serde(rename = "UUID")]
    uuid: UUID,

    #[serde(
        default,
        rename = "DeletionTime",
        alias = "deletion_time",
        with = "cs_opt_string"
    )]
    deletion_time: Option<Timestamp>,
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    /// A `<History>` nested inside another must not restart the per-entry history count.
    /// A byte-order mark before the XML must not shift where a blank value is kept.
    #[test]
    fn a_byte_order_mark_does_not_break_a_blank_value() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<KeePassFile><Meta></Meta><Root>\
            <Group><UUID>AAECAwQFBgcICQoLDA0ODw==</UUID><Name>r</Name>\
            <Entry><UUID>AQECAwQFBgcICQoLDA0ODw==</UUID>\
            <String><Key>Notes</Key><Value>  </Value></String>\
            <String><Key>Title</Key><Value>t</Value></String></Entry></Group></Root></KeePassFile>";
        let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        let db = super::parse_xml(xml.as_bytes(), &[], &mut *cipher).unwrap();
        let root = db.root();
        let entry = root.entries().next().unwrap();
        assert_eq!(entry.get("Notes"), Some("  "));
        assert_eq!(entry.get("Title"), Some("t"));
    }

    #[test]
    fn nested_history_element_does_not_reset_the_per_entry_count() {
        let xml = b"<KeePassFile><Root><Group><Entry><History>\
            <Entry/><Entry/><History></History><Entry/><Entry/>\
            </History></Entry></Group></Root></KeePassFile>";
        let limits = crate::config::OpenLimits {
            max_history_entries_per_entry: 3,
            ..Default::default()
        };
        assert!(matches!(
            super::precheck_xml_limits(xml, limits),
            Err(super::ParseXmlError::ResourceLimit(
                crate::config::ResourceLimitError::HistoryEntriesPerEntryExceeded { count: 4, limit: 3 }
            ))
        ));
    }

    #[test]
    fn test_deserialize_uuid() {
        let uuid_str = "AAECAwQFBgcICQoLDA0ODw==";
        let uuid: UUID = quick_xml::de::from_str(uuid_str).unwrap();
        assert_eq!(
            uuid.0.as_bytes(),
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
        );
    }

    #[test]
    fn test_serialize_uuid() {
        let uuid = UUID(Uuid::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ]));
        let serialized = quick_xml::se::to_string(&Test(uuid)).unwrap();
        assert_eq!(serialized, "<Test>AAECAwQFBgcICQoLDA0ODw==</Test>");
    }

    #[test]
    fn test_serialize_deleted_object_deletion_time() {
        let deleted_object = DeletedObject {
            uuid: UUID(Uuid::nil()),
            deletion_time: Some(Timestamp::new_iso8601(
                crate::format::xml_db::timestamp::parse_iso8601_utc("2026-08-15T12:34:56Z").unwrap(),
            )),
        };

        let serialized = quick_xml::se::to_string_with_root("DeletedObject", &deleted_object).unwrap();

        assert!(serialized.contains("<DeletionTime>"));
        assert!(!serialized.contains("<deletion_time>"));
    }

    #[test]
    fn test_deserialize_legacy_deleted_object_deletion_time() {
        let deleted_object: DeletedObject = quick_xml::de::from_str(
            "<DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><deletion_time>2026-08-15T12:34:56Z</deletion_time></DeletedObject>",
        )
        .unwrap();

        assert!(deleted_object.deletion_time.is_some());
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn test_serialize_deletion_time_mode() {
        let xml = r#"<KeePassFile>
            <Meta></Meta>
            <Root>
               <Group><UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group>
               <DeletedObjects>
                   <DeletedObject>
                       <UUID>30lsaI9KSYefuJb0PHSRiw==</UUID>
                       <DeletionTime>io8Y4g4AAAA=</DeletionTime>
                   </DeletedObject>
               </DeletedObjects>
            </Root>
        </KeePassFile>"#;
        let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        let db = parse_xml(xml.as_bytes(), &[], &mut *cipher).unwrap();
        let kdbx = KeePassFile::db_to_xml(&db, &mut *cipher).unwrap();
        let xml = quick_xml::se::to_string_with_root("DeletedObjects", &kdbx.root.deleted_objects).unwrap();
        assert!(xml.contains("<DeletionTime>io8Y4g4AAAA=</DeletionTime>"));
    }
}
