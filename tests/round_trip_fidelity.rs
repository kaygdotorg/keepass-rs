//! What a save and a reopen, or removing a file, must leave unchanged.

#![cfg(feature = "save_kdbx4")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use keepass::{
    db::{fields, EntryId, History, Value},
    Database, DatabaseKey,
};

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password("fidelity")
}

fn reopen(db: &Database) -> Database {
    let mut bytes = Vec::new();
    db.save(&mut bytes, key()).unwrap();
    Database::open(&mut std::io::Cursor::new(bytes), key()).unwrap()
}

fn add_entry(db: &mut Database, title: &str) -> EntryId {
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    entry.set_unprotected(fields::TITLE, title);
    entry.id()
}

/// Copies the current version of `id` into its history without telling the database.
fn snapshot(db: &mut Database, id: EntryId) {
    let mut entry = db.entry_mut(id).unwrap();
    let version = (*entry).clone();
    entry
        .history
        .get_or_insert_with(History::default)
        .add_entry(version);
}

/// Returns the file `name` as the newest old version of `id` sees it.
fn old_file(db: &Database, id: EntryId, name: &str) -> Option<Vec<u8>> {
    let entry = db.entry(id).unwrap();
    let version = entry.historical(0).unwrap();
    let file = version.attachment_by_name(name)?;
    Some(file.data.get().clone())
}

#[test]
fn whitespace_only_text_and_padded_tags_survive_save_and_open() {
    let mut db = Database::new();
    let id = add_entry(&mut db, "t");
    {
        let mut entry = db.entry_mut(id).unwrap();
        entry.set_unprotected(fields::NOTES, "   ");
        entry.set_unprotected(fields::USERNAME, " \n\t ");
        entry.set_protected(fields::PASSWORD, "  ");
        entry.set_unprotected(fields::URL, "  padded \n");
        entry.set_unprotected("Carriage", "\r\n \r");
        entry.tags = vec!["  padded ".to_owned(), "   ".to_owned()];
    }
    db.root_mut().notes = Some("  \n ".to_owned());
    db.root_mut().tags = vec![" group tag ".to_owned()];

    let back = reopen(&db);
    let entry = back.entry(id).unwrap();
    for field in [
        fields::NOTES,
        fields::USERNAME,
        fields::PASSWORD,
        fields::URL,
        "Carriage",
    ] {
        assert_eq!(entry.get(field), db.entry(id).unwrap().get(field), "{field}");
    }
    assert_eq!(entry.tags, db.entry(id).unwrap().tags);
    assert_eq!(back.root().notes, db.root().notes);
    assert_eq!(back.root().tags, db.root().tags);
}

#[test]
fn removing_a_file_keeps_it_for_an_old_version_made_in_memory() {
    let mut db = Database::new();
    let id = add_entry(&mut db, "a");
    db.entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    snapshot(&mut db, id);
    db.entry_mut(id).unwrap().remove_attachment_by_name("a.bin");
    let other = add_entry(&mut db, "b");
    db.entry_mut(other)
        .unwrap()
        .add_attachment("b.bin", Value::unprotected(b"BBBB-OTHER".to_vec()));

    assert_eq!(old_file(&db, id, "a.bin"), Some(b"AAAA".to_vec()));
    assert_eq!(old_file(&reopen(&db), id, "a.bin"), Some(b"AAAA".to_vec()));
}

#[test]
fn removing_a_file_after_open_keeps_it_for_an_old_version() {
    let mut db = Database::new();
    let id = add_entry(&mut db, "a");
    db.entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    snapshot(&mut db, id);
    let mut db = reopen(&db);
    let file = db.entry(id).unwrap().attachment_by_name("a.bin").unwrap().id();
    db.entry_mut(id).unwrap().remove_attachment_by_id(file);
    let other = add_entry(&mut db, "b");
    db.entry_mut(other)
        .unwrap()
        .add_attachment("b.bin", Value::unprotected(b"BBBB-OTHER".to_vec()));

    assert_eq!(old_file(&reopen(&db), id, "a.bin"), Some(b"AAAA".to_vec()));
}

#[test]
fn replacing_a_file_keeps_the_old_bytes_for_history() {
    let mut db = Database::new();
    let id = add_entry(&mut db, "a");
    db.entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"old".to_vec()));
    snapshot(&mut db, id);
    db.entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"new".to_vec()));

    let back = reopen(&db);
    assert_eq!(old_file(&back, id, "a.bin"), Some(b"old".to_vec()));
    let current = back.entry(id).unwrap();
    assert_eq!(current.attachment_by_name("a.bin").unwrap().data.get(), b"new");
}

#[test]
fn removing_an_entry_keeps_files_another_entry_history_uses() {
    let mut db = Database::new();
    let donor = add_entry(&mut db, "donor");
    db.entry_mut(donor)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    let keeper = add_entry(&mut db, "keeper");
    {
        let version = (*db.entry(donor).unwrap()).clone();
        let mut entry = db.entry_mut(keeper).unwrap();
        entry
            .history
            .get_or_insert_with(History::default)
            .add_entry(version);
    }
    db.entry_mut(donor).unwrap().remove();

    assert_eq!(db.num_attachments(), 1);
    assert_eq!(old_file(&db, keeper, "a.bin"), Some(b"AAAA".to_vec()));
}

#[test]
fn deleting_a_file_removes_it_from_every_version() {
    let mut db = Database::new();
    let id = add_entry(&mut db, "a");
    db.entry_mut(id)
        .unwrap()
        .add_attachment("a.bin", Value::unprotected(b"AAAA".to_vec()));
    snapshot(&mut db, id);
    let file = db.entry(id).unwrap().attachment_by_name("a.bin").unwrap().id();
    db.attachment_mut(file).unwrap().remove();

    assert_eq!(db.num_attachments(), 0);
    let entry = db.entry(id).unwrap();
    assert_eq!(entry.attachments().count(), 0);
    assert_eq!(entry.historical(0).unwrap().attachments().count(), 0);
}
