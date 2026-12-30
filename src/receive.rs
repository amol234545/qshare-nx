use alloc::{format, string::String};
use nx::fs::{FileOpenOption, SeekFrom, Write as FsWrite};

pub(crate) fn file_size(path: &str) -> Result<usize, &'static str> {
    let mut file = nx::fs::open_file(path, FileOpenOption::Read())
        .map_err(|_| "Could not reopen received file")?;
    file.get_size()
        .map_err(|_| "Could not read received file size")
}

pub(crate) fn write_file_chunk(
    payload_id: i64,
    file_name: Option<&str>,
    offset: i64,
    body: &[u8],
) -> Result<String, &'static str> {
    if offset < 0 {
        return Err("Received a negative file chunk offset");
    }

    let _ = nx::fs::create_directory("sdmc:/qshare");
    let source = file_name.unwrap_or("received-file.bin");
    let mut safe_name = String::new();

    for ch in source.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
            safe_name.push(ch);
        } else {
            safe_name.push('_');
        }
    }

    while safe_name.starts_with('.') {
        safe_name.remove(0);
    }

    if safe_name.is_empty() {
        safe_name = format!("payload-{}.bin", payload_id);
    }

    let path = format!("sdmc:/qshare/{}", safe_name);
    let option = if offset == 0 {
        let _ = nx::fs::remove_file(&path);
        FileOpenOption::Create() | FileOpenOption::Write()
    } else {
        FileOpenOption::Write()
    };

    let mut file =
        nx::fs::open_file(&path, option).map_err(|_| "Could not open destination file")?;
    file.seek(SeekFrom::Start(offset as u64))
        .map_err(|_| "Could not seek to file chunk offset")?;
    file.write_all(body)
        .map_err(|_| "Could not write received file chunk")?;
    file.flush()
        .map_err(|_| "Could not flush received file chunk")?;

    Ok(path)
}
