use alloc::{format, string::String};
use nx::fs::{FileOpenOption, SeekFrom, Write as FsWrite};

pub(crate) struct LiveNotification {
    path: String,
}

impl LiveNotification {
    pub(crate) fn start(title: &str, text: &str) -> Result<Self, &'static str> {
        for directory in [
            "sdmc:/config",
            "sdmc:/config/ultrahand",
            "sdmc:/config/ultrahand/notifications",
        ] {
            let _ = nx::fs::create_directory(directory);
        }

        let tick = nx::arm::get_system_tick();
        let path = format!(
            "sdmc:/config/ultrahand/notifications/qshare-{}.notify",
            tick
        );
        let temp_path = format!("sdmc:/config/ultrahand/notifications/qshare-{}.tmp", tick);
        let _ = nx::fs::remove_file(&temp_path);
        let _ = nx::fs::remove_file(&path);

        write_json(&temp_path, title, text, true, true)?;
        nx::fs::rename_file(&temp_path, &path)
            .map_err(|_| "Could not publish Ultrahand notification")?;

        Ok(Self { path })
    }

    pub(crate) fn update(&self, title: &str, text: &str) -> bool {
        for _ in 0..8 {
            if write_json(&self.path, title, text, true, false).is_ok() {
                return true;
            }
            let _ = nx::svc::sleep_thread(20_000_000);
        }
        false
    }

    pub(crate) fn finish(&self, title: &str, text: &str) -> bool {
        for _ in 0..8 {
            if write_json(&self.path, title, text, false, false).is_ok() {
                return true;
            }
            let _ = nx::svc::sleep_thread(20_000_000);
        }
        false
    }
}

fn escape_json(input: &str) -> String {
    let mut output = String::new();
    for ch in input.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch.is_control() => output.push(' '),
            ch => output.push(ch),
        }
    }
    output
}

fn write_json(
    path: &str,
    title: &str,
    text: &str,
    live: bool,
    create: bool,
) -> Result<(), &'static str> {
    let title = escape_json(title);
    let text = escape_json(text);
    let json = format!(
        "{{\"title\":\"{}\",\"text\":\"{}\",\"duration\":5000,\"priority\":20,\"silent\":true,\"scroll\":true,\"live_timeout\":15000,\"update\":{}}}",
        title,
        text,
        if live { "true" } else { "false" }
    );
    let options = if create {
        FileOpenOption::Create() | FileOpenOption::Write()
    } else {
        FileOpenOption::Write()
    };

    let mut file =
        nx::fs::open_file(path, options).map_err(|_| "Could not open Ultrahand notification")?;
    file.set_size(json.len())
        .map_err(|_| "Could not resize Ultrahand notification")?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "Could not seek in Ultrahand notification")?;
    file.write_all(json.as_bytes())
        .map_err(|_| "Could not write Ultrahand notification")?;
    file.flush()
        .map_err(|_| "Could not flush Ultrahand notification")?;
    Ok(())
}
