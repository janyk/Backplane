//! An HTML link opens a single snapshot in a fresh, sandboxed browser origin.
//! Never serve a project directory, use the authenticated hub origin, or put
//! the document in a tab URL (URLs appear in logs and shared browser state).
use crate::files::{fm, share};
use std::{io::Read, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

const MAX: u64 = 4 << 20;
static SLOTS: Semaphore = Semaphore::const_new(16);
const POLICY: &str = "sandbox allow-scripts allow-downloads allow-modals; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn snapshot(root: &Path, home: &Path, rel: &str) -> Result<Vec<u8>, &'static str> {
    let bad = "HTML preview requires a regular project HTML file";
    if !fm::files_safe(rel) || !fm::plain(rel) || !fm::html(rel) {
        return Err(bad);
    }
    let root = crate::plat::fs::canonicalize(root).map_err(|_| bad)?;
    let path = root.join(rel);
    let doc = share::open_checked(share::Who::Native, &[root], home, path.to_str().ok_or(bad)?)?;
    if doc.real != path {
        return Err(bad);
    }
    let mut body = Vec::new();
    doc.file
        .take(MAX + 1)
        .read_to_end(&mut body)
        .map_err(|_| bad)?;
    if body.len() as u64 > MAX {
        return Err("HTML preview exceeds 4 MiB");
    }
    Ok(body)
}

pub(super) async fn preview(
    hub: &std::sync::Arc<crate::hub::Hub>,
    thread: &str,
    rel: &str,
) -> Result<String, &'static str> {
    let root = crate::files::pane_root(hub, thread)
        .await
        .ok_or("No project for this HTML link")?;
    let (home, rel) = (hub.cfg.home.clone(), rel.to_owned());
    let body = tokio::task::spawn_blocking(move || snapshot(&root, &home, &rel))
        .await
        .map_err(|_| "Cannot load HTML preview")??;
    serve(body).await
}

async fn serve(body: Vec<u8>) -> Result<String, &'static str> {
    let permit = SLOTS
        .try_acquire()
        .map_err(|_| "Too many recent HTML previews")?;
    let bad = "Could not start the local HTML preview";
    let mut nonce = [0u8; 16];
    crate::plat::fs::random(&mut nonce).map_err(|_| bad)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|_| bad)?;
    let host = listener.local_addr().map_err(|_| bad)?.to_string();
    let path = format!("/{}/index.html", hex::encode(nonce));
    let url = format!("http://{host}{path}");
    // Reload is available briefly. An already loaded page keeps working.
    tokio::spawn(async move {
        let _permit = permit;
        let _ = timeout(Duration::from_secs(300), async {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = timeout(
                    Duration::from_secs(3),
                    respond(&mut socket, &host, &path, &body),
                )
                .await;
            }
        })
        .await;
    });
    Ok(url)
}

async fn respond(s: &mut TcpStream, host: &str, path: &str, body: &[u8]) -> std::io::Result<()> {
    let mut buf = [0; 16384];
    let mut used = 0;
    while used < buf.len() {
        let n = s.read(&mut buf[used..]).await?;
        if n == 0 {
            return Ok(());
        }
        used += n;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf[..used]) {
            Ok(httparse::Status::Partial) => continue,
            Ok(httparse::Status::Complete(_))
                if req.method == Some("GET")
                    && req.path == Some(path)
                    && req.headers.iter().any(|h| {
                        h.name.eq_ignore_ascii_case("host") && h.value == host.as_bytes()
                    }) =>
            {
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nContent-Security-Policy: {POLICY}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", body.len());
                s.write_all(head.as_bytes()).await?;
                return s.write_all(body).await;
            }
            _ => break,
        }
    }
    s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_preview_checks_the_open_file() {
        let d = crate::plat::tmp::canonical("html-preview");
        let root = d.join("project");
        let home = d.join("home");
        std::fs::create_dir_all(root.join("extra")).unwrap();
        std::fs::write(root.join("extra/demo.HTML"), "demo").unwrap();
        std::fs::write(d.join("outside.html"), "outside").unwrap();
        std::fs::write(root.join("secret.html"), "secret").unwrap();
        std::fs::write(root.join("code.txt"), "text").unwrap();
        assert_eq!(snapshot(&root, &home, "extra/demo.HTML").unwrap(), b"demo");
        for bad in [
            "../outside.html",
            "secret.html",
            "code.txt",
            "/index.html",
            "gone.html",
        ] {
            assert!(snapshot(&root, &home, bad).is_err(), "{bad}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("outside.html"), root.join("alias.html")).unwrap();
            assert!(snapshot(&root, &home, "alias.html").is_err());
        }
    }

    #[tokio::test]
    async fn html_preview_serves_only_the_requested_page() {
        let url = serve(b"<button>OK</button>".to_vec()).await.unwrap();
        let (host, route) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('/')
            .unwrap();
        assert!(host.starts_with("127.0.0.1:"));
        for (target, authority, ok) in [
            (route, host, true),
            ("other.html", host, false),
            (route, "example.invalid", false),
        ] {
            let mut socket = TcpStream::connect(host).await.unwrap();
            socket
                .write_all(
                    format!("GET /{target} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut result = String::new();
            socket.read_to_string(&mut result).await.unwrap();
            assert_eq!(result.starts_with("HTTP/1.1 200"), ok);
            assert_eq!(result.contains("<button>OK</button>"), ok);
            if ok {
                assert!(
                    result.contains("sandbox allow-scripts")
                        && result.contains("default-src 'none'")
                );
            }
        }
    }
}
