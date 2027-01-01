use std::error::Error;

use potemkin::{ExecLimits, NetworkPresets, Potemkin};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let host_workspace = tempfile::tempdir()?;
    std::fs::write(host_workspace.path().join("track.txt"), "tempo=120\n")?;

    let session = Potemkin::builder()
        .user("faber")
        .limits(ExecLimits::audio_safe())
        .network(NetworkPresets::offline())
        .mount_rw("/workspace", host_workspace.path())
        .build()
        .await?;

    let mut events = session.subscribe_events();

    println!(
        "Exposed AI tools: {:?}",
        session
            .tool_definitions()
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>()
    );

    let read_res = session
        .call_tool("read_file", serde_json::json!({ "path": "track.txt" }))
        .await?;
    println!("Initial read_file: {read_res}");

    let bash_res = session
        .call_tool(
            "bash",
            serde_json::json!({
                "script": "echo 'gain=-3dB' >> /workspace/track.txt && echo 'render_ready=true' > /workspace/status.txt"
            }),
        )
        .await?;
    println!("Bash tool result: {bash_res}");

    assert_eq!(
        std::fs::read_to_string(host_workspace.path().join("track.txt"))?,
        "tempo=120\ngain=-3dB\n"
    );
    assert!(host_workspace.path().join("status.txt").exists());

    while let Ok(ev) = events.try_recv() {
        println!("Event: {ev:?}");
    }

    session.shutdown().await?;
    Ok(())
}
