#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use potemkin_audio::{
    AudioPolicy, AudioStreamSpec, CaptureAudioBackend, decode_wav, encode_wav, generate_sine_wave,
};
use potemkin_harness::{HarnessSession, SessionConfig};
use potemkin_vfs::{OpenFlags, ProcessContextInfo, VfsPath};

#[tokio::test]
async fn audio_commands_speaker_test_aplay_dev_dsp_and_arecord_policy() {
    let backend = Arc::new(CaptureAudioBackend::new());
    backend.set_canned_input(vec![0.25, -0.25, 0.5, -0.5]);

    let cfg = SessionConfig {
        audio_backend: Arc::clone(&backend) as _,
        audio_policy: AudioPolicy {
            allow_playback: true,
            allow_capture: false,
            redact_device_names: true,
            max_playback_duration: None,
            volume_gain: 1.0,
        },
        ..SessionConfig::default()
    };

    let session = HarnessSession::new(cfg).unwrap();

    // 1. Synthetic /dev/dsp exists and accepts writes cleanly.
    let dsp = session
        .exec_bash("test -c /dev/dsp && echo dsp_ok && which aplay && which speaker-test")
        .await
        .unwrap();
    assert!(
        dsp.status.is_success(),
        "dsp/which failed: {}",
        String::from_utf8_lossy(&dsp.stderr)
    );
    let dsp_out = String::from_utf8_lossy(&dsp.stdout);
    assert!(dsp_out.contains("dsp_ok"));
    assert!(dsp_out.contains("/usr/bin/aplay"));
    assert!(dsp_out.contains("/usr/bin/speaker-test"));

    // 2. speaker-test generates sine PCM and routes it to the audio backend.
    let st = session
        .exec_bash("speaker-test -t sine -f 440 -d 50")
        .await
        .unwrap();
    assert!(
        st.status.is_success(),
        "speaker-test failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(String::from_utf8_lossy(&st.stdout).contains("440"));
    let clips = backend.drain_played();
    assert_eq!(clips.len(), 1);
    assert_eq!(clips[0].spec.sample_rate, 44_100);
    assert_eq!(clips[0].spec.channels, 1);
    assert!(clips[0].samples.len() >= 2200);

    // 3. Seed a WAV file into /tmp/tone.wav and play it with aplay (and play alias).
    let spec = AudioStreamSpec::mono_44k1();
    let wav = encode_wav(
        spec,
        &generate_sine_wave(880.0, Duration::from_millis(20), spec.sample_rate),
    );
    let root_ctx = ProcessContextInfo {
        pid: 1,
        uid: 0,
        gid: 0,
        umask: 0,
        cwd: VfsPath::root(),
        open_fds: Vec::new(),
    };
    {
        let mut f = session
            .vfs()
            .open_with_ctx(
                &root_ctx,
                &VfsPath::new("/tmp/tone.wav").unwrap(),
                OpenFlags {
                    write: true,
                    create: true,
                    truncate: true,
                    ..Default::default()
                },
            )
            .unwrap();
        f.write(&wav).unwrap();
    }

    let ap = session.exec_bash("aplay /tmp/tone.wav").await.unwrap();
    assert!(
        ap.status.is_success(),
        "aplay failed: {}",
        String::from_utf8_lossy(&ap.stderr)
    );
    let played = backend.drain_played();
    assert_eq!(played.len(), 1);
    assert_eq!(played[0].spec, spec);
    assert!(played[0].samples.len() >= 880);

    // 4. arecord is denied by default (allow_capture: false).
    let denied = session
        .exec_bash("arecord -d 0.05 /tmp/denied.wav")
        .await
        .unwrap();
    assert!(!denied.status.is_success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("EACCES"));

    // 5. With allow_capture: true, arecord writes a valid WAV file.
    let cfg_cap = SessionConfig {
        audio_backend: Arc::clone(&backend) as _,
        audio_policy: AudioPolicy {
            allow_playback: true,
            allow_capture: true,
            redact_device_names: true,
            max_playback_duration: None,
            volume_gain: 1.0,
        },
        ..SessionConfig::default()
    };
    let cap_session = HarnessSession::new(cfg_cap).unwrap();
    let rec = cap_session
        .exec_bash("arecord -d 0.05 -r 44100 -c 1 /tmp/rec.wav")
        .await
        .unwrap();
    assert!(
        rec.status.is_success(),
        "arecord failed: {}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let mut f = cap_session
        .vfs()
        .open_with_ctx(
            &root_ctx,
            &VfsPath::new("/tmp/rec.wav").unwrap(),
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut rec_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        rec_bytes.extend_from_slice(&buf[..n]);
    }
    let (rec_spec, rec_samples) = decode_wav(&rec_bytes).unwrap();
    assert_eq!(rec_spec.sample_rate, 44_100);
    assert_eq!(rec_spec.channels, 1);
    assert!(rec_samples.len() >= 2200);
}
